// SPDX-License-Identifier: AGPL-3.0-or-later
package poller

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/netplane/store"
)

// readFixture is one switch, polled only when it is read, under synctest's clock.
type readFixture struct {
	*Scheduler
	store  *store.Store
	events <-chan events.Event
	target driver.TargetConfig
	began  time.Time
	polls  []time.Duration // when each poll started, since began
}

func newReadFixture(t *testing.T, poll func(ctx context.Context) (*driver.Snapshot, error)) *readFixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &readFixture{store: st, began: time.Now(), target: driver.TargetConfig{ID: "sw", Driver: "mock", Enabled: true, PollInterval: 30 * time.Second}}
	reg := driver.NewRegistry()
	if err := reg.Register(&mockDriver{kind: "mock", fn: func(ctx context.Context, _ driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
		f.polls = append(f.polls, time.Since(f.began))
		return poll(ctx)
	}}); err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus()
	evs, unsubscribe := bus.Subscribe(64)
	t.Cleanup(unsubscribe)
	f.events = evs
	f.Scheduler = New(reg, st, bus, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return f
}

// read is a read of the devices: it starts the polls that are due and does not wait for them.
func (f *readFixture) read(t *testing.T) {
	go f.PollDue(t.Context(), []driver.TargetConfig{f.target})
	synctest.Wait()
}

// seen returns the types of the events since the last call, without those that only say that something was polled.
func (f *readFixture) seen() []events.Type {
	var out []events.Type
	for {
		select {
		case ev := <-f.events:
			if ev.Type != events.TopologyUpdated {
				out = append(out, ev.Type)
			}
		default:
			return out
		}
	}
}

func TestReadPollsWhatIsDue(t *testing.T) {
	const s = time.Second
	for _, tc := range []struct {
		name    string
		takes   time.Duration
		err     error
		readAt  []time.Duration
		pollsAt []time.Duration
	}{
		{"nobody reads", 0, nil, nil, nil},
		{"a reader at half the interval, a moment early each time", 2 * s, nil,
			[]time.Duration{0, 15 * s, 29900 * time.Millisecond, 45 * s, 59800 * time.Millisecond}, []time.Duration{0, 29900 * time.Millisecond, 59800 * time.Millisecond}},
		{"after a pause, at once", 2 * s, nil, []time.Duration{0, 3600 * s, 3601 * s}, []time.Duration{0, 3600 * s}},
		{"one poll at a time, and a slow device gets a rest of half the interval", 40 * s, nil,
			[]time.Duration{0, 15 * s, 30 * s, 41 * s, 54900 * time.Millisecond, 55 * s}, []time.Duration{0, 55 * s}},
		{"a failing device is polled less and less", 0, errors.New("refused"),
			[]time.Duration{0, 30 * s, 60 * s, 90 * s, 120 * s, 150 * s, 180 * s, 210 * s}, []time.Duration{0, 30 * s, 90 * s, 210 * s}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
					time.Sleep(tc.takes)
					return &driver.Snapshot{}, tc.err
				})
				for _, at := range tc.readAt {
					time.Sleep(at - time.Since(f.began))
					f.read(t)
				}
				time.Sleep(time.Hour) // the last poll ends, and nothing starts another
				if !slices.Equal(f.polls, tc.pollsAt) {
					t.Errorf("polls at %v, want %v", f.polls, tc.pollsAt)
				}
			})
		})
	}
}

func TestReadDoesNotPollADisabledTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) { return &driver.Snapshot{}, nil })
		f.target.Enabled = false
		f.read(t)
		if len(f.polls) != 0 {
			t.Errorf("polls at %v", f.polls)
		}
	})
}

// A changed target is due at once, however lately its old configuration was polled.
func TestReadPollsAChangedTargetAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) { return &driver.Snapshot{}, nil })
		f.read(t)
		f.target.Generation = f.Supersede(f.target.ID)
		f.read(t)
		if len(f.polls) != 2 {
			t.Errorf("polls at %v, want two at once", f.polls)
		}
	})
}

// A page reads again at each topology.updated, which every poll publishes. With one device, that read starts no poll, so
// the two do not keep each other going; with updates from elsewhere, such as this host's own, polls keep to the interval.
func TestReadingAtEachUpdateIsNoLoop(t *testing.T) {
	const s = time.Second
	for _, tc := range []struct {
		name  string
		takes time.Duration
		local bool // this host's own snapshot is stored every 15 seconds, as the engine does
		polls int  // within the hour
	}{
		{"a quick device", s, false, 1},
		{"a device slower than its interval", 40 * s, false, 1},
		{"with this host's own updates", s, true, 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
					time.Sleep(tc.takes)
					return &driver.Snapshot{}, nil
				})
				reads := 0
				ctx, stop := context.WithTimeout(t.Context(), time.Hour-s)
				defer stop()
				local := time.NewTicker(15 * s)
				defer local.Stop()
				f.read(t)
				for ctx.Err() == nil {
					select {
					case ev := <-f.events:
						if ev.Type == events.TopologyUpdated {
							synctest.Wait() // the poll that published it has ended
							reads++
							f.read(t)
						}
					case <-local.C:
						if tc.local {
							if err := f.IngestSnapshot(t.Context(), &driver.Snapshot{TargetID: "local"}); err != nil {
								t.Fatal(err)
							}
						}
					case <-ctx.Done():
					}
				}
				time.Sleep(time.Minute) // the last poll ends
				if reads < tc.polls || len(f.polls) != tc.polls {
					t.Errorf("%d polls after %d reads, want %d: %v", len(f.polls), reads, tc.polls, f.polls)
				}
			})
		})
	}
}

// With several devices, the end of one's poll can be a reason to read when another is due, and so on for as long as
// someone reads at each update. No device is polled sooner than its own interval and rest allow.
func TestReadingAtEachUpdateKeepsEachInterval(t *testing.T) {
	const s = time.Second
	synctest.Test(t, func(t *testing.T) {
		f := newReadFixture(t, nil)
		type poll struct{ began, ended time.Time }
		var mu sync.Mutex
		polls := map[string][]poll{}
		var targets []driver.TargetConfig
		for _, dev := range []struct {
			id              string
			interval, takes time.Duration
		}{
			{"slow", 30 * s, 20 * s}, {"slower than its interval", 30 * s, 40 * s}, {"often", 20 * s, s}, {"seldom", 5 * time.Minute, 2 * s},
		} {
			targets = append(targets, driver.TargetConfig{ID: dev.id, Driver: dev.id, Enabled: true, PollInterval: dev.interval})
			if err := f.registry.Register(&mockDriver{kind: dev.id, fn: func(context.Context, driver.TargetConfig, int32) (*driver.Snapshot, error) {
				began := time.Now()
				time.Sleep(dev.takes)
				mu.Lock()
				defer mu.Unlock()
				polls[dev.id] = append(polls[dev.id], poll{began, time.Now()})
				return &driver.Snapshot{}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
		read := func() {
			synctest.Wait() // the poll whose update this read answers has ended
			go f.PollDue(t.Context(), targets)
			synctest.Wait()
		}
		ctx, stop := context.WithTimeout(t.Context(), time.Hour)
		defer stop()
		read()
		for ctx.Err() == nil {
			select {
			case <-f.events:
				read()
			case <-ctx.Done():
			}
		}
		time.Sleep(time.Minute) // the last polls end
		mu.Lock()
		defer mu.Unlock()
		for _, target := range targets {
			got := polls[target.ID]
			if !got[0].began.Equal(f.began) {
				t.Errorf("%s: first polled after %v: it waited for another device", target.ID, got[0].began.Sub(f.began))
			}
			if len(got) < 10 {
				t.Errorf("%s: %d polls in the hour: the devices did not keep each other going, so this shows nothing", target.ID, len(got))
			}
			for i := 1; i < len(got); i++ {
				if since, rest := got[i].began.Sub(got[i-1].began), got[i].began.Sub(got[i-1].ended); since < target.PollInterval-dueTolerance || rest < target.PollInterval/2 {
					t.Errorf("%s: poll %d began %v after the one before it began and %v after that ended", target.ID, i, since, rest)
				}
			}
		}
	})
}

// A section that the first poll after a pause could not read still shows what was there before the pause. Its first
// reading after that makes no event either; what else changed since the pause does.
func TestSectionFirstReadLaterAfterAPause(t *testing.T) {
	// After the longer one, the clients of before it are too old to be kept.
	for _, pause := range []time.Duration{10 * time.Minute, time.Hour} {
		t.Run(pause.String(), func(t *testing.T) { synctest.Test(t, func(t *testing.T) { testSectionFirstReadLater(t, pause) }) })
	}
}

func testSectionFirstReadLater(t *testing.T, pause time.Duration) {
	up, clientsFail := true, false
	clients := []model.Client{{MAC: "02:00:00:00:00:01", Online: true}}
	f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
		snap := &driver.Snapshot{Links: []model.Link{{DeviceID: "d", IfName: "lan1", LinkUp: up}}, Clients: clients}
		if clientsFail {
			snap.Clients = nil
			snap.MarkUnavailable(driver.SectionClients)
		}
		return snap, nil
	})
	f.read(t)
	f.seen()

	time.Sleep(pause)
	clientsFail = true
	f.read(t)
	time.Sleep(30 * time.Second)
	clients, clientsFail, up = []model.Client{{MAC: "02:00:00:00:00:02", Online: true}}, false, false
	f.read(t)
	if got := f.seen(); !slices.Equal(got, []events.Type{events.LinkDown}) {
		t.Errorf("events at the first reading of the clients = %v, want link.down alone", got)
	}

	time.Sleep(30 * time.Second)
	clientsFail = true
	f.read(t)
	time.Sleep(30 * time.Second)
	clients, clientsFail = nil, false
	f.read(t)
	if got := f.seen(); !slices.Equal(got, []events.Type{events.ClientLeft}) {
		t.Errorf("events after a failed reading without a pause = %v, want client.left", got)
	}
}

// What happened while nobody looked is not reported as if it happened at the first poll after it, and no bit rate is
// worked out across the pause. Both work again from the next poll on.
func TestFirstPollAfterAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up, bytes, temperature := true, uint64(1000), 40.0
		f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
			return &driver.Snapshot{
				Devices: []model.Device{{ID: "d", TargetID: "sw", Online: true}},
				Links: []model.Link{{DeviceID: "d", IfName: "lan1", LinkUp: up, Counters: &model.PortCounters{RxBytes: bytes},
					SFP: &model.SfpDom{Present: true, TempC: &temperature}}},
			}, nil
		})
		// rate reads the link's rate and the last sample kept of it.
		rate := func() (*model.PortRates, store.LinkSample) {
			t.Helper()
			state, err := f.store.LoadState(t.Context())
			if err != nil || len(state.Links) != 1 {
				t.Fatalf("state = %+v, %v", state, err)
			}
			samples, err := f.store.QueryLinkSamples(t.Context(), "d", "lan1", f.began)
			if err != nil || len(samples) == 0 {
				t.Fatalf("samples = %v, %v", samples, err)
			}
			return state.Links[0].Rates, samples[len(samples)-1]
		}
		f.read(t)
		time.Sleep(30 * time.Second)
		bytes += 3750
		f.read(t)
		if r, _ := rate(); r == nil || r.RxBps != 1000 {
			t.Fatalf("rate while polled = %+v, want 1000", r)
		}
		f.seen()

		time.Sleep(10 * time.Minute)
		up, bytes = false, bytes+75_000_000
		f.read(t)
		if got := f.seen(); len(got) != 0 {
			t.Errorf("events at the first poll after a pause: %v", got)
		}
		r, sample := rate()
		if r != nil || sample.RxBps != nil {
			t.Errorf("at the first poll after a pause: rate %+v, sample %+v, want no rate", r, sample)
		}
		if !sample.Time.Equal(time.Now()) || sample.SfpTempC == nil {
			t.Errorf("sample %+v, want one of now with the temperature", sample)
		}

		time.Sleep(30 * time.Second)
		up, bytes = true, bytes+3750
		f.read(t)
		if got := f.seen(); !slices.Equal(got, []events.Type{events.LinkUp}) {
			t.Errorf("events at the second poll = %v, want link.up", got)
		}
		if r, sample := rate(); r == nil || r.RxBps != 1000 || sample.RxBps == nil || *sample.RxBps != 1000 {
			t.Errorf("at the second poll: rate %+v, sample %+v, want 1000", r, sample)
		}
	})
}

// The rate stays unknown until the counters were read again, whatever the polls before that brought.
func TestNoRateAcrossAPauseWhateverComesFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error // of the first two polls after the pause, which bring no counters
	}{
		{"two failed polls, which mark the device offline", errors.New("refused")},
		{"two polls without the port's counters", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var err error
				counters := &model.PortCounters{RxBytes: 1000}
				f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
					return &driver.Snapshot{Links: []model.Link{{DeviceID: "d", IfName: "lan1", Counters: counters}}}, err
				})
				rate := func() *model.PortRates {
					t.Helper()
					state, err := f.store.LoadState(t.Context())
					if err != nil || len(state.Links) != 1 {
						t.Fatalf("state = %+v, %v", state, err)
					}
					return state.Links[0].Rates
				}
				f.read(t)
				time.Sleep(10 * time.Minute)
				err, counters = tc.err, nil
				f.read(t)
				time.Sleep(30 * time.Second)
				f.read(t)
				time.Sleep(time.Minute)
				err, counters = nil, &model.PortCounters{RxBytes: 75_000_000}
				f.read(t)
				if r := rate(); r != nil {
					t.Errorf("rate at the first reading after the pause = %+v, want none", r)
				}
				time.Sleep(30 * time.Second)
				counters = &model.PortCounters{RxBytes: 75_003_750}
				f.read(t)
				if r := rate(); r == nil || r.RxBps != 1000 {
					t.Errorf("rate at the second reading = %+v, want 1000", r)
				}
			})
		})
	}
}

// minIntervalDriver is a mockDriver that must not be polled more often than every 30 seconds.
type minIntervalDriver struct{ *mockDriver }

func (minIntervalDriver) MinPollInterval() time.Duration { return 30 * time.Second }

// The moment a read may come early does not go below what a driver allows.
func TestEarlyReadKeepsTheDriversMinimum(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReadFixture(t, nil)
		polls := 0
		if err := f.registry.Register(minIntervalDriver{&mockDriver{kind: "weak", fn: func(context.Context, driver.TargetConfig, int32) (*driver.Snapshot, error) {
			polls++
			return &driver.Snapshot{}, nil
		}}}); err != nil {
			t.Fatal(err)
		}
		f.target.Driver = "weak"
		f.read(t)
		time.Sleep(29900 * time.Millisecond)
		f.read(t)
		if polls != 1 {
			t.Errorf("%d polls within 29.9 seconds, want 1", polls)
		}
		time.Sleep(100 * time.Millisecond)
		f.read(t)
		if polls != 2 {
			t.Errorf("%d polls after 30 seconds, want 2", polls)
		}
	})
}

// A poll that was given up, as when another device is saved, is no poll: the next read starts it again.
func TestReadRestartsACanceledPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReadFixture(t, func(ctx context.Context) (*driver.Snapshot, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
				return &driver.Snapshot{}, nil
			}
		})
		f.read(t)
		time.Sleep(30 * time.Second)
		ctx, cancel := context.WithCancel(t.Context())
		go f.PollDue(ctx, []driver.TargetConfig{f.target})
		synctest.Wait()
		cancel()
		synctest.Wait()
		f.read(t)
		if want := []time.Duration{0, 30 * time.Second, 30 * time.Second}; !slices.Equal(f.polls, want) {
			t.Errorf("polls at %v, want %v", f.polls, want)
		}
		time.Sleep(time.Minute)
	})
}

// Whatever starts the first poll after a pause, it makes no event and no rate from the difference; below the pause's
// length it does.
func TestWhatCountsAsAPause(t *testing.T) {
	const s = time.Second
	for _, tc := range []struct {
		name           string
		interval, wait time.Duration
		manual         bool // the poll after the wait is asked for, not started by a read
		restart        bool
		paused         bool
	}{
		{"less than three intervals", 30 * s, 89 * s, false, false, false},
		{"three intervals", 30 * s, 90 * s, false, false, true},
		{"many short intervals, but no minute", 5 * s, 59 * s, false, false, false},
		{"a minute of short intervals", 5 * s, 60 * s, false, false, true},
		{"a manual poll after a pause", 30 * s, 90 * s, true, false, true},
		{"after the engine started again", 30 * s, 30 * s, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				up, bytes := true, uint64(1000)
				f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
					return &driver.Snapshot{Links: []model.Link{{DeviceID: "d", IfName: "lan1", LinkUp: up,
						Counters: &model.PortCounters{RxBytes: bytes}, SFP: &model.SfpDom{Present: true, AlertState: model.AlertCrit}}}}, nil
				})
				f.target.PollInterval = tc.interval
				f.read(t)
				if got := f.seen(); !slices.Equal(got, []events.Type{events.SfpAlert}) {
					t.Errorf("events at the very first poll = %v, want the alert that is on", got)
				}
				time.Sleep(tc.wait)
				up, bytes = false, 1_000_000
				if tc.restart {
					f.Scheduler = New(f.registry, f.store, f.bus, nil)
				}
				if tc.manual {
					if err := f.PollOnce(t.Context(), f.target); err != nil {
						t.Fatal(err)
					}
				} else {
					f.read(t)
				}
				state, err := f.store.LoadState(t.Context())
				if err != nil || len(state.Links) != 1 || state.Links[0].LinkUp {
					t.Fatalf("state = %+v, %v", state, err)
				}
				if got := f.seen(); (len(got) == 0) != tc.paused {
					t.Errorf("events = %v, pause %v", got, tc.paused)
				}
				if r := state.Links[0].Rates; (r == nil) != tc.paused {
					t.Errorf("rate = %+v, pause %v", r, tc.paused)
				}
			})
		})
	}
}

// A device that went away while nobody looked is shown offline after two failed polls, as always, but not as an event
// of that moment.
func TestDeviceGoneDuringAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gone error
		up := true
		f := newReadFixture(t, func(context.Context) (*driver.Snapshot, error) {
			return &driver.Snapshot{Devices: []model.Device{{ID: "d", TargetID: "sw", Online: true}},
				Links: []model.Link{{DeviceID: "d", IfName: "lan1", LinkUp: up}}}, gone
		})
		online := func() bool {
			d, ok, err := f.store.GetDevice(t.Context(), "d")
			if err != nil || !ok {
				t.Fatalf("GetDevice: %v, %v", ok, err)
			}
			return d.Online
		}
		f.read(t)
		f.seen()
		time.Sleep(time.Hour)
		gone = errors.New("refused")
		f.read(t)
		time.Sleep(30 * time.Second)
		f.read(t)
		if online() {
			t.Error("still online after two failed polls")
		}
		if got := f.seen(); len(got) != 0 {
			t.Errorf("events after the pause: %v", got)
		}
		time.Sleep(time.Minute)
		gone, up = nil, false // that the port went down was seen only now, and may have been long ago
		f.read(t)
		if got := f.seen(); !online() || !slices.Equal(got, []events.Type{events.DeviceOnline}) {
			t.Errorf("back again: online %v, events %v, want device.online", online(), got)
		}
	})
}

// SPDX-License-Identifier: AGPL-3.0-or-later
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
)

// forgetAfter is how long after its last job a target's drivers are kept, with the login, and so the credentials, they
// hold. It is longer than the longest poll interval, so that a target that is polled keeps its login.
const forgetAfter = 15 * time.Minute

// errRefused ends a connection to an address the engine refused.
var errRefused = errors.New("the engine refused the address")

// server does jobs. Each target has drivers of its own, so that all that is known of it goes at once.
type server struct {
	forget time.Duration
	mu     sync.Mutex
	known  map[string]*target
	idle   func() // called when no target is left
}

type target struct {
	drivers []driver.Driver
	expiry  *time.Timer
}

// Serve does the jobs of the connections l accepts, until ctx ends or no job has come for forgetAfter.
func Serve(ctx context.Context, l net.Listener) error { return serve(ctx, l, forgetAfter) }

func serve(ctx context.Context, l net.Listener, forget time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	s := &server{forget: forget, known: map[string]*target{}, idle: func() { _ = l.Close() }}
	// Started again after a failure, it may get no job at all.
	time.AfterFunc(forget, s.stopIfIdle)
	var jobs sync.WaitGroup
	defer jobs.Wait()
	for {
		nc, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			cancel()
			return err
		}
		jobs.Go(func() {
			defer nc.Close()
			s.do(ctx, nc)
		})
	}
}

func (s *server) stopIfIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.known) == 0 {
		s.idle()
	}
}

// drivers are the target id's, kept for another s.forget.
func (s *server) drivers(id string) []driver.Driver {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.known[id]
	if t == nil {
		t = &target{drivers: newDrivers(nil)}
		t.expiry = time.AfterFunc(s.forget, func() {
			s.mu.Lock()
			delete(s.known, id)
			s.mu.Unlock()
			s.stopIfIdle()
		})
		s.known[id] = t
	}
	t.expiry.Reset(s.forget)
	return t.drivers
}

// do does the job nc carries. The engine's side closing cancels it.
func (s *server) do(ctx context.Context, nc net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	send, receive := json.NewEncoder(nc), json.NewDecoder(nc)
	var j job
	if err := receive.Decode(&j); err != nil {
		slog.Warn("a job of the engine's could not be read", "error", err)
		return
	}
	answers := make(chan answer)
	go func() {
		defer cancel()
		for {
			var a answer
			if receive.Decode(&a) != nil {
				return
			}
			select {
			case answers <- a:
			case <-ctx.Done():
				return
			}
		}
	}()

	cfg := j.Target
	cfg.ResolvedSecrets = j.Secrets
	var asking sync.Mutex // one question at a time: a dialer tries IPv4 and IPv6 at once
	cfg.DialControl = func(network, to string, _ syscall.RawConn) error {
		asking.Lock()
		defer asking.Unlock()
		if err := send.Encode(reply{Dial: &address{network, to}}); err != nil {
			return err
		}
		select {
		case a := <-answers:
			if a.Refused {
				return errRefused
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	res := s.run(ctx, cfg, j)
	asking.Lock() // a dial given up on may still ask
	defer asking.Unlock()
	if err := send.Encode(res); err != nil && ctx.Err() == nil {
		slog.Warn("a result did not reach the engine", "error", err)
	}
}

func (s *server) run(ctx context.Context, cfg driver.TargetConfig, j job) (res reply) {
	drivers := s.drivers(cfg.ID)
	i := slices.IndexFunc(drivers, func(d driver.Driver) bool { return d.Kind() == cfg.Driver })
	var err error
	if i < 0 {
		err = errors.New("unknown driver " + cfg.Driver)
	} else if j.Diagnostic == nil {
		res.Snapshot, err = drivers[i].Poll(ctx, cfg)
	} else if diag, ok := drivers[i].(driver.DiagnosticDriver); ok {
		res.Diagnostic, err = diag.RunDiagnostic(ctx, cfg, *j.Diagnostic)
	} else {
		err = driver.ErrDiagnosticUnsupported
	}
	if err == nil {
		return res
	}
	return reply{Failure: err.Error(), Refused: errors.Is(err, errRefused),
		Kind: 1 + slices.IndexFunc(diagnosticErrors, func(kind error) bool { return errors.Is(err, kind) })}
}

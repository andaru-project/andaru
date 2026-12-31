package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

const uplinkDeclaration = `{"schemaVersion":5,"links":[{"id":"lnk_00000001-0000-4000-8000-000000000001","name":"wan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"}],
"segments":[{"id":"seg_00000001-0000-4000-8000-000000000001","name":"wan","link":"lnk_00000001-0000-4000-8000-000000000001","zone":"zon_00000001-0000-4000-8000-000000000001","addressing":{"ipv4":{"mode":"dhcp"},"ipv6":{"mode":"none"}}}],
"zones":[{"id":"zon_00000001-0000-4000-8000-000000000001","name":"wan"}]}`

// applyBench is a plain host with one NIC as the handler and realize see it, without touching this machine.
type applyBench struct {
	roles       []authz.Role // the saved head's custom roles
	liveRoles   func(config.Version) ([]authz.Role, error)
	t           *testing.T
	h           http.Handler
	state, root string
	declaration string
	head        config.Version
	saved       map[config.Version]string // declarations of saved versions other than the head's, for unapplied
	identities  *applyIdentityState
	coordinator *securityCoordinator
	applies     *appliesHandler
	mu          sync.Mutex
	calls       []string
	stored      []int // generations announced on the bus
	reads       int
	armErr      error
	skip        bool          // Realize fails before the verb runs
	block       chan struct{} // Realize waits here when set
	beforeVerb  func()
	onDisarm    func() // runs as the rollback timer is stopped
	afterVerb   func()
	reading     func() // the apply reads the host, before it stores a generation
	afterArm    func()
	unbound     bool // networkd never binds the new files
	factory     bool // the factory network configures eth0, as on a box no apply has run on
	hostDown    bool
	stuck       bool // activation fails and cannot restore: the generation stays pending
	facts       host.RealizerFacts
	addresses   []string // eth0's IPv4 addresses in 10.0.0.0/20 besides 10.0.1.19
	table       string   // the comment of the filter table realize loaded, "" without one
	wan         bool     // eth1, a second port, holds 198.51.100.2/24 while a file of its own configures it
	noBootUnit  bool

	uptime generation.Instant // the clock the confirmation window is measured by
}

type applyIdentityState struct {
	mu       sync.Mutex
	revision int64
	accounts map[string]identity.Account
}

func (s *applyIdentityState) Revision(context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision, nil
}

func (s *applyIdentityState) GetAccount(_ context.Context, id string) (identity.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok {
		return identity.Account{}, identity.ErrNotFound
	}
	return account, nil
}

func (b *applyBench) note(format string, args ...any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, fmt.Sprintf(format, args...))
}

func (b *applyBench) netFiles(pattern string) []string {
	paths, _ := filepath.Glob(filepath.Join(b.root, networkDir, pattern))
	for i, p := range paths {
		paths[i] = strings.TrimPrefix(p, b.root)
	}
	return paths
}

func (b *applyBench) managed() []host.Managed {
	if b.unbound {
		return []host.Managed{}
	}
	if b.factory {
		return []host.Managed{{Name: "eth0", NetworkFile: factoryFile, State: "configured"}}
	}
	managed := []host.Managed{}
	if found := b.netFiles("50-andaru-eth0.network"); len(found) == 1 {
		managed = append(managed, host.Managed{Name: "eth0", NetworkFile: found[0], State: "configured"})
	}
	if b.wan {
		file := "/run/systemd/network/51-andaru-unclassified.network"
		if found := b.netFiles("50-andaru-eth1.network"); len(found) == 1 {
			file = found[0]
		}
		managed = append(managed, host.Managed{Name: "eth1", NetworkFile: file, State: "configured"})
	}
	return managed
}

// keeps19 says whether eth0 holds 10.0.1.19/20: unless its file declares static addresses without it, as networkd
// removes a static address it configured once the file no longer declares it.
func (b *applyBench) keeps19() bool {
	found := b.netFiles("50-andaru-eth0.network")
	if len(found) != 1 {
		return true
	}
	data, err := os.ReadFile(filepath.Join(b.root, found[0]))
	text := "\n" + string(data)
	return err != nil || !strings.Contains(text, "\nAddress=") || strings.Contains(text, "\nAddress=10.0.1.19/20\n")
}

// tool answers the commands realize runs.
func (b *applyBench) tool(_ context.Context, name string, args ...string) ([]byte, error) {
	switch filepath.Base(name) + " " + strings.Join(args, " ") {
	case "networkctl list --json=short":
		type iface struct{ Name, AdministrativeState, NetworkFile string }
		reply := struct{ Interfaces []iface }{[]iface{}}
		for _, m := range b.managed() {
			reply.Interfaces = append(reply.Interfaces, iface{m.Name, m.State, m.NetworkFile})
		}
		return json.Marshal(reply)
	case "ip -d -j address show":
		var addresses []string
		if b.keeps19() {
			addresses = append(addresses, `{"family":"inet","local":"10.0.1.19","prefixlen":20,"scope":"global"}`)
		}
		for _, a := range b.addresses {
			addresses = append(addresses, `{"family":"inet","local":"`+a+`","prefixlen":20,"scope":"global"}`)
		}
		wan := ""
		if b.wan {
			wan = `,{"ifindex":3,"ifname":"eth1","link_type":"ether","operstate":"UP","mtu":1500,"flags":[],"address":"52:54:00:aa:bb:02","addr_info":[`
			if len(b.netFiles("50-andaru-eth1.network")) == 1 {
				wan += `{"family":"inet","local":"198.51.100.2","prefixlen":24,"scope":"global"}`
			}
			wan += `]}`
		}
		return []byte(`[{"ifindex":2,"ifname":"eth0","link_type":"ether","operstate":"UP","mtu":1500,"flags":[],"address":"52:54:00:aa:bb:01","addr_info":[` + strings.Join(addresses, ",") + `]}` + wan + `]`), nil
	case "ip -j route show default":
		return []byte(`[{"dst":"default","dev":"eth0"}]`), nil
	case "systemctl show -p ActiveState -p Job -p StatusText sshd.service":
		return []byte("ActiveState=active\nJob=\nStatusText=\n"), nil
	case "unbound-control status":
		return []byte("unbound (pid 1) is running...\n"), nil
	case "nft -t -j list table inet andaru":
		if b.table == "" {
			return nil, errors.New("nft [-t -j list table inet andaru]: exit status 1: Error: No such file or directory")
		}
		return []byte(`{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"andaru","comment":"` + b.table + `"}}]}`), nil
	case "nft delete table inet andaru":
		b.table = ""
	}
	// A filter loaded is the table its script names, in its comment.
	if filepath.Base(name) == "nft" && len(args) == 2 && args[0] == "-f" {
		data, err := os.ReadFile(args[1])
		if err != nil {
			return nil, err
		}
		if m := regexp.MustCompile(`comment "([^"]+)"`).FindSubmatch(data); m != nil {
			b.table = string(m[1])
		}
	}
	return nil, nil
}

func (b *applyBench) realizer() generation.Realizer {
	return generation.Realizer{
		StateDir: b.state, Root: b.root, Run: b.tool, Now: time.Now,
		Uptime: func() (generation.Instant, error) { return b.uptime, nil },
		// Under the bench's root: a confirm copies its LAN closure there, never to the host's kept store.
		KeptRoot:   filepath.Join(b.root, "var/lib/andaru-kept"),
		Chown:      func(string, int, int) error { return nil },
		VerifyWait: 50 * time.Millisecond, Poll: 5 * time.Millisecond, LockWait: time.Second,
	}
}

func (b *applyBench) Arm(_ context.Context, id, seconds int) error {
	b.note("arm %d %d", id, seconds)
	if b.afterArm != nil {
		b.afterArm()
	}
	return b.armErr
}

func (b *applyBench) Disarm(_ context.Context, id int) {
	b.note("disarm %d", id)
	if b.onDisarm != nil {
		b.onDisarm()
	}
}

func (b *applyBench) Realize(ctx context.Context, verb string, id int, extra ...string) error {
	b.note("%s", strings.Join(append([]string{verb, fmt.Sprint(id)}, extra...), " "))
	if b.beforeVerb != nil {
		b.beforeVerb()
	}
	if b.block != nil {
		<-b.block
	}
	// A real runner starts a process under the request's context; a cancelled one never runs the verb.
	if err := ctx.Err(); err != nil || b.skip {
		return errors.Join(err, errors.New("the unit did not run"))
	}
	if b.stuck && verb == "activate" {
		dir := filepath.Join(generation.Dir(b.state), fmt.Sprint(id))
		_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"state":"activating","previous":null}`), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "..", "pointers.json"), fmt.Appendf(nil, `{"confirmed":null,"lastKnownGood":null,"pending":%d,"live":null}`, id), 0o600)
		return errors.New("restoring the previous files failed")
	}
	var err error
	switch r := b.realizer(); verb {
	case "activate":
		err = r.Activate(ctx, id)
	case "confirm":
		err = r.Confirm(ctx, id)
	case "rollback":
		err = r.Rollback(ctx, id, extra[0])
	}
	if b.afterVerb != nil {
		b.afterVerb()
	}
	if errors.Is(err, generation.ErrWrongState) {
		return nil // as the command exits
	}
	return err
}

func newApplyBench(t *testing.T) *applyBench {
	t.Helper()
	b := &applyBench{t: t, state: t.TempDir(), root: t.TempDir(), declaration: uplinkDeclaration, head: "7",
		uptime: generation.Instant{Boot: "boot-1", Since: time.Minute}}
	if err := os.Mkdir(filepath.Join(b.root, "run"), 0o755); err != nil { // where realize writes the factory filter
		t.Fatal(err)
	}
	if err := os.Chmod(b.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := initializeAuthorizationState(t.Context(), b.state); err != nil {
		t.Fatal(err)
	}
	down := func() error {
		if b.reading != nil {
			b.reading()
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reads++
		if b.hostDown {
			return errors.New("host unreadable")
		}
		return nil
	}
	read := hostReader{
		Links: func(context.Context) ([]host.LinkStatus, error) {
			links := []host.LinkStatus{{IfIndex: 2, Name: "eth0", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:01", LinkAddress: "52:54:00:aa:bb:01"}}
			if b.keeps19() {
				links[0].Addresses = []host.AddressStatus{{Family: "ipv4", Address: "10.0.1.19", PrefixLength: 20, Scope: "global"}}
			}
			if b.wan {
				wan := host.LinkStatus{IfIndex: 3, Name: "eth1", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:02", LinkAddress: "52:54:00:aa:bb:02"}
				if len(b.netFiles("50-andaru-eth1.network")) == 1 {
					wan.Addresses = []host.AddressStatus{{Family: "ipv4", Address: "198.51.100.2", PrefixLength: 24, Scope: "global"}}
				}
				links = append(links, wan)
			}
			return links, down()
		},
		Facts:    func() (host.RealizerFacts, error) { return b.facts, nil },
		Managed:  func(context.Context) ([]host.Managed, error) { return b.managed(), nil },
		BootUnit: func() bool { return !b.noBootUnit },
	}
	input := func(_ context.Context, version *config.Version) (config.RealizationInput, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reads++
		if version != nil {
			t.Errorf("apply read version %q instead of the head", *version)
		}
		snapshot, err := authz.NewSnapshot(b.roles)
		if err != nil {
			return config.RealizationInput{}, err
		}
		return config.RealizationInput{SavedVersion: b.head, Value: json.RawMessage(b.declaration), Authorization: snapshot}, nil
	}
	b.liveRoles = func(config.Version) ([]authz.Role, error) { return nil, nil }
	b.identities = &applyIdentityState{revision: 1, accounts: map[string]identity.Account{}}
	b.coordinator = &securityCoordinator{stateDir: b.state}
	realization := func(_ context.Context, version *config.Version) (config.RealizationInput, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		v, value := b.head, b.declaration
		if version != nil {
			v = *version
		}
		if d, ok := b.saved[v]; ok {
			value = d
		}
		return config.RealizationInput{SavedVersion: v, Value: json.RawMessage(value)}, nil
	}
	applies := newAppliesHandler(input, realization, func(_ context.Context, v config.Version) ([]authz.Role, error) { return b.liveRoles(v) }, read, b, b.state, b.identities, b.coordinator, func(id int) { b.stored = append(b.stored, id) })
	applies.realizer = b.realizer()
	b.applies = applies
	b.h = newHandler(read.Links, newSavedHandler(nil, read.Links, read.Facts, applies, nil))
	return b
}

type applyReply struct {
	ID                    string     `json:"id"`
	SavedVersion          string     `json:"savedVersion"`
	State                 string     `json:"state"`
	Previous              *string    `json:"previous"`
	Deadline              *time.Time `json:"deadline"`
	RemainingSeconds      *int       `json:"remainingSeconds"`
	Reason                *msg.Error `json:"reason"`
	ConfirmTimeoutSeconds int        `json:"confirmTimeoutSeconds"`
	Files                 []struct {
		Path, Mode string
		Content    *string
	} `json:"files"`
}

func (b *applyBench) call(method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := rootRequest(method, path)
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(r.Context())
	}
	b.h.ServeHTTP(w, r)
	return w
}

func (b *applyBench) apply(body string) applyReply {
	b.t.Helper()
	return b.decode(b.call(http.MethodPost, "/api/v1/applies", body), http.StatusOK)
}

func (b *applyBench) decode(w *httptest.ResponseRecorder, status int) applyReply {
	b.t.Helper()
	var reply applyReply
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		b.t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	return reply
}

func (b *applyBench) numbered() []string {
	entries, _ := os.ReadDir(generation.Dir(b.state))
	var out []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != "baseline" {
			out = append(out, e.Name())
		}
	}
	return out
}

const applyBody = `{"savedVersion":"7"}`

func TestApplyHappyPath(t *testing.T) {
	b := newApplyBench(t)
	before := time.Now()
	w := b.call(http.MethodPost, "/api/v1/applies", applyBody)
	got := b.decode(w, http.StatusOK)
	if got.ID != "1" || got.SavedVersion != "7" || got.State != generation.Awaiting || got.Previous != nil || got.ConfirmTimeoutSeconds != 120 {
		t.Fatalf("apply = %+v", got)
	}
	if got.Deadline == nil || got.Deadline.Before(before.Add(119*time.Second)) || got.Deadline.After(time.Now().Add(121*time.Second)) {
		t.Fatalf("deadline = %v", got.Deadline)
	}
	if len(got.Files) != 3 || got.Files[1].Path != uplinkFile || got.Files[1].Mode != "0644" || got.Files[1].Content != nil || strings.Contains(w.Body.String(), "sha256") {
		t.Fatalf("files = %s", w.Body)
	}
	if !slices.Equal(b.calls, []string{"arm 1 180", "activate 1"}) {
		t.Fatalf("calls = %q; the timer must be armed before anything changes", b.calls)
	}
	if !slices.Equal(b.stored, []int{1, 1}) { // stored, then realized
		t.Fatalf("announced %v", b.stored)
	}
	if again := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), http.StatusOK); again.State != got.State || !again.Deadline.Equal(*got.Deadline) {
		t.Fatalf("read back = %+v", again)
	}
	var list struct {
		Pointers map[string]*string `json:"pointers"`
		Items    []applyReply       `json:"items"`
	}
	w = b.call(http.MethodGet, "/api/v1/applies", "")
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Items) != 1 || list.Items[0].ID != "1" {
		t.Fatalf("list = %s", w.Body)
	}
	if p := list.Pointers; p["pending"] == nil || *p["pending"] != "1" || p["confirmed"] != nil || len(p) != 4 {
		t.Fatalf("pointers = %s", w.Body)
	}
	if b.call(http.MethodHead, "/api/v1/applies", "").Body.Len() != 0 {
		t.Fatal("HEAD returned a body")
	}
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusConflict, "APPLY_IN_PROGRESS")
}

// Every answer with an apply that awaits confirmation says how long its window stays open, by the clock and the rule
// that decide the confirmation; an apply in another state has no window.
func TestAppliesSayTheTimeLeftToConfirm(t *testing.T) {
	b := newApplyBench(t)
	want := func(when string, seconds *int) {
		t.Helper()
		var list struct{ Items []applyReply }
		if w := b.call(http.MethodGet, appliesPath, ""); json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Items) == 0 {
			t.Fatalf("list = %s", w.Body)
		}
		one := b.decode(b.call(http.MethodGet, appliesPath+"/"+list.Items[0].ID, ""), http.StatusOK)
		for from, got := range map[string]*int{"list": list.Items[0].RemainingSeconds, "apply": one.RemainingSeconds} {
			if !reflect.DeepEqual(got, seconds) {
				t.Errorf("%s: the %s says %v, want %v", when, from, describeSeconds(got), describeSeconds(seconds))
			}
		}
	}
	if got := b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK); !reflect.DeepEqual(got.RemainingSeconds, new(120)) {
		t.Fatalf("the answer to the apply says %v", describeSeconds(got.RemainingSeconds))
	}
	want("at its start", new(120))
	start := b.uptime
	b.uptime.Since = start.Since + 30*time.Second + time.Millisecond
	want("inside the window", new(89)) // never more than is left
	b.uptime.Since = start.Since + 120*time.Second - 1
	want("just before its end", new(0))
	b.uptime.Since = start.Since + 120*time.Second
	want("at its end", new(0))
	b.uptime.Since += time.Hour
	want("after its end", new(0))
	b.uptime = generation.Instant{Boot: "boot-2", Since: time.Second}
	want("on another boot", new(0))
	b.uptime = start
	uptime := b.applies.realizer.Uptime
	b.applies.realizer.Uptime = func() (generation.Instant, error) { return generation.Instant{}, errors.New("no clock") }
	want("with an unreadable clock", new(0))
	b.applies.realizer.Uptime = uptime
	if got := b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK); got.RemainingSeconds != nil {
		t.Errorf("the answer to the confirmation says %d", *got.RemainingSeconds)
	}
	want("confirmed", nil)
	b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK)
	if got := b.decode(b.call(http.MethodPost, appliesPath+"/2/rollback", ""), http.StatusOK); got.RemainingSeconds != nil {
		t.Errorf("the answer to the rollback says %d", *got.RemainingSeconds)
	}
	want("rolled back", nil)
	for _, state := range []string{generation.Activating, generation.Failed} {
		if got := b.applies.view(generation.Generation{State: generation.State{State: state}}).RemainingSeconds; got != nil {
			t.Errorf("%s: %d", state, *got)
		}
	}
}

func describeSeconds(s *int) string {
	if s == nil {
		return "nothing"
	}
	return strconv.Itoa(*s)
}

// The list says the head is unapplied when it differs from the live generation's saved version in something an apply
// realizes, and not when only a notification channel was saved since.
func TestAppliesListSaysWhetherTheHeadIsUnapplied(t *testing.T) {
	b := newApplyBench(t)
	unapplied := func() bool {
		t.Helper()
		var list struct {
			Pointers  map[string]*string `json:"pointers"`
			Unapplied *bool              `json:"unapplied"`
		}
		w := b.call(http.MethodGet, "/api/v1/applies", "")
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Unapplied == nil {
			t.Fatalf("list = %s", w.Body)
		}
		return *list.Unapplied
	}
	b.saved = map[config.Version]string{"0": b.declaration} // realized alike, but the factory network is no apply
	if !unapplied() {
		t.Fatal("saved version 7 over the factory network is not unapplied")
	}
	b.decode(b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusOK)
	if unapplied() {
		t.Fatal("the applied head is unapplied")
	}
	b.mu.Lock()
	b.saved["7"] = b.declaration
	b.head, b.declaration = "8", strings.Replace(b.declaration, "{", `{"notifications":{"channels":[{"id":"c"}]},`, 1)
	b.mu.Unlock()
	if unapplied() {
		t.Fatal("a saved channel needs an apply")
	}
	b.mu.Lock()
	b.head, b.declaration = "9", `{}`
	b.mu.Unlock()
	if !unapplied() {
		t.Fatal("a changed declaration needs no apply")
	}
	b.mu.Lock()
	b.head, b.declaration = "7", b.saved["7"]
	b.mu.Unlock()
	if unapplied() {
		t.Fatal("the live head is unapplied")
	}
	b.mu.Lock()
	b.head = "0" // which needs no apply over the factory network
	b.mu.Unlock()
	pointers := filepath.Join(generation.Dir(b.state), "pointers.json")
	if err := os.WriteFile(pointers, []byte(`{"confirmed":null,"lastKnownGood":null,"pending":null,"live":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !unapplied() {
		t.Fatal("a live generation that is not listed runs nothing unknown")
	}
}

func TestApplyStagesInitialIdentityRevision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("authorization pending requires root")
	}
	b := newApplyBench(t)
	b.identities.revision = 0
	got := b.decode(b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusOK)
	if got.ID != "1" || got.State != generation.Awaiting {
		t.Fatalf("apply = %+v", got)
	}
	lock, err := authz.Acquire(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if pending, found, err := lock.Pending(); err != nil || found {
		t.Fatalf("activation left authorization pending %+v err=%v", pending, err)
	}
	g, err := generation.Read(generation.Dir(b.state), 1)
	if err != nil || g.IdentityRevision != 0 {
		t.Fatalf("generation revision=%d err=%v", g.IdentityRevision, err)
	}
}

func TestApplyRequestValidation(t *testing.T) {
	b := newApplyBench(t)
	for _, body := range []string{
		``, `{`, `[]`, `{"takeover":true}`, `{"savedVersion":7}`, `{"savedVersion":"07"}`, `{"savedVersion":""}`,
		`{"savedVersion":"7","confirmTimeoutSeconds":29}`, `{"savedVersion":"7","confirmTimeoutSeconds":601}`,
		`{"savedVersion":"7","confirmTimeoutSeconds":"60"}`, `{"savedVersion":"7","force":true}`,
		`{"savedVersion":"7"} {}`, `{"savedVersion":"7","pad":"` + strings.Repeat("x", 4096) + `"}`, `{"savedVersion":"7","takeover":false}`,
	} {
		assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", body), http.StatusBadRequest, "INVALID_REQUEST")
	}
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", `{"savedVersion":"6"}`), http.StatusPreconditionFailed, "PRECONDITION_FAILED")
	if len(b.calls) != 0 || len(b.numbered()) != 0 {
		t.Fatalf("a rejected request reached the host: %q %q", b.calls, b.numbered())
	}
	if got := b.apply(`{"savedVersion":"7","confirmTimeoutSeconds":30}`); got.ConfirmTimeoutSeconds != 30 || b.calls[0] != "arm 1 90" {
		t.Fatalf("apply = %+v, calls = %q", got, b.calls)
	}
}

func TestApplyRefusedStoresNothing(t *testing.T) {
	b := newApplyBench(t)
	b.noBootUnit = true
	w := b.call(http.MethodPost, "/api/v1/applies", applyBody)
	assertAPIError(t, w, http.StatusUnprocessableEntity, "APPLY_REFUSED")
	var body struct {
		Error struct {
			Findings []struct{ Severity, Code, Path, Message string } `json:"findings"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Error.Findings) != 1 || body.Error.Findings[0].Code != "BOOT_UNIT_DISABLED" {
		t.Fatalf("findings = %s", w.Body)
	}
	if len(b.calls) != 0 || len(b.numbered()) != 0 || len(b.stored) != 0 {
		t.Fatalf("a refused apply left %q %q %v", b.calls, b.numbered(), b.stored)
	}
}

func TestApplyWhenRealizeCannotRun(t *testing.T) {
	b := newApplyBench(t)
	b.armErr = errors.New("systemd-run failed")
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusServiceUnavailable, "REALIZE_UNAVAILABLE")
	if !slices.Equal(b.calls, []string{"arm 1 180"}) {
		t.Fatalf("calls = %q; nothing may change without a timer", b.calls)
	}
	if got := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), 200); got.State != generation.Failed || (got.Reason == nil || got.Reason.Key != generation.ReasonNeverStarted) {
		t.Fatalf("apply = %+v", got)
	}

	b.armErr, b.skip, b.calls = nil, true, nil
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusServiceUnavailable, "REALIZE_UNAVAILABLE")
	// Whether the unit ran is unknown here, so the timer stays: it does nothing if there is nothing to undo.
	if !slices.Equal(b.calls, []string{"arm 2 180", "activate 2"}) {
		t.Fatalf("calls = %q", b.calls)
	}

	b.hostDown, b.calls = true, nil
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE")
	if len(b.calls) != 0 {
		t.Fatalf("calls = %q", b.calls)
	}
}

func TestApplyFailedActivationDisarms(t *testing.T) {
	b := newApplyBench(t)
	// The gates read the host before the change; only afterwards does networkd fail to bind.
	b.beforeVerb = func() { b.unbound = true }
	got := b.apply(applyBody)
	if got.State != generation.Failed || got.Reason == nil || got.Deadline != nil {
		t.Fatalf("apply = %+v", got)
	}
	if !slices.Equal(b.calls, []string{"arm 1 180", "activate 1", "disarm 1"}) {
		t.Fatalf("calls = %q", b.calls)
	}
	b.unbound = false
	if files := b.netFiles("*"); len(files) != 0 {
		t.Fatalf("the generation's files were left: %v", files)
	}
}

// While realize checks a generation, before it writes the generation's state, the generation reads as activating, not as
// one that never started (#600).
func TestApplyStartingGenerationReadsActivating(t *testing.T) {
	b := newApplyBench(t)
	var shown, listed string
	b.beforeVerb = func() {
		shown = b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), http.StatusOK).State
		var list struct {
			Items []applyReply `json:"items"`
		}
		if err := json.Unmarshal(b.call(http.MethodGet, "/api/v1/applies", "").Body.Bytes(), &list); err != nil || len(list.Items) != 1 {
			t.Fatalf("list = %v, %v", list, err)
		}
		listed = list.Items[0].State
	}
	b.skip = true // the unit never runs: afterwards the generation never started
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusServiceUnavailable, "REALIZE_UNAVAILABLE")
	if shown != generation.Activating || listed != generation.Activating {
		t.Fatalf("while starting: shown %q, listed %q", shown, listed)
	}
	if got := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), http.StatusOK); got.State != generation.Failed {
		t.Fatalf("after = %+v", got)
	}
}

// Only a generation that still reads as never started reads as activating while it starts: one realize has written
// a state for shows that state.
func TestStartingGenerationKeepsTheStateRealizeWrote(t *testing.T) {
	h := &appliesHandler{}
	h.starting.Store(3)
	for _, state := range []generation.State{{State: generation.Awaiting}, {State: generation.Failed, Reason: msg.New(generation.ReasonNeverStarted)}} {
		got := h.view(generation.Generation{Manifest: generation.Manifest{ID: 3}, State: state}).State
		if want := map[string]string{generation.Awaiting: generation.Awaiting, generation.Failed: generation.Activating}[state.State]; got != want {
			t.Fatalf("%s reads %s, want %s", state.State, got, want)
		}
	}
}

// An apply that stops before realize runs tells clients again, so none keeps showing it as activating.
func TestApplyStoppedBeforeRealizeIsAnnouncedAgain(t *testing.T) {
	b := newApplyBench(t)
	b.armErr = errors.New("no timer")
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", applyBody), http.StatusServiceUnavailable, "REALIZE_UNAVAILABLE")
	if !slices.Equal(b.stored, []int{1, 1}) {
		t.Fatalf("announced %v", b.stored)
	}
	if got := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), http.StatusOK); got.State != generation.Failed {
		t.Fatalf("after = %+v", got)
	}
}

func TestApplySurvivesClientDisconnect(t *testing.T) {
	b := newApplyBench(t)
	b.block = make(chan struct{})
	ctx, cancel := context.WithCancel(rootRequest(http.MethodPost, "/").Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/applies", strings.NewReader(applyBody)).WithContext(ctx)
		b.h.ServeHTTP(httptest.NewRecorder(), r)
	}()
	for {
		b.mu.Lock()
		started := len(b.calls) == 2
		b.mu.Unlock()
		if started {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel() // the SSH session carrying the CLI drops
	close(b.block)
	<-done
	if got := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), 200); got.State != generation.Awaiting {
		t.Fatalf("the apply died with its client: %+v", got)
	}
}

func TestConfirmAndLateTimer(t *testing.T) {
	b := newApplyBench(t)
	b.apply(applyBody)
	got := b.decode(b.call(http.MethodPost, "/api/v1/applies/1/confirmation", ""), 200)
	if got.State != generation.Confirmed || got.Reason != nil {
		t.Fatalf("apply = %+v", got)
	}
	if !slices.Equal(b.calls[2:], []string{"confirm 1", "disarm 1"}) {
		t.Fatalf("calls = %q", b.calls)
	}
	// The timer could not be stopped and fires anyway.
	if err := b.Realize(t.Context(), "rollback", 1, "deadline"); err != nil {
		t.Fatal(err)
	}
	if got := b.decode(b.call(http.MethodGet, "/api/v1/applies/1", ""), 200); got.State != generation.Confirmed {
		t.Fatalf("a late timer undid a confirmation: %+v", got)
	}
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies/1/confirmation", ""), http.StatusConflict, "APPLY_NOT_AWAITING")
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies/1/rollback", ""), http.StatusConflict, "APPLY_NOT_AWAITING")

	// The next apply runs on top of the confirmed generation and names it as previous.
	second := b.apply(applyBody)
	if second.ID != "2" || second.State != generation.Awaiting || second.Previous == nil || *second.Previous != "1" {
		t.Fatalf("second apply = %+v", second)
	}
}

// A refused confirmation or rollback says why in words, never by the name of a state: after the window it says that the
// time to confirm has ended, and whether the rollback has run (#655).
func TestRefusedFinishSaysWhy(t *testing.T) {
	const (
		ended      = "The time to confirm apply 1 has ended; it is being rolled back."
		rolledBack = "The time to confirm apply 1 has ended; it was rolled back."
		settled    = "Apply 1 no longer awaits confirmation and can no longer be changed."
		unfinished = "Apply 1 could not be changed; try again in a moment."
	)
	endWindow := func(b *applyBench) { b.uptime.Since += 125 * time.Second }
	deadline := func(b *applyBench) {
		endWindow(b)
		if err := b.realizer().Rollback(b.t.Context(), 1, "deadline"); err != nil {
			b.t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, action, message string
		prepare               func(*applyBench)
	}{
		{"confirmed after the window, before the rollback", "confirmation", ended, endWindow},
		{"confirmed after the rollback", "confirmation", rolledBack, deadline},
		{"confirmed while the rollback runs first", "confirmation", rolledBack, func(b *applyBench) {
			b.beforeVerb = func() { deadline(b) }
		}},
		{"confirmed after a rollback on request", "confirmation", settled, func(b *applyBench) {
			b.decode(b.call(http.MethodPost, appliesPath+"/1/rollback", ""), http.StatusOK)
		}},
		{"confirmed twice", "confirmation", settled, func(b *applyBench) {
			b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
		}},
		{"confirmed inside the window, without realize", "confirmation", unfinished, func(b *applyBench) { b.skip = true }},
		{"rolled back after the rollback", "rollback", settled, deadline},
		{"rolled back after the window, without realize", "rollback", unfinished, func(b *applyBench) { endWindow(b); b.skip = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newApplyBench(t)
			b.apply(applyBody)
			tc.prepare(b)
			w := b.call(http.MethodPost, appliesPath+"/1/"+tc.action, "")
			assertAPIError(t, w, http.StatusConflict, "APPLY_NOT_AWAITING")
			var body errorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error.Message != tc.message {
				t.Fatalf("message = %q, %v; want %q", body.Error.Message, err, tc.message)
			}
		})
	}
}

func TestEarlyRollback(t *testing.T) {
	b := newApplyBench(t)
	b.apply(applyBody)
	got := b.decode(b.call(http.MethodPost, "/api/v1/applies/1/rollback", ""), 200)
	if got.State != generation.RolledBack || (got.Reason == nil || got.Reason.Key != generation.ReasonRequested) {
		t.Fatalf("apply = %+v", got)
	}
	if !slices.Equal(b.calls[2:], []string{"rollback 1 requested", "disarm 1"}) {
		t.Fatalf("calls = %q", b.calls)
	}
	if files := b.netFiles("*"); len(files) != 0 {
		t.Fatalf("files = %v", files)
	}
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies/1/confirmation", ""), http.StatusConflict, "APPLY_NOT_AWAITING")
}

func TestAppliesRouting(t *testing.T) {
	b := newApplyBench(t)
	b.apply(applyBody)
	for _, path := range []string{"/0", "/-1", "/+1", "/01", "/abc", "/99999999999999999999", "/1/unknown", "/2", "/1/confirmation/x", "/"} {
		assertAPIError(t, b.call(http.MethodGet, "/api/v1/applies"+path, ""), http.StatusNotFound, "NOT_FOUND")
	}
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies/2/confirmation", ""), http.StatusNotFound, "NOT_FOUND")
	for _, route := range []struct{ method, path, allow string }{
		{http.MethodDelete, "/api/v1/applies", "GET, HEAD, POST"},
		{http.MethodPost, "/api/v1/applies/1", "GET, HEAD"},
		{http.MethodGet, "/api/v1/applies/1/confirmation", "POST"},
		{http.MethodPut, "/api/v1/applies/1/rollback", "POST"},
	} {
		w := b.call(route.method, route.path, "")
		assertAPIError(t, w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		if w.Header().Get("Allow") != route.allow {
			t.Fatalf("%s %s: Allow = %q", route.method, route.path, w.Header().Get("Allow"))
		}
	}
}

func TestAppliesRequireRoot(t *testing.T) {
	b := newApplyBench(t)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/applies"}, {http.MethodGet, "/api/v1/applies"}, {http.MethodGet, "/api/v1/applies/1"},
		{http.MethodPost, "/api/v1/applies/1/confirmation"}, {http.MethodPost, "/api/v1/applies/1/rollback"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(route.method, route.path, strings.NewReader(applyBody))
		b.h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 1000, verified: true})))
		assertAPIError(t, w, http.StatusForbidden, "FORBIDDEN")
	}
	if b.reads != 0 || len(b.calls) != 0 || len(b.numbered()) != 0 {
		t.Fatalf("an unauthorized peer reached the store, host or runner: reads=%d calls=%q", b.reads, b.calls)
	}
}

func TestSystemdRunnerUnitNamesAreDistinct(t *testing.T) {
	var argv [][]string
	runner := systemdRunner{stateDir: "/srv/state", busSocket: "/run/andaru/bus.sock", exec: func(_ context.Context, name string, args ...string) error {
		argv = append(argv, append([]string{name}, args...))
		return nil
	}}
	if err := runner.Arm(t.Context(), 3, 180); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"activate", "confirm"} {
		if err := runner.Realize(t.Context(), verb, 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := runner.Realize(t.Context(), "rollback", 3, "requested"); err != nil {
		t.Fatal(err)
	}
	runner.Disarm(t.Context(), 3)
	units := map[string]bool{}
	for i, call := range argv[:4] {
		runtime := "RuntimeMaxSec=180"
		if i == 0 || i == 3 { // the timer's rollback and the requested one, which may try two generations
			runtime = "RuntimeMaxSec=200"
		}
		// Each verb, the timer's rollback too, tells the bus of the apply's new state.
		bus := slices.Index(call, "--bus-socket")
		if call[0] != "/usr/bin/systemd-run" || !slices.Contains(call, "--collect") || !slices.Contains(call, runtime) || !slices.Contains(call, "OOMPolicy=continue") || bus < 0 || call[bus+1] != "/run/andaru/bus.sock" {
			t.Fatalf("argv = %q", call)
		}
		i := slices.IndexFunc(call, func(a string) bool { return strings.HasPrefix(a, "--unit=") })
		// systemd refuses a transient unit whose name is loaded: the armed timer's service must not block an early rollback.
		if i < 0 || units[call[i]] {
			t.Fatalf("unit name missing or reused: %q", call)
		}
		units[call[i]] = true
	}
	arm := strings.Join(argv[0], " ")
	// A rollback that fails once (lock held, /run full) must be tried again: nothing else will undo the change.
	if !strings.Contains(arm, "-p Restart=on-failure -p RestartSec=10") || !strings.Contains(arm, "--unit=andaru-rollback-3 --on-active=180 --timer-property=AccuracySec=1s") || !strings.HasSuffix(arm, "/usr/bin/andaru realize --state-dir /srv/state --bus-socket /run/andaru/bus.sock rollback 3 deadline") {
		t.Fatalf("arm = %q", arm)
	}
	if early := strings.Join(argv[3], " "); !strings.Contains(early, " --wait ") || !strings.HasSuffix(early, "/usr/bin/andaru realize --state-dir /srv/state --bus-socket /run/andaru/bus.sock rollback 3 requested") {
		t.Fatalf("early rollback = %q", early)
	}
	if !slices.Equal(argv[4], []string{"/usr/bin/systemctl", "stop", "andaru-rollback-3.timer"}) {
		t.Fatalf("disarm = %q", argv[4])
	}
	// A verb on no generation names none, and its unit is its run's alone: one stuck does not block the next.
	for range 2 {
		if err := runner.Realize(t.Context(), "aliases", 0); err != nil {
			t.Fatal(err)
		}
	}
	unit := regexp.MustCompile(` --unit=(andaru-realize-aliases-[0-9]+) `)
	first, second := unit.FindStringSubmatch(strings.Join(argv[5], " ")), unit.FindStringSubmatch(strings.Join(argv[6], " "))
	if first == nil || second == nil || first[1] == second[1] || !strings.HasSuffix(strings.Join(argv[5], " "), "--bus-socket /run/andaru/bus.sock aliases") {
		t.Fatalf("aliases = %q, %q", argv[5], argv[6])
	}
	// The reset's idle check still sees it.
	if ok, _ := path.Match("andaru-realize-*.service", first[1]+".service"); !ok {
		t.Fatalf("%s escapes the reset's idle check", first[1])
	}
	// cert-sync's unit is one, collected when it ends however it ends: while a run the engine gave up on is loaded,
	// the next is refused rather than run beside it, and a wedged one is killed in time.
	for range 2 {
		if err := runner.Realize(t.Context(), "cert-sync", 0, "/run/andaru/cert-sync-1.json"); err != nil {
			t.Fatal(err)
		}
	}
	for _, call := range argv[7:9] {
		if got := strings.Join(call, " "); got != "/usr/bin/systemd-run --quiet --wait --collect --unit=andaru-realize-cert-sync -p RuntimeMaxSec=180 -p OOMPolicy=continue /usr/bin/andaru realize --state-dir /srv/state --bus-socket /run/andaru/bus.sock cert-sync /run/andaru/cert-sync-1.json" {
			t.Fatalf("cert-sync = %q", got)
		}
	}
}

func TestOpenAPIDescribesApplies(t *testing.T) {
	var doc struct {
		Info  struct{ Version string }
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != "0.4.0-dev" {
		t.Fatalf("version = %q", doc.Info.Version)
	}
	for path, methods := range map[string][]string{
		"/api/v1/applies": {"get", "post"}, "/api/v1/applies/{id}": {"get"},
		"/api/v1/applies/{id}/confirmation": {"post"}, "/api/v1/applies/{id}/rollback": {"post"},
	} {
		for _, method := range methods {
			if doc.Paths[path][method] == nil {
				t.Fatalf("%s %s is not described", method, path)
			}
		}
	}
}

func TestApplyKeepsTimerWhileActivationIsUnresolved(t *testing.T) {
	b := newApplyBench(t)
	// Activation failed and could not put the old files back: the generation stays pending and only the timer can undo it.
	b.stuck = true
	got := b.apply(applyBody)
	if got.State != generation.Activating {
		t.Fatalf("apply = %+v", got)
	}
	if !slices.Equal(b.calls, []string{"arm 1 180", "activate 1"}) {
		t.Fatalf("calls = %q; the timer is the only thing left that can restore the host", b.calls)
	}
}

func (b *applyBench) callPrincipal(method, path string, principal identity.Principal) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.callPrincipalWith(method, path, "", principal)
}

func (b *applyBench) applyAs(principal identity.Principal) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.callPrincipalWith(http.MethodPost, appliesPath, applyBody, principal)
}

func (b *applyBench) callPrincipalWith(method, path, body string, principal identity.Principal) *httptest.ResponseRecorder {
	b.t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request = request.WithContext(withVerifiedPrincipal(request.Context(), principal, "192.0.2.2"))
	response := httptest.NewRecorder()
	b.h.ServeHTTP(response, request)
	return response
}

func (b *applyBench) authorizationState() authz.State {
	b.t.Helper()
	if os.Geteuid() != 0 {
		b.t.Skip("authorization state requires root")
	}
	lock, err := authz.Acquire(b.t.Context(), b.state)
	if err != nil {
		b.t.Fatal(err)
	}
	defer lock.Close()
	state, err := lock.Read()
	if err != nil {
		b.t.Fatal(err)
	}
	return state
}

func TestUnchangedAuthorizationAllowsTokenConfirmation(t *testing.T) {
	b := newApplyBench(t)
	first := b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
	second := b.apply(applyBody)
	token := identity.Principal{
		Account: identity.Account{ID: "00000000-0000-4000-8000-000000000001", Kind: identity.Service, Enabled: true},
		Actor:   authz.Actor{Kind: authz.ActorToken, ID: strings.Repeat("A", 22)}, Capabilities: []authz.Capability{authz.ConfigurationConfirm},
	}
	response := b.callPrincipal(http.MethodPost, appliesPath+"/"+second.ID+"/confirmation", token)
	if response.Code != http.StatusOK {
		t.Fatalf("unchanged authorization token confirmation status=%d body=%s", response.Code, response.Body)
	}
}

const roleTestAccount = "00000000-0000-4000-8000-000000000001"

// roleTestSession is a signed-in session with these capabilities.
func roleTestSession(capabilities ...authz.Capability) identity.Principal {
	return identity.Principal{
		Account: identity.Account{ID: roleTestAccount, Kind: identity.Human, Enabled: true},
		Actor:   authz.Actor{Kind: authz.ActorAccount, ID: roleTestAccount}, SessionSelector: "s", Capabilities: capabilities,
	}
}

func operatorRole(capabilities ...authz.Capability) []authz.Role {
	return []authz.Role{{ID: "rol_00000001-0000-4000-8000-000000000001", Name: "Operator", Capabilities: capabilities}}
}

// audited gives the bench a security audit, which holds its refusals.
func (b *applyBench) audited(t *testing.T) *audit.Store {
	t.Helper()
	audits, err := audit.Open(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	b.coordinator.audits = audits
	return audits
}

// Whoever applies changed roles puts them to work at once, before anyone confirms them: it takes what saving them does.
func TestApplyingChangedRolesTakesASessionWithUsersManage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the audit store requires root")
	}
	manager := roleTestSession(authz.ConfigurationApply, authz.UsersManage)
	token := roleTestSession(authz.Catalog()...)
	token.Actor, token.SessionSelector = authz.Actor{Kind: authz.ActorToken, ID: strings.Repeat("A", 22)}, ""
	others := map[string]identity.Principal{"a session without users.manage": roleTestSession(authz.ConfigurationApply), "a token": token}
	plain, raised := operatorRole(authz.ConfigurationApply), operatorRole(authz.ConfigurationApply, authz.UsersManage)
	// applied is a bench on which root applied and confirmed these roles, as version 6 of the configuration.
	applied := func(t *testing.T, roles []authz.Role) *applyBench {
		b := newApplyBench(t)
		b.head, b.roles = "6", roles
		b.liveRoles = func(v config.Version) ([]authz.Role, error) {
			if v != "6" {
				return b.roles, nil
			}
			return roles, nil
		}
		first := b.apply(`{"savedVersion":"6"}`)
		b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
		b.head = "7"
		return b
	}
	refused := func(t *testing.T, b *applyBench, status int, key msg.Key) {
		t.Helper()
		audits := b.audited(t)
		calls, stored := len(b.calls), len(b.numbered())
		for who, principal := range others {
			if w := b.applyAs(principal); w.Code != status || !strings.Contains(w.Body.String(), string(key)) {
				t.Fatalf("%s: %d %s", who, w.Code, w.Body)
			}
		}
		if len(b.calls) != calls || len(b.numbered()) != stored {
			t.Fatalf("a refused apply left %q %q", b.calls[calls:], b.numbered())
		}
		want := 0
		if status == http.StatusForbidden {
			want = len(others)
		}
		if denied := len(denials(t, audits)); denied != want {
			t.Fatalf("answered %d and audited %d refusals, want %d", status, denied, want)
		}
	}

	for name, c := range map[string]struct {
		bench func(*testing.T) *applyBench
		saved []authz.Role
	}{
		"added over the factory network": {newApplyBench, raised},
		"added over a live generation":   {func(t *testing.T) *applyBench { return applied(t, nil) }, raised},
		"a live role given users.manage": {func(t *testing.T) *applyBench { return applied(t, plain) }, raised},
		"a live role removed":            {func(t *testing.T) *applyBench { return applied(t, plain) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := c.bench(t)
			b.roles = c.saved
			b.noBootUnit = true // a refused role change says so first, not what else keeps the host from applying it
			refused(t, b, http.StatusForbidden, applyRolesForbidden)
			b.noBootUnit = false
			g := b.decode(b.applyAs(manager), http.StatusOK)
			// Undoing it takes no users.manage: someone may need it to get their network back.
			b.decode(b.callPrincipal(http.MethodPost, appliesPath+"/"+g.ID+"/rollback", roleTestSession(authz.ConfigurationApply)), http.StatusOK)
		})
	}
	// Whether they changed is unknown, so nobody else is told that they did.
	t.Run("live roles unreadable", func(t *testing.T) {
		b := applied(t, plain)
		b.roles, b.liveRoles = raised, func(config.Version) ([]authz.Role, error) { return nil, errors.New("disk error") }
		refused(t, b, http.StatusServiceUnavailable, applyRealizeUnavailable)
		b.decode(b.applyAs(manager), http.StatusOK)
	})
	for who, principal := range others {
		t.Run("unchanged, "+who, func(t *testing.T) {
			b := newApplyBench(t)
			b.decode(b.applyAs(principal), http.StatusOK) // over the factory network, whose custom roles are none
			b = applied(t, plain)
			b.decode(b.applyAs(principal), http.StatusOK)
		})
	}
}

const (
	sshKeyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g a@b"
	sshKeyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAfHh0cGxoZGBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIB c@d"
)

// withSSH is standbyDeclaration with these SSH settings.
func withSSH(enabled bool, keys ...string) string {
	list, _ := json.Marshal(append([]string{}, keys...))
	return strings.Replace(standbyDeclaration, `"management":{`, `"management":{"ssh":{"enabled":`+strconv.FormatBool(enabled)+`,"port":22,"passwords":true,"keys":`+string(list)+`},`, 1)
}

// adminSession is principal as the account admin, whose password is the console's.
func adminSession(principal identity.Principal) identity.Principal {
	principal.Account.Login, principal.Account.RoleIDs = identity.AdminLogin, []string{authz.AdministratorRoleID}
	return principal
}

// An SSH key opens a shell as soon as the apply is live, before anyone confirms it, and no rollback ends that session
// (#741): applying one that is not live takes admin's own session or root, whoever saved it.
func TestApplyingANewSSHKeyTakesTheAdminUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the audit store requires root")
	}
	admin := adminSession(roleTestSession(authz.ConfigurationApply))
	token := adminSession(roleTestSession(authz.Catalog()...))
	token.Actor, token.SessionSelector = authz.Actor{Kind: authz.ActorToken, ID: strings.Repeat("A", 22)}, ""
	administrator := roleTestSession(authz.Catalog()...)
	administrator.Account.Login, administrator.Account.RoleIDs = "other", []string{authz.AdministratorRoleID}
	demoted := roleTestSession(authz.ConfigurationApply, authz.UsersManage)
	demoted.Account.Login = identity.AdminLogin
	others := map[string]identity.Principal{
		"a session with configuration.apply":   roleTestSession(authz.ConfigurationApply),
		"another administrator":                administrator,
		"a token of admin":                     token,
		"admin without the administrator role": demoted,
	}
	// applied is a bench on which root applied and confirmed this declaration.
	applied := func(t *testing.T, declaration string) *applyBench {
		b, _ := standbyBench(t)
		b.declaration = declaration
		first := b.apply(applyBody)
		b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
		return b
	}
	factory := func(t *testing.T, _ string) *applyBench { b, _ := standbyBench(t); return b }
	for name, c := range map[string]struct {
		bench       func(*testing.T, string) *applyBench
		live, saved string
		refused     bool
	}{
		"a key over the factory network": {factory, "", withSSH(true, sshKeyA), true},
		"a first key":                    {applied, withSSH(true), withSSH(true, sshKeyA), true},
		"another key":                    {applied, withSSH(true, sshKeyA), withSSH(true, sshKeyA, sshKeyB), true},
		"a key replaced":                 {applied, withSSH(true, sshKeyA), withSSH(true, sshKeyB), true},
		"a key with another comment":     {applied, withSSH(true, sshKeyA), withSSH(true, sshKeyA+"x"), true},
		"SSH turned on with a key":       {applied, withSSH(false, sshKeyA), withSSH(true, sshKeyA), true},
		"unchanged":                      {applied, withSSH(true, sshKeyA), withSSH(true, sshKeyA), false},
		"keys in another order":          {applied, withSSH(true, sshKeyA, sshKeyB), withSSH(true, sshKeyB, sshKeyA), false},
		"a key removed":                  {applied, withSSH(true, sshKeyA, sshKeyB), withSSH(true, sshKeyB), false},
		"a key saved while SSH is off":   {applied, withSSH(false), withSSH(false, sshKeyA), false},
		"SSH turned on without a key":    {applied, withSSH(false), withSSH(true), false},
	} {
		t.Run(name, func(t *testing.T) {
			if !c.refused {
				for who, principal := range others {
					b := c.bench(t, c.live)
					b.declaration = c.saved
					if w := b.applyAs(principal); w.Code != http.StatusOK {
						t.Fatalf("%s: %d %s", who, w.Code, w.Body)
					}
				}
				return
			}
			b := c.bench(t, c.live)
			b.declaration = c.saved
			b.noBootUnit = true // a refused key says so first, not what else keeps the host from applying it
			audits := b.audited(t)
			calls, stored := len(b.calls), len(b.numbered())
			for who, principal := range others {
				if w := b.applyAs(principal); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(applySSHKeysForbidden)) {
					t.Fatalf("%s: %d %s", who, w.Code, w.Body)
				}
			}
			if len(b.calls) != calls || len(b.numbered()) != stored {
				t.Fatalf("a refused apply left %q %q", b.calls[calls:], b.numbered())
			}
			if denied := len(denials(t, audits)); denied != len(others) {
				t.Fatalf("audited %d refusals, want %d", denied, len(others))
			}
			b.noBootUnit = false
			g := b.decode(b.applyAs(admin), http.StatusOK)
			// Undoing it takes only configuration.apply: it brings back what was live.
			b.decode(b.callPrincipal(http.MethodPost, appliesPath+"/"+g.ID+"/rollback", roleTestSession(authz.ConfigurationApply)), http.StatusOK)
			// What a rollback took away is not live any more.
			if w := b.applyAs(administrator); w.Code != http.StatusForbidden {
				t.Fatalf("applied again after the rollback: %d %s", w.Code, w.Body)
			}
			b.apply(applyBody) // root
		})
	}
	// A switch to standby keeps SSH and its keys, and any administrator can make one.
	t.Run("a switch to standby", func(t *testing.T) {
		b, role := standbyBench(t)
		b.declaration = withSSH(true, sshKeyA)
		b.audited(t)
		to := func(principal identity.Principal) *httptest.ResponseRecorder {
			r, w := httptest.NewRequest(http.MethodPut, "/api/v1/sync/role", nil), httptest.NewRecorder()
			if _, err := b.applies.applyStandby(w, r.WithContext(withVerifiedPrincipal(r.Context(), principal, "192.0.2.2")), func() error { return role.setRole(syncRoleStandby) }); err != nil {
				t.Fatal(err)
			}
			return w
		}
		if w := to(administrator); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(applySSHKeysForbidden)) || role.standby() || len(b.calls) != 0 {
			t.Fatalf("another administrator: %d %s, standby %v, calls %q", w.Code, w.Body, role.standby(), b.calls)
		}
		if w := to(admin); w.Body.Len() != 0 || !role.standby() {
			t.Fatalf("admin: %s, standby %v", w.Body, role.standby())
		}
	})
}

// filterDeclaration is the uplink with a starter rule, outbound NAT and management on its segment.
var filterDeclaration = strings.TrimSuffix(uplinkDeclaration, "}") + `,
"aliases":{"addresses":[],"ports":[{"id":"svc_00000001-0000-4000-8000-000000000001","name":"ping","protocol":"icmp","types":["echo-request"]}]},
"rules":[{"id":"rul_00000001-0000-4000-8000-000000000001","name":"ping","enabled":true,"action":"accept","from":{"zones":["zon_00000001-0000-4000-8000-000000000001"],"addresses":[]},"to":{"zones":["zon_firewall"],"addresses":[]},"ports":["svc_00000001-0000-4000-8000-000000000001"],"log":false}],
"nat":{"outbound":{"mode":"automatic"}},
"management":{"segment":"seg_00000001-0000-4000-8000-000000000001"}}`

func TestFilterGates(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(b *applyBench)
		code string
	}{
		"ufw.service enabled": {func(b *applyBench) { b.facts.FilterUnits = []string{"ufw.service"} }, "FOREIGN_FILTER"},
		// Nothing masks nftables.service: enabled, it would flush Andaru's filter.
		"nftables.service enabled": {func(b *applyBench) { b.facts.FilterUnits = []string{"nftables.service"} }, "FOREIGN_FILTER"},
		"nft missing":              {func(b *applyBench) { b.facts.NftTool = false }, "TOOL_MISSING"},
		"no management": {func(b *applyBench) {
			b.declaration = strings.Replace(b.declaration, `,
"management":{"segment":"seg_00000001-0000-4000-8000-000000000001"}`, "", 1)
		}, "MANAGEMENT_REQUIRED"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newApplyBench(t)
			b.declaration, b.facts.NftTool = filterDeclaration, true
			tc.edit(b)
			w := b.call(http.MethodPost, "/api/v1/applies", applyBody)
			var body struct {
				Error struct {
					Findings []struct{ Code string } `json:"findings"`
				} `json:"error"`
			}
			if w.Code != http.StatusUnprocessableEntity || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
				!slices.ContainsFunc(body.Error.Findings, func(f struct{ Code string }) bool { return f.Code == tc.code }) {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			if len(b.calls) != 0 || len(b.numbered()) != 0 {
				t.Fatalf("a refused apply left %q %q", b.calls, b.numbered())
			}
		})
	}
}

// The live generation's digest may come from a release that computed it differently. An apply that changes no
// role keeps that digest, so it is no authorization change: no sign-out, and a token may still confirm it.
func TestUnchangedRolesKeepTheLiveDigestFromAnOlderRelease(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("authorization state requires root")
	}
	b := newApplyBench(t)
	first := b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
	legacy := strings.Repeat("ab", 32)
	path := filepath.Join(generation.Dir(b.state), first.ID, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["authorizationDigest"] = legacy
	if raw, err = json.Marshal(manifest); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := authz.Acquire(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	_, err = lock.Advance(legacy)
	lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	before := b.authorizationState()

	second := b.apply(applyBody)
	token := identity.Principal{
		Account: identity.Account{ID: "00000000-0000-4000-8000-000000000001", Kind: identity.Service, Enabled: true},
		Actor:   authz.Actor{Kind: authz.ActorToken, ID: strings.Repeat("A", 22)}, Capabilities: []authz.Capability{authz.ConfigurationConfirm},
	}
	if response := b.callPrincipal(http.MethodPost, appliesPath+"/"+second.ID+"/confirmation", token); response.Code != http.StatusOK {
		t.Fatalf("token confirmation after an upgrade status=%d body=%s", response.Code, response.Body)
	}
	if after := b.authorizationState(); after != before {
		t.Fatalf("authorization state moved from %+v to %+v though no role changed", before, after)
	}
}

// The head needs an apply only when it differs from the live generation in something an apply realizes: a saved
// notification channel does not. Over the factory network, every version but 0 needs one.
func TestRealizesIgnoresSettingsThatTakeEffectWhenSaved(t *testing.T) {
	values := map[config.Version]string{
		"0": `{"rules":[]}`,
		"1": `{"rules":[],"notifications":{"channels":[{"id":"c"}]}}`,
		"5": `{"rules":[{"id":"r1"}]}`,
		"6": `{"rules":[{"id":"r1"}],"notifications":{"channels":[{"id":"c"}]}}`,
		"7": `{"rules":[{"id":"r2"}],"notifications":{"channels":[{"id":"c"}]}}`,
	}
	for _, c := range []struct {
		head, live string // live "" is no live generation
		same       bool
	}{{"5", "5", true}, {"6", "5", true}, {"7", "5", false}, {"7", "6", false}, {"0", "", true}, {"1", "", false}, {"5", "", false}} {
		reads := 0
		read := func(_ context.Context, v *config.Version) (config.RealizationInput, error) {
			reads++
			id := config.Version(c.head)
			if v != nil {
				id = *v
			}
			return config.RealizationInput{SavedVersion: id, Value: json.RawMessage(values[id])}, nil
		}
		for _, head := range []*config.Version{nil, new(config.Version(c.head))} {
			reads = 0
			if got, err := realizes(t.Context(), read, head, config.Version(c.live)); err != nil || got != c.same {
				t.Errorf("head %s, live %q: %v, %v", c.head, c.live, got, err)
			}
			if (c.head == c.live || c.live == "") && reads > 1 {
				t.Errorf("head %s, live %q: %d reads for one version", c.head, c.live, reads)
			}
		}
	}
}

// The install seed's own apply leaves out a port the factory network gave an address; any other apply that would is
// refused (#454).
func TestApplySeedMayLeaveFactoryLinksOut(t *testing.T) {
	b := newApplyBench(t)
	b.factory, b.head, b.declaration = true, "8", `{}`
	assertAPIError(t, b.call(http.MethodPost, "/api/v1/applies", `{"savedVersion":"8"}`), http.StatusUnprocessableEntity, "APPLY_REFUSED")
	r := httptest.NewRequest(http.MethodPost, "/api/v1/applies", strings.NewReader(`{"savedVersion":"8"}`))
	r = r.WithContext(context.WithValue(rootRequest(http.MethodPost, "/").Context(), seedRequestKey{}, true))
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	b.decode(w, http.StatusOK)
}

// A standby refuses an apply by an account or a token before it renders, and one with a role that does not read
// does too; root over the socket, the console and the repair path, applies. Switched to active, the same apply goes
// through.
func TestStandbyRefusesApply(t *testing.T) {
	b := newApplyBench(t)
	role := newSyncCoordinator(t.TempDir(), nil, nil, nil)
	b.applies.standby = role.standby
	if err := role.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	as := func(kind authz.ActorKind, id string) *httptest.ResponseRecorder {
		principal := identity.Principal{
			Account: identity.Account{ID: "00000000-0000-4000-8000-000000000001", Kind: identity.Human, Enabled: true},
			Actor:   authz.Actor{Kind: kind, ID: id}, Capabilities: []authz.Capability{authz.ConfigurationApply},
		}
		r := httptest.NewRequest(http.MethodPost, appliesPath, strings.NewReader(applyBody))
		w := httptest.NewRecorder()
		b.h.ServeHTTP(w, r.WithContext(withVerifiedPrincipal(r.Context(), principal, "192.0.2.2")))
		return w
	}
	refused := func(w *httptest.ResponseRecorder) {
		t.Helper()
		assertAPIError(t, w, http.StatusConflict, "STANDBY")
		if !strings.Contains(w.Body.String(), string(applyStandby)) || b.reads != 0 || len(b.calls) != 0 || len(b.numbered()) != 0 {
			t.Fatalf("refusal %s; reads %d, calls %q, generations %q", w.Body, b.reads, b.calls, b.numbered())
		}
	}
	refused(as(authz.ActorAccount, "00000000-0000-4000-8000-000000000001"))
	refused(as(authz.ActorToken, strings.Repeat("A", 22)))
	// A role that does not read counts as a standby, for an account and not for root.
	if err := os.WriteFile(filepath.Join(role.dir, "settings.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(as(authz.ActorAccount, "00000000-0000-4000-8000-000000000001"))
	first := b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
	if err := os.Remove(filepath.Join(role.dir, "settings.json")); err != nil || role.standby() {
		t.Fatalf("not active: %v", err)
	}
	if w := as(authz.ActorAccount, "00000000-0000-4000-8000-000000000001"); w.Code != http.StatusOK {
		t.Fatalf("an active node refused the apply: %s", w.Body)
	}
}

// A switch to standby waits for the apply it may race, and is refused while an apply awaits confirmation.
func TestStandbyWaitsForNoApply(t *testing.T) {
	b, _ := standbyBench(t)
	b.applies.standby, b.applies.setActive = nil, nil
	toStandby := func(set func() error) error {
		_, err := b.applies.applyStandby(httptest.NewRecorder(), rootRequest(http.MethodPut, "/api/v1/sync/role"), set)
		return err
	}
	// An apply reading the host has stored nothing yet: the switch waits for it, then finds it awaiting confirmation.
	entered, release := make(chan struct{}), make(chan struct{})
	b.reading = func() { b.reading = nil; close(entered); <-release }
	applied := make(chan *httptest.ResponseRecorder)
	go func() { applied <- b.call(http.MethodPost, appliesPath, applyBody) }()
	<-entered
	switched, asked := make(chan error), make(chan struct{})
	go func() {
		close(asked)
		switched <- toStandby(func() error { return errors.New("switched while an apply was rendering") })
	}()
	<-asked
	close(release)
	if w := <-applied; w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	if err := <-switched; !errors.Is(err, errApplyAwaiting) {
		t.Fatalf("a switch during an apply: %v", err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	set := 0
	run := func() error { set++; return nil }
	if err := toStandby(run); err != nil || set != 1 {
		t.Fatalf("with no apply: %v, set %d", err, set)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/2/confirmation", ""), http.StatusOK)
	b.apply(applyBody)
	if err := toStandby(run); !errors.Is(err, errApplyAwaiting) || set != 1 {
		t.Fatalf("with an apply awaiting confirmation: %v, set %d", err, set)
	}
}

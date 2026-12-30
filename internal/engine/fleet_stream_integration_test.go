//go:build integration

package engine

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	npevents "github.com/andaru-project/andaru/internal/netplane/events"
)

// The fleet's event stream ends with the session or the API token it was opened with, and when that loses
// status.read; the streams of others go on.
func TestFleetStreamFollowsItsCredential(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	defer func(previous time.Duration) { eventsHeartbeat = previous }(eventsHeartbeat)
	eventsHeartbeat = 50 * time.Millisecond
	ctx := context.Background()
	stateDir := t.TempDir() + "/state"
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	store, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const password = "unique-admin-password-41"
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	reader, revision, err := store.CreateAccount(ctx, identity.CreateAccountInput{Login: "reader", DisplayName: "Reader", Kind: identity.Human, Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.SetPassword(ctx, reader.ID, revision, []byte(password), nil); err != nil {
		t.Fatal(err)
	}
	liveGenerationFixture(t, ctx, stateDir, configuration)
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	fleet, err := openFleetService(ctx, t.TempDir(), netplaneService(t), configuration, localHostSource{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fleet.Close()

	checks := &sessionChecks{Store: store, passed: make(chan string)}
	handler := &webAPI{identities: checks, configuration: configuration, stateDir: stateDir,
		coordinator: newSecurityCoordinator(store, audits, stateDir), hosts: map[string]struct{}{"router.example": {}},
		rootAPI: newHandlerWithFleet(nil, http.NotFoundHandler(), nil, nil, fleet)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
	}))
	defer server.Close()
	// The streams end with the test, before the server closes; the limit only fails a wait that never ends.
	streams, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	signIn := func(name string) (cookie, selector, secret string) {
		t.Helper()
		var login identity.LoginResult
		if err := handler.withLiveAuthorization(ctx, func(_ authz.Snapshot, epoch uint64) error {
			var loginErr error
			login, loginErr = store.AuthenticatePassword(ctx, name, password, "192.0.2.20", epoch)
			return loginErr
		}); err != nil {
			t.Fatal(err)
		}
		selector, secret, _ = splitCredential(login.SessionCookie)
		return webSessionCookie + "=" + login.SessionCookie, selector, secret
	}
	issue := func(account string) identity.IssuedToken {
		t.Helper()
		scope := []authz.Capability{authz.StatusRead}
		token, err := store.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, scope, scope, identity.TokenIssue{AccountID: account, Name: "fleet", Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	// open returns once the stream is subscribed, with a check that it delivers the event of an ID and one that waits
	// for its end.
	open := func(header, value string) (delivers func(id string), ends func(why string)) {
		t.Helper()
		r, _ := http.NewRequestWithContext(streams, http.MethodGet, server.URL+fleetEventsPath, nil)
		r.Host = "router.example"
		r.Header.Set(WebSourceHeader, "192.0.2.20")
		r.Header.Set(header, value)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("stream: %d %s", response.StatusCode, response.Header.Get("Content-Type"))
		}
		body := bufio.NewReader(response.Body)
		delivers = func(id string) {
			t.Helper()
			for {
				line, err := body.ReadString('\n')
				if err != nil {
					t.Fatalf("stream ended before %q: %v", id, err)
				}
				if strings.TrimSpace(line) == "id: "+id {
					return
				}
			}
		}
		ends = func(why string) {
			t.Helper()
			if _, err := io.Copy(io.Discard, body); err != nil {
				t.Fatalf("the stream outlived %s: %v", why, err)
			}
		}
		return delivers, ends
	}

	keptCookie, keptSelector, _ := signIn("rootadmin")
	endedCookie, endedSelector, endedSecret := signIn("rootadmin")
	readerCookie, _, _ := signIn("reader")
	keptToken, endedToken, readerToken := issue(admin.ID), issue(admin.ID), issue(reader.ID)
	keptDelivers, _ := open("Cookie", keptCookie)
	keptTokenDelivers, _ := open("Authorization", "Bearer "+keptToken.Selector+"."+keptToken.Secret)
	endedDelivers, sessionEnds := open("Cookie", endedCookie)
	readerDelivers, readerEnds := open("Cookie", readerCookie)
	tokenDelivers, tokenEnds := open("Authorization", "Bearer "+endedToken.Selector+"."+endedToken.Secret)
	readerTokenDelivers, readerTokenEnds := open("Authorization", "Bearer "+readerToken.Selector+"."+readerToken.Secret)

	fleet.bus.Publish(npevents.Event{ID: "before", Type: npevents.TopologyUpdated})
	for _, delivers := range []func(string){keptDelivers, keptTokenDelivers, endedDelivers, readerDelivers, tokenDelivers, readerTokenDelivers} {
		delivers("before")
	}

	if err = store.Logout(ctx, endedSelector, endedSecret); err != nil {
		t.Fatal(err)
	}
	sessionEnds("its session")
	if err = store.RevokeToken(ctx, endedToken.Selector); err != nil {
		t.Fatal(err)
	}
	tokenEnds("its API token")
	if revision, err = store.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.UpdateAccount(ctx, reader.ID, revision, identity.UpdateAccountInput{RoleIDs: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	// The change of roles ends the account's session, while its token goes on authenticating, without status.read.
	readerEnds("its account's roles")
	readerTokenEnds("its account's status.read")

	// The other streams have been checked since (the second check follows what the first one decided) and go on.
	for _, credential := range []string{keptSelector, keptToken.Selector} {
		for passed := 0; passed < 2; {
			select {
			case selector := <-checks.passed:
				if selector == credential {
					passed++
				}
			case <-streams.Done():
				t.Fatal("an open stream is not checked")
			}
		}
	}
	fleet.bus.Publish(npevents.Event{ID: "after", Type: npevents.TopologyUpdated})
	keptDelivers("after")
	keptTokenDelivers("after")
	if checks.activity.Load() {
		t.Fatal("an open stream counts as its session's activity")
	}
}

// sessionChecks tells a test that waits for it of each credential that passed a check, and whether any check counted
// as the session's activity.
type sessionChecks struct {
	identity.Store
	passed   chan string
	activity atomic.Bool
}

func (s *sessionChecks) AuthenticateSession(ctx context.Context, selector, secret string, epoch uint64, activity bool) (identity.Principal, error) {
	if activity {
		s.activity.Store(true)
	}
	principal, err := s.Store.AuthenticateSession(ctx, selector, secret, epoch, activity)
	s.tell(selector, err)
	return principal, err
}

func (s *sessionChecks) AuthenticateToken(ctx context.Context, selector, secret string, roles authz.Snapshot) (identity.Principal, error) {
	principal, err := s.Store.AuthenticateToken(ctx, selector, secret, roles)
	s.tell(selector, err)
	return principal, err
}

func (s *sessionChecks) tell(selector string, err error) {
	if err != nil {
		return
	}
	select {
	case s.passed <- selector:
	default:
	}
}

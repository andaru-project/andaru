package outbound

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/andaru-project/andaru/internal/acme"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/pki"
)

// An order and its result cross the bus non-durably: neither is in the bus's log.
func TestACMEOrderRoundTripIsNotDurable(t *testing.T) {
	b := newBench(t)
	results := make(chan acme.Result, 1)
	if _, err := b.bus.Subscribe(acme.ResultFilter, func(_ string, payload []byte) {
		var e struct {
			Type string
			Data acme.Result
		}
		if json.Unmarshal(payload, &e) == nil && e.Type == acme.ResultType { // not an HTTP-01 responder's readiness
			results <- e.Data
		}
	}); err != nil {
		t.Fatal(err)
	}
	b.run(&Service{})
	job := acme.Job{JobID: "j1", OrderID: "aco_1", AccountID: "aca_1", DirectoryURL: "http://127.0.0.1:1/directory", // refused at once
		Domains: []string{"edge.example.com"}, CSR: []byte{1},
		Challenge:   acme.Challenge{Type: "dns-01", DNS01: &acme.DNS01{Provider: "webhook", URL: "https://hook.example/"}}, // no HTTP-01 responder
		SecretNames: map[string]string{acme.AccountKey: "acme_key"}}
	key, _ := pki.GenerateKey("ecdsa-p256")
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	b.secrets["aco_1"] = delivery.SavedSecrets{Destination: job.Destination(),
		Values: map[string]string{"acme_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}}
	b.writeSecrets()
	send := func(job acme.Job) acme.Result {
		t.Helper()
		payload, err := bus.NewEvent(acme.JobType, "engine", job)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.bus.Publish(acme.OrderTopic("aco_1"), payload, false); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-results:
			return r
		case <-time.After(10 * time.Second):
			t.Fatal("no result")
		}
		return acme.Result{}
	}
	// The job names its account key; andaru-outbound reads it from the secrets file, and the issuer, which takes it,
	// gets as far as the directory, which does not exist.
	if r := send(job); r.JobID != "j1" || r.OrderID != "aco_1" || r.AccountID != "aca_1" || r.OK || r.Error == nil ||
		r.Error.Key == "acme.accountKeyInvalid" || strings.HasPrefix(string(r.Error.Key), "acme.secrets.") {
		t.Fatalf("result %+v", r)
	}
	// A job for another provider than the one its secrets were saved for is not given them.
	job.JobID, job.Challenge = "j2", acme.Challenge{Type: "dns-01", DNS01: &acme.DNS01{Provider: "webhook", URL: "https://elsewhere.example/"}}
	if r := send(job); r.JobID != "j2" || r.OK || r.Error == nil || r.Error.Key != "acme.secrets.otherDestination" {
		t.Fatalf("result %+v", r)
	}
	db, err := sql.Open("sqlite3", filepath.Join(b.dir, "bus.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM events WHERE topic LIKE 'acme-%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d ACME events in the bus's log", n)
	}
}

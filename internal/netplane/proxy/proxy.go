// SPDX-License-Identifier: AGPL-3.0-or-later

// Package proxy runs Netplane's drivers in a process of their own, for the engine, whose unit keeps it off the network
// (#749). The engine has the drivers of Drivers, which hand each poll and diagnostic to andaru-netplane (Serve) over a
// Unix socket. What is polled, and when, is the engine's to decide: the service connects to a device only for a job.
//
// A connection carries one job, as JSON values: the engine sends the job, the service asks about each address before it
// connects to it (reply.Dial, answered with an answer), and ends with the result. The engine closes its side to cancel.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
	"github.com/andaru-project/andaru/internal/netplane/driver/openwrt"
	"github.com/andaru-project/andaru/internal/netplane/driver/opnsense"
	"github.com/andaru-project/andaru/internal/netplane/driver/pfsense"
	"github.com/andaru-project/andaru/internal/netplane/driver/rtlplayground"
	"github.com/andaru-project/andaru/internal/netplane/driver/snmp"
	"github.com/andaru-project/andaru/internal/netplane/driver/unifi"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/secret"
)

// Socket is andaru-netplane.socket's, which systemd makes for root alone.
const Socket = "/run/andaru-netplane.sock"

const (
	// jobLimit bounds how long the service may say nothing, so that one that hangs shows as a failed poll. A long poll
	// asks as it goes: rtlplayground, whose 160 pages of 15 s at most can take longer, connects for each.
	jobLimit = 10 * time.Minute
	// maxReply bounds what the engine reads for one job: several times what the longest tables take.
	maxReply = 64 << 20
	// maxObjects and maxValues bound what a reply takes up once decoded, where a few bytes can become hundreds. An
	// object of a snapshot is at most a port or an entry of a table. The longest table is a switch's forwarding table,
	// of 4096 entries on the small switches rtlplayground reads, and 32768 on large managed ones: maxObjects is eight
	// of those, about 100 MiB of the largest object (a device). maxValues allows each 16 values, twice what an entry has.
	maxObjects = 8 * 32768
	maxValues  = 16 * maxObjects
	// maxQuestions bounds the addresses the service asks about for one job. rtlplayground connects most: once a
	// request, for up to 160 pages of the forwarding table and a few more. This allows ten addresses for each.
	maxQuestions = 2000
	// cancelWait is how long a canceled job may take to end. It is under the 5 s systemd gives the engine to stop.
	cancelWait = 2 * time.Second
)

// job is what the engine asks for: a poll of Target, or Diagnostic on it.
type job struct {
	Target     driver.TargetConfig      `json:"target"`
	Secrets    credentials              `json:"secrets"` // Target's, which holds none here
	Diagnostic *model.DiagnosticRequest `json:"diagnostic,omitempty"`
}

func newJob(cfg driver.TargetConfig, req *model.DiagnosticRequest) job {
	secrets := typed(cfg.ResolvedSecrets)
	cfg.ResolvedSecrets = nil
	return job{Target: cfg, Secrets: secrets, Diagnostic: req}
}

// credentials are a target's, by name. Their JSON has the values: it goes to the service and nowhere else.
type credentials map[string]secret.SecretValue

func typed(plain map[string]string) credentials {
	c := make(credentials, len(plain))
	for name, v := range plain {
		c[name] = secret.SecretValue(v)
	}
	return c
}

// plain are the credentials as the drivers take them.
func (c credentials) plain() map[string]string {
	plain := make(map[string]string, len(c))
	for name, v := range c {
		plain[name] = string(v)
	}
	return plain
}

func (c credentials) MarshalJSON() ([]byte, error) { return json.Marshal(c.plain()) }

func (c *credentials) UnmarshalJSON(raw []byte) error {
	var plain map[string]string
	err := json.Unmarshal(raw, &plain)
	*c = typed(plain)
	return err
}

// address is one a driver is about to connect to, as a net.Dialer.Control gets it.
type address struct {
	Network string `json:"network"`
	Address string `json:"address"`
}

// reply is a question about an address (Dial), or the end of the job.
type reply struct {
	Dial       *address                `json:"dial,omitempty"`
	Snapshot   *driver.Snapshot        `json:"snapshot,omitempty"`
	Diagnostic *model.DiagnosticResult `json:"diagnostic,omitempty"`
	// Failure is the text of the driver's error, for the engine, which wraps it in a message of its own.
	Failure string `json:"failure,omitempty"`
	// Kind is the place in diagnosticErrors, from 1, of the error that Failure is one of.
	Kind int `json:"kind,omitempty"`
	// Refused says the job failed because the engine refused an address.
	Refused bool `json:"refused,omitempty"`
}

// answer is the engine's to a reply.Dial.
type answer struct {
	Refused bool `json:"refused"`
}

// diagnosticErrors are those callers tell apart.
var diagnosticErrors = []error{driver.ErrDiagnosticRequest, driver.ErrDiagnosticUnsupported, driver.ErrDiagnosticBusy}

func newDrivers(local func(context.Context, model.DiagnosticRequest) (*model.DiagnosticResult, error)) []driver.Driver {
	return []driver.Driver{
		&andaru.Driver{LocalDiagnostics: local},
		openwrt.New(),
		opnsense.New(),
		pfsense.New(),
		rtlplayground.New(),
		snmp.New(),
		unifi.New(),
	}
}

// Drivers are Netplane's drivers, which reach devices through the service at socket. A target's DialControl still
// judges every address, here in the caller's process. Diagnostics on the caller's own box run with local.
func Drivers(socket string, local func(context.Context, model.DiagnosticRequest) (*model.DiagnosticResult, error)) []driver.Driver {
	drivers := newDrivers(local)
	for i, d := range drivers {
		r := remote{d, socket}
		drivers[i] = r
		if diag, ok := d.(driver.DiagnosticDriver); ok {
			drivers[i] = diagnosing{r, diag}
		}
	}
	return drivers
}

// remote is a driver that polls through the service.
type remote struct {
	driver.Driver
	socket string
}

func (r remote) MinPollInterval() time.Duration {
	if m, ok := r.Driver.(driver.MinIntervalDriver); ok {
		return m.MinPollInterval()
	}
	return 0
}

func (r remote) Poll(ctx context.Context, cfg driver.TargetConfig) (*driver.Snapshot, error) {
	res, err := r.run(ctx, cfg, nil)
	if err != nil {
		return nil, err
	}
	if res.Snapshot == nil {
		return nil, errors.New("andaru-netplane gave no snapshot")
	}
	keepToTarget(res.Snapshot, cfg.ID, time.Now().UTC())
	return res.Snapshot, nil
}

// keepToTarget makes snap one of the target id, read by now, and without what only the store may say. The IDs of its
// devices stay as sent: two targets may report the same device.
func keepToTarget(snap *driver.Snapshot, id string, now time.Time) {
	past := func(t *time.Time) {
		if t.After(now) {
			*t = now
		}
	}
	snap.TargetID, snap.MarkedOffline, snap.Stale = id, false, nil
	past(&snap.CollectedAt)
	for i := range snap.Devices {
		snap.Devices[i].TargetID = id
		past(&snap.Devices[i].LastSeen)
	}
	for i := range snap.Clients {
		past(&snap.Clients[i].LastSeen)
	}
}

// diagnosing is a remote whose driver runs diagnostics.
type diagnosing struct {
	remote
	here driver.DiagnosticDriver
}

func (d diagnosing) RunDiagnostic(ctx context.Context, cfg driver.TargetConfig, req model.DiagnosticRequest) (*model.DiagnosticResult, error) {
	if cfg.Endpoint == andaru.LocalEndpoint {
		return d.here.RunDiagnostic(ctx, cfg, req)
	}
	res, err := d.run(ctx, cfg, &req)
	if err != nil {
		return nil, err
	}
	if res.Diagnostic == nil {
		return nil, errors.New("andaru-netplane gave no result")
	}
	res.Diagnostic.DeviceID = req.DeviceID
	return res.Diagnostic, nil
}

// run has the service do a job. Canceled, it still waits for the service to stop, up to cancelWait, so that a target has
// one poll at a time there too, as the drivers need.
func (r remote) run(ctx context.Context, cfg driver.TargetConfig, req *model.DiagnosticRequest) (*reply, error) {
	if cfg.DialControl == nil {
		return nil, errors.New("nothing judges the addresses of this target")
	}
	nc, err := new(net.Dialer).DialContext(ctx, "unix", r.socket)
	if err != nil {
		return nil, fmt.Errorf("reach andaru-netplane: %w", err)
	}
	defer nc.Close()
	extend := func() {
		_ = nc.SetDeadline(time.Now().Add(jobLimit))
		if ctx.Err() != nil { // canceled meanwhile, and this may have undone it
			_ = nc.SetDeadline(time.Now().Add(cancelWait))
		}
	}
	extend()
	defer context.AfterFunc(ctx, func() {
		_ = nc.SetDeadline(time.Now().Add(cancelWait))
		_ = nc.(*net.UnixConn).CloseWrite()
	})()

	send, receive := json.NewEncoder(nc), json.NewDecoder(io.LimitReader(nc, maxReply))
	if err := send.Encode(newJob(cfg, req)); err != nil {
		return nil, fmt.Errorf("andaru-netplane: %w", err)
	}
	var refused error
	questions := 0
	for {
		var raw json.RawMessage
		if err := receive.Decode(&raw); err != nil {
			return nil, fmt.Errorf("andaru-netplane: %w", err)
		}
		if tooMuch(raw) {
			return nil, errors.New("andaru-netplane: the device reports too much")
		}
		var res reply
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("andaru-netplane: %w", err)
		}
		switch {
		case res.Dial != nil:
			if questions++; questions > maxQuestions {
				return nil, errors.New("andaru-netplane: too many connections for one job")
			}
			extend()
			why := cfg.DialControl(res.Dial.Network, res.Dial.Address, nil)
			if why != nil && refused == nil {
				refused = why
			}
			_ = send.Encode(answer{Refused: why != nil}) // it fails once canceled, and the service then ends the job
		case res.Refused && refused != nil:
			return nil, refused
		case res.Failure != "":
			return nil, remoteError{res.Failure, res.Kind}
		default:
			return &res, nil
		}
	}
}

// tooMuch reports whether raw, which is valid JSON, has more than maxObjects objects or maxValues values.
func tooMuch(raw []byte) bool {
	objects, values, quoted := 0, 0, false
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{':
			objects++
		case c == ',' || c == '[':
			values++
		}
	}
	return objects > maxObjects || values > maxValues
}

// remoteError is a driver's error, by its text and its place in diagnosticErrors.
type remoteError struct {
	text string
	kind int
}

func (e remoteError) Error() string { return e.text }

func (e remoteError) Unwrap() error {
	if e.kind < 1 || e.kind > len(diagnosticErrors) {
		return nil
	}
	return diagnosticErrors[e.kind-1]
}

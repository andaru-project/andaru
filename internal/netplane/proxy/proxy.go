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
)

// Socket is andaru-netplane.socket's, which systemd makes for root alone.
const Socket = "/run/andaru-netplane.sock"

const (
	// jobLimit bounds a job, so that a service that hangs shows as a failed poll. No poll or diagnostic takes this long.
	jobLimit = 10 * time.Minute
	// maxReply bounds what the engine reads for one job: the drivers read at most 16 MiB from a device's answer.
	maxReply = 64 << 20
)

// job is what the engine asks for: a poll of Target, or Diagnostic on it.
type job struct {
	Target     driver.TargetConfig      `json:"target"`
	Secrets    map[string]string        `json:"secrets"` // Target's, which its JSON leaves out
	Diagnostic *model.DiagnosticRequest `json:"diagnostic,omitempty"`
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
	res.Snapshot.TargetID = cfg.ID // the service says nothing about other targets
	return res.Snapshot, nil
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
	return res.Diagnostic, nil
}

// run has the service do a job. Canceled, it still waits for the service to stop, so that a target has one poll at a
// time there too, as the drivers need.
func (r remote) run(ctx context.Context, cfg driver.TargetConfig, req *model.DiagnosticRequest) (*reply, error) {
	if cfg.DialControl == nil {
		return nil, errors.New("nothing judges the addresses of this target")
	}
	nc, err := new(net.Dialer).DialContext(ctx, "unix", r.socket)
	if err != nil {
		return nil, fmt.Errorf("reach andaru-netplane: %w", err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(jobLimit))
	defer context.AfterFunc(ctx, func() { _ = nc.(*net.UnixConn).CloseWrite() })()

	send, receive := json.NewEncoder(nc), json.NewDecoder(io.LimitReader(nc, maxReply))
	if err := send.Encode(job{Target: cfg, Secrets: cfg.ResolvedSecrets, Diagnostic: req}); err != nil {
		return nil, fmt.Errorf("andaru-netplane: %w", err)
	}
	var refused error
	for {
		var res reply
		if err := receive.Decode(&res); err != nil {
			return nil, fmt.Errorf("andaru-netplane: %w", err)
		}
		switch {
		case res.Dial != nil:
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

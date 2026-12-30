package generation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// The metrics listener's files: andaru-metrics.service loads this directory as its credentials.
	metricsConf = "/run/andaru-metrics/listener/metrics.json"
	metricsCert = "/run/andaru-metrics/listener/metrics.crt"
	metricsKey  = "/run/andaru-metrics/listener/metrics.key"
	// metricsRestartPending keeps a restart due that could not be asked for; outside listener/, which the unit loads.
	metricsRestartPending = "/run/andaru-metrics/.restart-pending"
	metricsUnit           = "andaru-metrics.service"
	// nodeExporterEnv holds node_exporter's arguments; its unit's Andaru drop-in reads it and runs only while it exists.
	nodeExporterEnv  = "/run/andaru-metrics/node-exporter.env"
	nodeExporterUnit = "prometheus-node-exporter.service"
)

// metrics runs the listener and node_exporter on the generation's files, as upnp runs miniupnpd: restarted only when
// one of a unit's files changed, stopped when its main file goes.
func (r Realizer) metrics(ctx context.Context, from, to []placed) error {
	return errors.Join(
		r.runOn(ctx, metricsUnit, from, to, metricsConf, metricsCert, metricsKey),
		r.runOn(ctx, nodeExporterUnit, from, to, nodeExporterEnv),
	)
}

// runOn starts unit when to carries main (paths[0]), restarts it when any of paths changed or it is not active, and
// stops it when main goes.
func (r Realizer) runOn(ctx context.Context, unit string, from, to []placed, paths ...string) error {
	_, want := find(to, paths[0])
	_, had := find(from, paths[0])
	if !want && !had {
		return nil
	}
	action := ""
	switch {
	case !want:
		action = "stop"
	case !had || !r.runs(ctx, unit):
		action = "restart"
	default:
		for _, p := range paths {
			prev, ok1 := find(from, p)
			next, ok2 := find(to, p)
			// A file without a digest is one a recovering converge cannot vouch for: restart.
			if ok1 != ok2 || ok1 && placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next) {
				action = "restart"
				break
			}
		}
	}
	if action == "" {
		return nil
	}
	args := []string{action, unit}
	if action != "stop" {
		// restart, never start: start merges into a queued start that may have read the old files.
		args = []string{action, "--no-block", unit}
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", args...); err != nil {
		return fmt.Errorf("%s %s: %w", action, unit, err)
	}
	return nil
}

var metricsInterfaces = regexp.MustCompile(`"interfaces":\[[^\]]*\]`)

// renameMetrics gives the metrics listener's interfaces in set, g's files, the names their cards have now, as loadFilter
// gives them to g's filter. A boot, a rollback and an apply that fails bring back a generation that may be from before a
// card got another name; an apply's own was rendered just before, with the names of now. A failure leaves the names as
// they are: the listener alone misses a card.
func (r Realizer) renameMetrics(ctx context.Context, g Generation, set []placed) {
	if err := r.renamedMetrics(ctx, g, set); err != nil {
		slog.Error("find the metrics listener's interfaces", "error", err)
	}
}

func (r Realizer) renamedMetrics(ctx context.Context, g Generation, set []placed) error {
	i := slices.IndexFunc(set, func(f placed) bool { return f.path == metricsConf })
	if i < 0 {
		return nil
	}
	path, _, ok, err := r.filter(g)
	if err != nil || !ok {
		return err
	}
	data := set[i].data
	at := metricsInterfaces.FindIndex(data)
	filter, err := os.ReadFile(path)
	if err != nil || at == nil {
		return err
	}
	cards := append(bytes.Join(interfaceLine.FindAll(filter, -1), []byte("\n")), '\n')
	renamed, err := r.currentNames(ctx, slices.Concat(cards, data[at[0]:at[1]]))
	if err != nil {
		return err
	}
	set[i].data, set[i].sha256 = slices.Concat(data[:at[0]], renamed[len(cards):], data[at[1]:]), ""
	return nil
}

// confUnits are the listener, node_exporter, the rsyslogs and sshd, each with the file runOn runs it on.
var confUnits = []struct{ unit, conf string }{{metricsUnit, metricsConf}, {nodeExporterUnit, nodeExporterEnv}, {syslogUnit, syslogConf},
	{syslogFirewallUnit, syslogFirewallConf}, {syslogDNSUnit, syslogDNSConf}, {sshUnit, sshConf}}

// bootMetrics queues confUnits behind the boot that placed their files.
func (r Realizer) bootMetrics(ctx context.Context, set []placed) error {
	var errs []error
	if conf, ok := find(set, sshConf); ok {
		_, err := r.placeSSHListen(ctx, conf.data)
		errs = append(errs, err)
	}
	for _, u := range confUnits {
		if _, ok := find(set, u.conf); ok {
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", u.unit); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// notRunning names the first of confUnits that set runs on a file but systemd does not report running with no job
// pending: one that cannot start, as sshd on a port another service holds, fails the apply, and an old instance whose
// restart is still queued does not pass for the new one (#605). So does an OpenVPN server (#615), but not a client, which
// may wait for its server. andaru-web is left out: it may wait for its addresses (startFailedWeb), and an engine
// restart queues a job on it.
func (r Realizer) notRunning(ctx context.Context, set []placed) *msg.Error {
	for _, unit := range serviceUnits(set) {
		if ok, _ := unitRunning(ctx, r.Run, unit); !ok {
			return msg.New(verifyNotRunning).With(map[string]any{"unit": unit})
		}
	}
	return nil
}

// serviceUnits are the confUnits and the OpenVPN servers that set runs.
func serviceUnits(set []placed) []string {
	var units []string
	for _, u := range confUnits {
		if _, ok := find(set, u.conf); ok {
			units = append(units, u.unit)
		}
	}
	return append(units, openvpnServerUnits(set)...)
}

// openvpnServerUnits are the units of the OpenVPN servers set carries; a client is left out, as it may wait for its server.
func openvpnServerUnits(set []placed) []string {
	var units []string
	for _, name := range openvpnInstances(set) {
		if conf, ok := find(set, openvpnDir+name+"/openvpn.conf"); ok && !openvpnClient(conf.data) {
			units = append(units, openvpnUnitName(name))
		}
	}
	return units
}

// unitRunning says whether systemd reports unit running with no job pending.
func unitRunning(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error), unit string) (bool, error) {
	out, err := run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "-p", "Job", "-p", "StatusText", unit)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(out), "\n")
	// OpenVPN tells systemd it is ready before it binds its port; its status says when it runs.
	starting := strings.HasPrefix(unit, "andaru-openvpn-") && !slices.Contains(lines, "StatusText=Initialization Sequence Completed")
	return !starting && slices.Contains(lines, "ActiveState=active") && slices.Contains(lines, "Job="), nil
}

// syncMetricsCertificate rewrites the listener's certificate and key when they changed and restarts it, which loads
// them again as credentials. A listener the live generation does not serve over HTTPS has no files to rewrite. A
// marker written before the files keeps the restart due until it is asked for, so a failed request (cert-sync's shared
// limit spent by earlier reloads) is retried though the files already match.
func (r Realizer) syncMetricsCertificate(ctx context.Context, pair *CertPair) error {
	if pair == nil {
		return nil
	}
	if _, err := os.Lstat(r.Root + metricsCert); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, pendingErr := os.Lstat(r.Root + metricsRestartPending)
	same := sameRegularFile(r.Root+metricsCert, []byte(pair.Cert), 0o644) && sameRegularFile(r.Root+metricsKey, []byte(pair.Key), 0o400)
	if same && errors.Is(pendingErr, fs.ErrNotExist) {
		return nil
	}
	if !same {
		if err := writeAtomic(r.Root+metricsRestartPending, []byte("1\n"), 0o600); err != nil {
			return fmt.Errorf("mark the metrics listener's restart pending: %w", err)
		}
		if err := writeAtomic(r.Root+metricsKey, []byte(pair.Key), 0o400); err != nil {
			return fmt.Errorf("place the metrics listener's key: %w", err)
		}
		if err := writeAtomic(r.Root+metricsCert, []byte(pair.Cert), 0o644); err != nil {
			return fmt.Errorf("place the metrics listener's certificate: %w", err)
		}
	}
	// try-restart leaves a stopped listener stopped: it loads the files when it next starts.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", metricsUnit); err != nil {
		return fmt.Errorf("restart %s: %w", metricsUnit, err)
	}
	return os.Remove(r.Root + metricsRestartPending)
}

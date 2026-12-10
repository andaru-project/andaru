package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const (
	// The metrics listener's files: andaru-metrics.service loads this directory as its credentials.
	metricsConf = "/run/andaru-metrics/listener/metrics.json"
	metricsCert = "/run/andaru-metrics/listener/metrics.crt"
	metricsKey  = "/run/andaru-metrics/listener/metrics.key"
	metricsUnit = "andaru-metrics.service"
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
			// A file without a digest is one the chain has otherwise (a recovering converge): restart.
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

// bootMetrics queues the listener, node_exporter, rsyslog and sshd behind the boot that placed their files.
func (r Realizer) bootMetrics(ctx context.Context, set []placed) error {
	var errs []error
	for _, u := range [][2]string{{metricsUnit, metricsConf}, {nodeExporterUnit, nodeExporterEnv}, {syslogUnit, syslogConf}, {sshUnit, sshConf}} {
		if _, ok := find(set, u[1]); ok {
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", u[0]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// syncMetricsCertificate rewrites the listener's certificate and key when they changed and restarts it, which loads
// them again as credentials. A listener the live generation does not serve over HTTPS has no files to rewrite.
func (r Realizer) syncMetricsCertificate(ctx context.Context, pair *CertPair) error {
	if pair == nil {
		return nil
	}
	if _, err := os.Lstat(r.Root + metricsCert); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if sameRegularFile(r.Root+metricsCert, []byte(pair.Cert), 0o644) && sameRegularFile(r.Root+metricsKey, []byte(pair.Key), 0o400) {
		return nil
	}
	if err := writeAtomic(r.Root+metricsKey, []byte(pair.Key), 0o400); err != nil {
		return fmt.Errorf("place the metrics listener's key: %w", err)
	}
	if err := writeAtomic(r.Root+metricsCert, []byte(pair.Cert), 0o644); err != nil {
		return fmt.Errorf("place the metrics listener's certificate: %w", err)
	}
	// try-restart leaves a stopped listener stopped: it loads the files when it next starts.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", metricsUnit); err != nil {
		return fmt.Errorf("restart %s: %w", metricsUnit, err)
	}
	return nil
}

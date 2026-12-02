package engine

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/generation"
)

// addonCgroups is where systemd puts the add-ons' units: every add-on, rootless or with system access, is the system
// unit andaru-addon-<slug>.service, its container in that unit's cgroup (--cgroups=split).
const addonCgroups = "/sys/fs/cgroup/system.slice"

// addonIPProperties are the unit properties IPAccounting=yes fills, and their series.
var addonIPProperties = [][2]string{
	{"IPIngressBytes", "andaru_addon_network_receive_bytes_total"},
	{"IPEgressBytes", "andaru_addon_network_transmit_bytes_total"},
	{"IPIngressPackets", "andaru_addon_network_receive_packets_total"},
	{"IPEgressPackets", "andaru_addon_network_transmit_packets_total"},
}

// addonCgroupKeys are the series read from flat cgroup files: a key of a keyed file, or the whole file when key is
// empty, in units of unit.
var addonCgroupKeys = []struct {
	file, key, name string
	unit            float64
}{
	{"cpu.stat", "usage_usec", "andaru_addon_cpu_usage_seconds_total", 1e6},
	{"cpu.stat", "user_usec", "andaru_addon_cpu_user_seconds_total", 1e6},
	{"cpu.stat", "system_usec", "andaru_addon_cpu_system_seconds_total", 1e6},
	{"cpu.stat", "nr_throttled", "andaru_addon_cpu_throttled_periods_total", 1},
	{"cpu.stat", "throttled_usec", "andaru_addon_cpu_throttled_seconds_total", 1e6},
	{"memory.current", "", "andaru_addon_memory_bytes", 1},
	{"memory.peak", "", "andaru_addon_memory_peak_bytes", 1},
	{"memory.swap.current", "", "andaru_addon_memory_swap_bytes", 1},
	{"memory.stat", "anon", "andaru_addon_memory_anon_bytes", 1},
	{"memory.stat", "file", "andaru_addon_memory_file_bytes", 1},
	{"memory.stat", "kernel", "andaru_addon_memory_kernel_bytes", 1},
	{"memory.events", "oom", "andaru_addon_memory_oom_total", 1},
	{"memory.events", "oom_kill", "andaru_addon_memory_oom_kill_total", 1},
	{"pids.current", "", "andaru_addon_tasks", 1},
	{"pids.max", "", "andaru_addon_tasks_max", 1}, // "max" does not parse: no series
}

// addonIOKeys are io.stat's fields and their series.
var addonIOKeys = [][2]string{
	{"rbytes", "andaru_addon_io_read_bytes_total"},
	{"wbytes", "andaru_addon_io_write_bytes_total"},
	{"rios", "andaru_addon_io_read_ops_total"},
	{"wios", "andaru_addon_io_write_ops_total"},
}

// addonResourceFamilies are the series in the order served, with their type and help.
var addonResourceFamilies = [][3]string{
	{"andaru_addon_up", "gauge", "Whether the add-on's unit runs."},
	{"andaru_addon_cpu_usage_seconds_total", "counter", "CPU time the add-on used."},
	{"andaru_addon_cpu_user_seconds_total", "counter", "CPU time the add-on used in user mode."},
	{"andaru_addon_cpu_system_seconds_total", "counter", "CPU time the add-on used in kernel mode."},
	{"andaru_addon_cpu_throttled_periods_total", "counter", "Periods in which the add-on's CPU was throttled."},
	{"andaru_addon_cpu_throttled_seconds_total", "counter", "Time the add-on's CPU was throttled."},
	{"andaru_addon_memory_bytes", "gauge", "Memory the add-on uses."},
	{"andaru_addon_memory_peak_bytes", "gauge", "Most memory the add-on used since its unit started."},
	{"andaru_addon_memory_swap_bytes", "gauge", "Swap the add-on uses."},
	{"andaru_addon_memory_anon_bytes", "gauge", "Anonymous memory the add-on uses."},
	{"andaru_addon_memory_file_bytes", "gauge", "Page cache the add-on uses."},
	{"andaru_addon_memory_kernel_bytes", "gauge", "Kernel memory the add-on uses."},
	{"andaru_addon_memory_oom_total", "counter", "Times the add-on reached its memory limit."},
	{"andaru_addon_memory_oom_kill_total", "counter", "Processes of the add-on the OOM killer killed."},
	{"andaru_addon_io_read_bytes_total", "counter", "Bytes the add-on read from a block device."},
	{"andaru_addon_io_write_bytes_total", "counter", "Bytes the add-on wrote to a block device."},
	{"andaru_addon_io_read_ops_total", "counter", "Reads the add-on made from a block device."},
	{"andaru_addon_io_write_ops_total", "counter", "Writes the add-on made to a block device."},
	{"andaru_addon_pressure_waiting_seconds_total", "counter", "Time some of the add-on's tasks waited for the resource."},
	{"andaru_addon_pressure_stalled_seconds_total", "counter", "Time all of the add-on's tasks stalled on the resource."},
	{"andaru_addon_tasks", "gauge", "Tasks the add-on runs."},
	{"andaru_addon_tasks_max", "gauge", "Most tasks the add-on may run."},
	{"andaru_addon_network_receive_bytes_total", "counter", "IP bytes the add-on received."},
	{"andaru_addon_network_transmit_bytes_total", "counter", "IP bytes the add-on sent."},
	{"andaru_addon_network_receive_packets_total", "counter", "IP packets the add-on received."},
	{"andaru_addon_network_transmit_packets_total", "counter", "IP packets the add-on sent."},
}

// showAddonUnits reads the add-on units' IP accounting with one systemctl show.
func showAddonUnits(ctx context.Context, units []string) ([]byte, error) {
	props := []string{"Id"}
	for _, p := range addonIPProperties {
		props = append(props, p[0])
	}
	args := append([]string{"show", "--property=" + strings.Join(props, ",")}, units...)
	return exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Output()
}

// addonResources answers the metrics listener's GET /addon-resources: the resources of each add-on the live generation
// runs, read on each request from its unit's cgroup under cgroups and from show, in Prometheus text format. A source
// that cannot be read omits its series.
func addonResources(stateDir, cgroups string, show func(context.Context, []string) ([]byte, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slugs, err := liveAddonSlugs(stateDir)
		if err != nil {
			slog.ErrorContext(r.Context(), "add-on resources", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		series := map[string][]string{}
		add := func(name, labels string, v float64) {
			series[name] = append(series[name], name+"{"+labels+"} "+strconv.FormatFloat(v, 'g', -1, 64))
		}
		var running []string
		for _, slug := range slugs {
			unit := "andaru-addon-" + slug + ".service"
			dir := filepath.Join(cgroups, unit)
			if _, err := os.Stat(dir); err != nil {
				add("andaru_addon_up", `addon="`+slug+`"`, 0)
				continue
			}
			add("andaru_addon_up", `addon="`+slug+`"`, 1)
			running = append(running, unit)
			readAddonCgroup(dir, `addon="`+slug+`"`, add)
		}
		if len(running) > 0 {
			out, err := show(r.Context(), running)
			if err != nil {
				slog.WarnContext(r.Context(), "add-on IP accounting", "error", err)
			} else {
				addonIPAccounting(out, add)
			}
		}
		var b strings.Builder
		for _, f := range addonResourceFamilies {
			if lines := series[f[0]]; len(lines) > 0 {
				fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s\n", f[0], f[2], f[0], f[1], strings.Join(lines, "\n"))
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	})
}

// liveAddonSlugs is every add-on the live generation runs, sorted; none without a live generation.
func liveAddonSlugs(stateDir string) ([]string, error) {
	dir := generation.Dir(stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil || p.Live == nil {
		return nil, err
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil {
		return nil, err
	}
	var slugs []string
	for _, f := range g.Files {
		if s, ok := generation.AddonUnit(f.Path); ok {
			slugs = append(slugs, s)
		}
	}
	slices.Sort(slugs)
	return slices.Compact(slugs), nil
}

// readAddonCgroup adds the series of one add-on's cgroup dir.
func readAddonCgroup(dir, labels string, add func(name, labels string, v float64)) {
	files := map[string]map[string]string{}
	read := func(file string) map[string]string {
		if kv, ok := files[file]; ok {
			return kv
		}
		kv := map[string]string{}
		if data, err := os.ReadFile(filepath.Join(dir, file)); err == nil {
			kv[""] = strings.TrimSpace(string(data))
			for line := range strings.Lines(string(data)) {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
					kv[k] = v
				}
			}
		}
		files[file] = kv
		return kv
	}
	for _, k := range addonCgroupKeys {
		if v, err := strconv.ParseUint(read(k.file)[k.key], 10, 64); err == nil {
			add(k.name, labels, float64(v)/k.unit)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "io.stat")); err == nil {
		for line := range strings.Lines(string(data)) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			values := addonFields(fields[1:])
			for _, k := range addonIOKeys {
				if v, err := strconv.ParseUint(values[k[0]], 10, 64); err == nil {
					add(k[1], labels+`,device="`+fields[0]+`"`, float64(v))
				}
			}
		}
	}
	for _, resource := range []string{"cpu", "memory", "io"} {
		data, err := os.ReadFile(filepath.Join(dir, resource+".pressure"))
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			name := map[string]string{"some": "andaru_addon_pressure_waiting_seconds_total", "full": "andaru_addon_pressure_stalled_seconds_total"}[fields[0]]
			if v, err := strconv.ParseUint(addonFields(fields[1:])["total"], 10, 64); name != "" && err == nil {
				add(name, labels+`,resource="`+resource+`"`, float64(v)/1e6)
			}
		}
	}
}

// addonFields maps key=value fields.
func addonFields(fields []string) map[string]string {
	m := map[string]string{}
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			m[k] = v
		}
	}
	return m
}

// addonIPAccounting adds the IP series of systemctl show's output: blocks of Key=value lines, one per unit. systemd
// shows an unset counter as "[no data]" or 2^64-1, which omits its series.
func addonIPAccounting(out []byte, add func(name, labels string, v float64)) {
	for block := range bytes.SplitSeq(out, []byte("\n\n")) {
		values := map[string]string{}
		scanner := bufio.NewScanner(bytes.NewReader(block))
		for scanner.Scan() {
			if k, v, ok := strings.Cut(scanner.Text(), "="); ok {
				values[k] = v
			}
		}
		slug, ok := strings.CutPrefix(strings.TrimSuffix(values["Id"], ".service"), "andaru-addon-")
		if !ok {
			continue
		}
		for _, p := range addonIPProperties {
			if v, err := strconv.ParseUint(values[p[0]], 10, 64); err == nil && v != ^uint64(0) {
				add(p[1], `addon="`+slug+`"`, float64(v))
			}
		}
	}
}

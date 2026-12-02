package engine

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/metrics"
)

func writeCgroup(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Each add-on of the live generation: a running one has its cgroup's figures and its unit's IP accounting, a stopped
// one only andaru_addon_up 0; a file that cannot be read, a key the kernel lacks, "max" and systemd's unset counters
// omit their series only, as does systemctl failing.
func TestAddonResources(t *testing.T) {
	stateDir, cgroups := t.TempDir(), t.TempDir()
	// busy's service file beside its Quadlet still makes one add-on.
	units := map[string][]byte{"/run/systemd/system/andaru-addon-busy@addresses.socket": nil, "/run/systemd/system/andaru-addon-stopped@addresses.socket": nil, "/run/systemd/system/andaru-addon-busy.service": nil}
	for _, slug := range []string{"busy", "lean", "stopped"} {
		units["/run/containers/systemd/andaru-addon-"+slug+".container"] = nil
	}
	seedLiveFiles(t, stateDir, 1, "7", units)
	writeCgroup(t, filepath.Join(cgroups, "andaru-addon-busy.service"), map[string]string{
		"cpu.stat":            "usage_usec 1500000\nuser_usec 1000000\nsystem_usec 500000\nnr_periods 9\nnr_throttled 3\nthrottled_usec 250\n",
		"memory.current":      "4096\n",
		"memory.peak":         "8192\n",
		"memory.swap.current": "0\n",
		"memory.stat":         "anon 1024\nfile 2048\nkernel 512\nshmem 0\n",
		"memory.events":       "low 0\nhigh 0\nmax 2\noom 1\noom_kill 1\n",
		"io.stat":             "8:0 rbytes=100 wbytes=200 rios=1 wios=2 dbytes=0 dios=0\n259:0 rbytes=5 wbytes=6 rios=7 wios=8 dbytes=0 dios=0\n",
		"cpu.pressure":        "some avg10=0.00 avg60=0.00 avg300=0.00 total=2000000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1000000\n",
		"memory.pressure":     "some avg10=0.00 avg60=0.00 avg300=0.00 total=30\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=10\n",
		"io.pressure":         "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"pids.current":        "12\n",
		"pids.max":            "100\n",
	})
	lean := filepath.Join(cgroups, "andaru-addon-lean.service")
	writeCgroup(t, lean, map[string]string{
		"cpu.stat":       "usage_usec 10\nuser_usec 10\nsystem_usec 0\nnr_throttled 0\nthrottled_usec 0\n",
		"memory.current": "100\n",
		"memory.stat":    "anon 1\nfile 2\n", // an older kernel: no kernel key
		"cpu.pressure":   "some avg10=0.00 avg60=0.00 avg300=0.00 total=4\n",
		"pids.current":   "1\n",
		"pids.max":       "max\n",
	})
	if err := os.Mkdir(filepath.Join(lean, "memory.peak"), 0o755); err != nil { // cannot be read as a file
		t.Fatal(err)
	}
	var asked []string
	var showErr error
	show := func(_ context.Context, units []string) ([]byte, error) {
		asked = units
		// A socket unit counts its sockets' traffic, a series of its own; a counter systemd has no figure for has none.
		return []byte("Id=andaru-addon-busy.service\nIPIngressBytes=1000\nIPEgressBytes=2000\nIPIngressPackets=10\nIPEgressPackets=20\n\n" +
			"IPIngressBytes=500\nIPEgressBytes=[no data]\nIPIngressPackets=5\nIPEgressPackets=5\nId=andaru-addon-busy@addresses.socket\n\n" +
			"Id=andaru-addon-lean.service\nIPIngressBytes=[no data]\nIPEgressBytes=[no data]\nIPIngressPackets=3\nIPEgressPackets=[no data]\n"), showErr
	}
	h := addonResources(stateDir, cgroups, show)
	serve := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/addon-resources", nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
			t.Fatalf("%d %q", w.Code, w.Header())
		}
		return w.Body.String()
	}
	const local = `# HELP andaru_addon_up Whether the add-on's unit runs.
# TYPE andaru_addon_up gauge
andaru_addon_up{addon="busy"} 1
andaru_addon_up{addon="lean"} 1
andaru_addon_up{addon="stopped"} 0
# HELP andaru_addon_cpu_usage_seconds_total CPU time the add-on used.
# TYPE andaru_addon_cpu_usage_seconds_total counter
andaru_addon_cpu_usage_seconds_total{addon="busy"} 1.5
andaru_addon_cpu_usage_seconds_total{addon="lean"} 1e-05
# HELP andaru_addon_cpu_user_seconds_total CPU time the add-on used in user mode.
# TYPE andaru_addon_cpu_user_seconds_total counter
andaru_addon_cpu_user_seconds_total{addon="busy"} 1
andaru_addon_cpu_user_seconds_total{addon="lean"} 1e-05
# HELP andaru_addon_cpu_system_seconds_total CPU time the add-on used in kernel mode.
# TYPE andaru_addon_cpu_system_seconds_total counter
andaru_addon_cpu_system_seconds_total{addon="busy"} 0.5
andaru_addon_cpu_system_seconds_total{addon="lean"} 0
# HELP andaru_addon_cpu_throttled_periods_total Periods in which the add-on's CPU was throttled.
# TYPE andaru_addon_cpu_throttled_periods_total counter
andaru_addon_cpu_throttled_periods_total{addon="busy"} 3
andaru_addon_cpu_throttled_periods_total{addon="lean"} 0
# HELP andaru_addon_cpu_throttled_seconds_total Time the add-on's CPU was throttled.
# TYPE andaru_addon_cpu_throttled_seconds_total counter
andaru_addon_cpu_throttled_seconds_total{addon="busy"} 0.00025
andaru_addon_cpu_throttled_seconds_total{addon="lean"} 0
# HELP andaru_addon_memory_bytes Memory the add-on uses.
# TYPE andaru_addon_memory_bytes gauge
andaru_addon_memory_bytes{addon="busy"} 4096
andaru_addon_memory_bytes{addon="lean"} 100
# HELP andaru_addon_memory_peak_bytes Most memory the add-on used since its unit started.
# TYPE andaru_addon_memory_peak_bytes gauge
andaru_addon_memory_peak_bytes{addon="busy"} 8192
# HELP andaru_addon_memory_swap_bytes Swap the add-on uses.
# TYPE andaru_addon_memory_swap_bytes gauge
andaru_addon_memory_swap_bytes{addon="busy"} 0
# HELP andaru_addon_memory_anon_bytes Anonymous memory the add-on uses.
# TYPE andaru_addon_memory_anon_bytes gauge
andaru_addon_memory_anon_bytes{addon="busy"} 1024
andaru_addon_memory_anon_bytes{addon="lean"} 1
# HELP andaru_addon_memory_file_bytes Page cache the add-on uses.
# TYPE andaru_addon_memory_file_bytes gauge
andaru_addon_memory_file_bytes{addon="busy"} 2048
andaru_addon_memory_file_bytes{addon="lean"} 2
# HELP andaru_addon_memory_kernel_bytes Kernel memory the add-on uses.
# TYPE andaru_addon_memory_kernel_bytes gauge
andaru_addon_memory_kernel_bytes{addon="busy"} 512
# HELP andaru_addon_memory_oom_total Times the add-on reached its memory limit.
# TYPE andaru_addon_memory_oom_total counter
andaru_addon_memory_oom_total{addon="busy"} 1
# HELP andaru_addon_memory_oom_kill_total Processes of the add-on the OOM killer killed.
# TYPE andaru_addon_memory_oom_kill_total counter
andaru_addon_memory_oom_kill_total{addon="busy"} 1
# HELP andaru_addon_io_read_bytes_total Bytes the add-on read from a block device.
# TYPE andaru_addon_io_read_bytes_total counter
andaru_addon_io_read_bytes_total{addon="busy",device="8:0"} 100
andaru_addon_io_read_bytes_total{addon="busy",device="259:0"} 5
# HELP andaru_addon_io_write_bytes_total Bytes the add-on wrote to a block device.
# TYPE andaru_addon_io_write_bytes_total counter
andaru_addon_io_write_bytes_total{addon="busy",device="8:0"} 200
andaru_addon_io_write_bytes_total{addon="busy",device="259:0"} 6
# HELP andaru_addon_io_read_ops_total Reads the add-on made from a block device.
# TYPE andaru_addon_io_read_ops_total counter
andaru_addon_io_read_ops_total{addon="busy",device="8:0"} 1
andaru_addon_io_read_ops_total{addon="busy",device="259:0"} 7
# HELP andaru_addon_io_write_ops_total Writes the add-on made to a block device.
# TYPE andaru_addon_io_write_ops_total counter
andaru_addon_io_write_ops_total{addon="busy",device="8:0"} 2
andaru_addon_io_write_ops_total{addon="busy",device="259:0"} 8
# HELP andaru_addon_pressure_waiting_seconds_total Time some of the add-on's tasks waited for the resource.
# TYPE andaru_addon_pressure_waiting_seconds_total counter
andaru_addon_pressure_waiting_seconds_total{addon="busy",resource="cpu"} 2
andaru_addon_pressure_waiting_seconds_total{addon="busy",resource="memory"} 3e-05
andaru_addon_pressure_waiting_seconds_total{addon="busy",resource="io"} 0
andaru_addon_pressure_waiting_seconds_total{addon="lean",resource="cpu"} 4e-06
# HELP andaru_addon_pressure_stalled_seconds_total Time all of the add-on's tasks stalled on the resource.
# TYPE andaru_addon_pressure_stalled_seconds_total counter
andaru_addon_pressure_stalled_seconds_total{addon="busy",resource="cpu"} 1
andaru_addon_pressure_stalled_seconds_total{addon="busy",resource="memory"} 1e-05
andaru_addon_pressure_stalled_seconds_total{addon="busy",resource="io"} 0
# HELP andaru_addon_tasks Tasks the add-on runs.
# TYPE andaru_addon_tasks gauge
andaru_addon_tasks{addon="busy"} 12
andaru_addon_tasks{addon="lean"} 1
# HELP andaru_addon_tasks_max Most tasks the add-on may run.
# TYPE andaru_addon_tasks_max gauge
andaru_addon_tasks_max{addon="busy"} 100
`
	const network = `# HELP andaru_addon_network_receive_bytes_total IP bytes the add-on received, loopback included.
# TYPE andaru_addon_network_receive_bytes_total counter
andaru_addon_network_receive_bytes_total{addon="busy",unit="andaru-addon-busy.service"} 1000
andaru_addon_network_receive_bytes_total{addon="busy",unit="andaru-addon-busy@addresses.socket"} 500
# HELP andaru_addon_network_transmit_bytes_total IP bytes the add-on sent, loopback included.
# TYPE andaru_addon_network_transmit_bytes_total counter
andaru_addon_network_transmit_bytes_total{addon="busy",unit="andaru-addon-busy.service"} 2000
# HELP andaru_addon_network_receive_packets_total IP packets the add-on received, loopback included.
# TYPE andaru_addon_network_receive_packets_total counter
andaru_addon_network_receive_packets_total{addon="busy",unit="andaru-addon-busy.service"} 10
andaru_addon_network_receive_packets_total{addon="busy",unit="andaru-addon-busy@addresses.socket"} 5
andaru_addon_network_receive_packets_total{addon="lean",unit="andaru-addon-lean.service"} 3
# HELP andaru_addon_network_transmit_packets_total IP packets the add-on sent, loopback included.
# TYPE andaru_addon_network_transmit_packets_total counter
andaru_addon_network_transmit_packets_total{addon="busy",unit="andaru-addon-busy.service"} 20
andaru_addon_network_transmit_packets_total{addon="busy",unit="andaru-addon-busy@addresses.socket"} 5
`
	if got := serve(); got != local+network {
		t.Errorf("served:\n%s", got)
	}
	if !slices.Equal(asked, []string{"andaru-addon-busy.service", "andaru-addon-busy@addresses.socket", "andaru-addon-lean.service"}) {
		t.Errorf("systemctl show asked for %q", asked)
	}
	showErr = errors.New("exit status 1")
	if got := serve(); got != local {
		t.Errorf("systemctl failing:\n%s", got)
	}
	// Nothing runs: no systemctl show.
	seedLiveGeneration(t, stateDir, 2, "7", "stopped")
	asked = nil
	if got := serve(); got != "# HELP andaru_addon_up Whether the add-on's unit runs.\n# TYPE andaru_addon_up gauge\nandaru_addon_up{addon=\"stopped\"} 0\n" || asked != nil {
		t.Errorf("nothing running: %q, asked %q", got, asked)
	}
}

// Without a live generation there is nothing to serve.
func TestAddonResourcesWithoutGeneration(t *testing.T) {
	h := addonResources(t.TempDir(), t.TempDir(), func(context.Context, []string) ([]byte, error) {
		t.Error("systemctl show without add-ons")
		return nil, nil
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/addon-resources", nil))
	if w.Code != 200 || w.Body.String() != "" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

// A live generation that cannot be read is the engine's failure, not an empty answer.
func TestAddonResourcesUnreadableGeneration(t *testing.T) {
	stateDir := t.TempDir()
	seedLiveGeneration(t, stateDir, 1, "7", "busy")
	if err := os.WriteFile(filepath.Join(generation.Dir(stateDir), "pointers.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	addonResources(stateDir, t.TempDir(), nil).ServeHTTP(w, httptest.NewRequest("GET", "/addon-resources", nil))
	if w.Code != 500 {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

// systemctl show gets its own deadline, well within the listener's wait.
func TestAddonResourcesShowDeadline(t *testing.T) {
	stateDir, cgroups := t.TempDir(), t.TempDir()
	seedLiveGeneration(t, stateDir, 1, "7", "busy")
	writeCgroup(t, filepath.Join(cgroups, "andaru-addon-busy.service"), map[string]string{"pids.current": "1\n"})
	var deadline bool
	h := addonResources(stateDir, cgroups, func(ctx context.Context, _ []string) ([]byte, error) {
		_, deadline = ctx.Deadline()
		return nil, context.DeadlineExceeded
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/addon-resources", nil))
	if addonShowTimeout > metrics.EngineWait/2 {
		t.Errorf("systemctl show may take %s of the listener's %s", addonShowTimeout, metrics.EngineWait)
	}
	if !deadline || !strings.Contains(w.Body.String(), `andaru_addon_tasks{addon="busy"} 1`) {
		t.Errorf("deadline %t, served %q", deadline, w.Body)
	}
}

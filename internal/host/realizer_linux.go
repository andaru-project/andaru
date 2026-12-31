package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/delegation"
)

// RealizerFacts are host observations that decide whether rendered network
// files could work here. They are read-only and carry no configuration.
type RealizerFacts struct {
	// ForeignFiles are networkd files Andaru did not render, as sorted absolute paths.
	ForeignFiles []string
	PPPDaemon    bool
	PPPoEPlugin  bool
	// PPPDevice reports /dev/ppp; Debian cloud kernels ship without PPP.
	PPPDevice bool
	// ResolvedInCharge reports that systemd-resolved manages /etc/resolv.conf, so DNS= in a .network file is used.
	ResolvedInCharge bool
	// NftTool reports /usr/sbin/nft, which loads the packet filter; cloud images ship without it.
	NftTool bool
	// FilterUnits are the enabled services that would replace or override Andaru's filter.
	FilterUnits []string
	// KeaTool and UnboundTool report the DHCP server and the resolver of recursive DNS, which Debian packages separately.
	KeaTool, UnboundTool bool
	// Kea6Tool reports the DHCPv6 server, a package of its own.
	Kea6Tool bool
	// KeaHooks is the directory holding Kea's run_script hook, which kea-common puts under the architecture's triplet.
	KeaHooks string
	// Delegated is what the prefix sync last saw the WANs receive; a damaged file reads as nothing seen.
	Delegated delegation.State
	// MiniupnpdTool reports /usr/sbin/miniupnpd, the UPnP IGD and NAT-PMP/PCP daemon.
	MiniupnpdTool bool
	// PodmanTool reports /usr/bin/podman for add-on containers.
	PodmanTool bool
	// StagedImages holds the sorted addon.StagedKeys of each add-on's staged copy of an image.
	StagedImages []string
	// StagedImagesErr records any read/decode error on addons-staged.json so preview/apply reports it directly.
	StagedImagesErr string
	// AddonUsers are the rootless add-ons' host users, by slug: the packet filter matches their traffic.
	AddonUsers map[string]addon.User
}

// competingFilters flush or own the whole ruleset; Debian's nftables.service starts with "flush ruleset".
var competingFilters = []string{"nftables.service", "firewalld.service", "ufw.service"}

// ReadRealizerFacts inspects the host without changing it, using the default state directory.
func ReadRealizerFacts() (RealizerFacts, error) {
	return ReadRealizerFactsFor("/var/lib/andaru/engine")
}

// ReadRealizerFactsFor inspects the host without changing it, reading add-on staged state from stateDir.
func ReadRealizerFactsFor(stateDir string) (RealizerFacts, error) {
	if stateDir == "" {
		stateDir = "/var/lib/andaru/engine"
	}
	return readRealizerFactsWithState("/etc/systemd/network", "/run/systemd/network", "/usr/sbin/pppd", "/usr/lib64/pppd/*/pppoe.so", "/dev/ppp", "", stateDir)
}

func readRealizerFacts(etcDir, runDir, pppd, pluginGlob, device, root string) (RealizerFacts, error) {
	return readRealizerFactsWithState(etcDir, runDir, pppd, pluginGlob, device, root, root+"/var/lib/andaru/engine")
}

func readRealizerFactsWithState(etcDir, runDir, pppd, pluginGlob, device, root, stateDir string) (RealizerFacts, error) {
	facts := RealizerFacts{ForeignFiles: []string{}}
	for _, dir := range []string{etcDir, runDir} {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return RealizerFacts{}, fmt.Errorf("list network configuration: %w", err)
		}
		for _, entry := range entries {
			name := entry.Name()
			base, dropInDir := strings.CutSuffix(name, ".d")
			if !slices.Contains([]string{".network", ".netdev", ".link"}, filepath.Ext(base)) {
				continue
			}
			if dropInDir {
				// networkd merges <file>.d/*.conf over the file from any directory, so a drop-in overrides even Andaru's own files.
				dropIns, err := filepath.Glob(filepath.Join(dir, name, "*.conf"))
				if err != nil {
					return RealizerFacts{}, fmt.Errorf("list network configuration: %w", err)
				}
				facts.ForeignFiles = append(facts.ForeignFiles, dropIns...)
				continue
			}
			// networkd reads /etc before /run, so anything there overrides Andaru; in /run only Andaru's prefix and its
			// exact catch-all are its own.
			if !entry.IsDir() && (dir == etcDir || !strings.HasPrefix(name, "50-andaru-") && name != "51-andaru-unclassified.network") {
				facts.ForeignFiles = append(facts.ForeignFiles, filepath.Join(dir, name))
			}
		}
	}
	slices.Sort(facts.ForeignFiles)
	exists := func(path string) bool { _, err := os.Stat(path); return err == nil }
	plugins, _ := filepath.Glob(pluginGlob)
	facts.PPPDaemon, facts.PPPoEPlugin, facts.PPPDevice = exists(pppd), len(plugins) > 0, exists(device)
	facts.ResolvedInCharge = ResolvedInCharge(root)
	facts.NftTool = exists(root + "/usr/sbin/nft")
	facts.KeaTool = exists(root + "/usr/sbin/kea-dhcp4")
	facts.Kea6Tool = exists(root + "/usr/sbin/kea-dhcp6")
	if hooks, _ := filepath.Glob(root + "/usr/lib64/kea/hooks/libdhcp_run_script.so"); len(hooks) > 0 {
		facts.KeaHooks = strings.TrimPrefix(filepath.Dir(hooks[0]), root)
	}
	facts.UnboundTool = exists(root + "/usr/sbin/unbound")
	facts.PodmanTool = exists(root + "/usr/bin/podman")
	facts.MiniupnpdTool = exists(root + "/usr/sbin/miniupnpd")
	facts.Delegated, _ = delegation.ReadState(filepath.Join(stateDir, "delegated-prefixes.json"))
	if staged, err := addon.ReadStagedState(stateDir); err == nil {
		facts.StagedImages = staged.Keys()
	} else {
		facts.StagedImages = []string{}
		facts.StagedImagesErr = err.Error()
	}
	facts.AddonUsers = map[string]addon.User{}
	if slugs, err := addon.Users(root); err == nil {
		for _, slug := range slugs {
			// One without its ranges is left out: its add-on cannot run, and its render says so.
			if u, ok, err := addon.LookupUser(root, slug); err == nil && ok {
				facts.AddonUsers[slug] = u
			}
		}
	}
	facts.FilterUnits = []string{}
	bases := []string{"/etc/systemd/system/", "/run/systemd/system/"}
units:
	for _, unit := range competingFilters {
		for _, base := range bases {
			// Masked, a unit never starts, whatever links still enable it.
			if target, _ := os.Readlink(root + base + unit); target == "/dev/null" {
				continue units
			}
		}
		// Persistent (/etc) and runtime (/run) enablement, through either a wants or a requires link.
	links:
		for _, base := range bases {
			for _, target := range []string{"sysinit.target.wants", "multi-user.target.wants", "sysinit.target.requires", "multi-user.target.requires"} {
				if _, err := os.Lstat(root + base + target + "/" + unit); err == nil {
					facts.FilterUnits = append(facts.FilterUnits, unit)
					break links
				}
			}
		}
	}
	return facts, nil
}

// ResolvedInCharge reports whether <root>/etc/resolv.conf, with every symbolic link followed inside root,
// is a file systemd-resolved maintains under /run. networkd only hands DNS servers to resolved; nothing else
// reads them. resolved's static file under /usr/lib exists whether or not resolved runs, so it does not count.
func ResolvedInCharge(root string) bool {
	path := "/etc/resolv.conf"
	for range 8 {
		info, err := os.Lstat(root + path)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return info.Mode().IsRegular() && strings.HasPrefix(path, "/run/systemd/resolve/")
		}
		target, err := os.Readlink(root + path)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		path = filepath.Clean(target)
	}
	return false
}

// Managed is a link systemd-networkd configures and the file it took the configuration from.
type Managed struct {
	Name, NetworkFile string
	// State is networkd's administrative state; "configured" once the file has been applied.
	State string
}

// ParseManaged reads `networkctl list --json=short`, keeping only links bound to a .network file.
func ParseManaged(data []byte) ([]Managed, error) {
	var reply struct {
		Interfaces []struct {
			Name, NetworkFile, AdministrativeState string
		}
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return nil, fmt.Errorf("decode networkd link list: %w", err)
	}
	if reply.Interfaces == nil {
		return nil, errors.New("networkd link list has no Interfaces")
	}
	managed := []Managed{}
	for _, link := range reply.Interfaces {
		if link.NetworkFile != "" {
			managed = append(managed, Managed{Name: link.Name, NetworkFile: link.NetworkFile, State: link.AdministrativeState})
		}
	}
	return managed, nil
}

// ReadManaged asks the running networkd which links it configures; none when networkd is stopped.
func ReadManaged(ctx context.Context) ([]Managed, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	return readManaged(ctx, readCommand)
}

func readManaged(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error)) ([]Managed, error) {
	// networkctl fails outright while networkd is stopped.
	if runs, err := networkdRuns(ctx, run); err != nil {
		return nil, err
	} else if !runs {
		return []Managed{}, nil
	}
	data, err := run(ctx, "/usr/bin/networkctl", "list", "--json=short")
	if err != nil {
		return nil, err
	}
	return ParseManaged(data)
}

// networkdRuns asks systemd whether networkd runs. A networkd starting or stopping is neither running nor stopped, and
// is-active reports it as stopped (exit 3): ActiveState names it, and it is an error, as is a systemd that does not
// answer (#596). A unit that does not exist is inactive.
func networkdRuns(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error)) (bool, error) {
	out, err := run(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "systemd-networkd.service")
	if err != nil {
		return false, err
	}
	switch state := strings.TrimSpace(string(out)); state {
	case "active", "reloading":
		return true, nil
	case "inactive", "failed":
		return false, nil
	default:
		return false, fmt.Errorf("systemd-networkd is %q", state)
	}
}

// ReadBootUnit reports that andaru-network-boot.service, which puts the confirmed generation into /run at boot, is enabled.
func ReadBootUnit() bool { return readBootUnit("") }

func readBootUnit(root string) bool {
	// A masked unit is a link to /dev/null, which exists but is no unit file; the mask may also sit beside the wants link.
	wanted, err := os.Stat(root + "/etc/systemd/system/sysinit.target.wants/andaru-network-boot.service")
	override, maskErr := os.Stat(root + "/etc/systemd/system/andaru-network-boot.service")
	return err == nil && wanted.Mode().IsRegular() && (maskErr != nil || override.Mode().IsRegular())
}

var resolvedLink = regexp.MustCompile(`^Link \d+ \((.+)\):(.*)$`)

// parseResolvectl reads the output of `resolvectl dns`: each interface's entries, in order. resolvectl wraps a
// long list onto indented lines.
func parseResolvectl(data []byte) (global []string, links map[string][]string, err error) {
	global, links = []string{}, map[string][]string{}
	current, started := "", false
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := line
		switch {
		case strings.TrimSpace(line) == "":
			continue
		case strings.HasPrefix(line, "Global:"):
			current, started, fields = "", true, strings.TrimPrefix(line, "Global:")
		case line[0] == ' ' || line[0] == '\t':
			if !started {
				return nil, nil, fmt.Errorf("unexpected resolvectl line %q", line)
			}
		default:
			m := resolvedLink.FindStringSubmatch(line)
			if m == nil {
				return nil, nil, fmt.Errorf("unexpected resolvectl line %q", line)
			}
			current, started, fields = m[1], true, m[2]
			links[current] = []string{}
		}
		if current == "" {
			global = append(global, strings.Fields(fields)...)
		} else {
			links[current] = append(links[current], strings.Fields(fields)...)
		}
	}
	return global, links, nil
}

// ParseResolvedDNS reads `resolvectl dns`: the servers systemd-resolved uses per interface, in order.
// The Global line is ignored: Andaru configures servers per link only. A server in a form Andaru never
// writes (a port, a TLS name) becomes the zero Addr: it equals no declared server, and it cannot spoil
// the reading of another link.
func ParseResolvedDNS(data []byte) (map[string][]netip.Addr, error) {
	_, links, err := parseResolvectl(data)
	if err != nil {
		return nil, err
	}
	servers := map[string][]netip.Addr{}
	for name, list := range links {
		servers[name] = []netip.Addr{}
		for _, field := range list {
			a, _ := netip.ParseAddr(field)
			servers[name] = append(servers[name], a)
		}
	}
	return servers, nil
}

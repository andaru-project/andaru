package generation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// An OpenVPN instance is openvpn.conf and its credentials in a directory under openvpnDir named after its interface,
// and a unit that runs openvpn on them. The directory carries OpenVPN's SELinux type, its sockets openvpnDir/run's.
const (
	openvpnDir        = "/run/andaru-openvpn/"
	openvpnUnitPrefix = "/run/systemd/system/andaru-openvpn-"
	openvpnIfname     = `ovpn(0|[1-9][0-9]?)`
	// openvpnInstanceID is render.OpenVPNInstanceID; render's tests import this package, so it cannot import render.
	openvpnInstanceID = "# Andaru instance "
)

var (
	openvpnFile        = regexp.MustCompile(`^` + openvpnDir + openvpnIfname + `/(openvpn\.conf|ca\.crt|crl\.pem|cert\.crt|cert\.key|tls-crypt\.key|auth\.txt|ccd/[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,63})$`)
	openvpnUnit        = regexp.MustCompile(`^` + openvpnUnitPrefix + openvpnIfname + `\.service$`)
	validOpenVPNIfname = regexp.MustCompile(`^` + openvpnIfname + `$`)
	openvpnNetwork     = regexp.MustCompile(`^/run/systemd/network/50-andaru-` + openvpnIfname + `\.network$`)
)

// openvpnSecret is a credential only root reads.
func openvpnSecret(path string) bool {
	return openvpnFile.MatchString(path) && (strings.HasSuffix(path, ".key") || strings.HasSuffix(path, "/auth.txt"))
}

func openvpnUnitName(name string) string { return "andaru-openvpn-" + name + ".service" }

// openvpnClient says an openvpn.conf is a client's.
func openvpnClient(conf []byte) bool {
	return slices.Contains(strings.Split(string(conf), "\n"), "client")
}

func openvpnStamp(name string) string { return openvpnDir + name + ".started" }

// openvpnInstances lists the OpenVPN instances a set carries, by interface name.
func openvpnInstances(set []placed) []string {
	var names []string
	for _, f := range set {
		if openvpnUnit.MatchString(f.path) {
			names = append(names, strings.TrimSuffix(strings.TrimPrefix(f.path, openvpnUnitPrefix), ".service"))
		}
	}
	return names
}

// OpenVPNNotRunning lists the units of the OpenVPN servers placed under root that systemd does not report running, as
// activation checks them (notRunning). A disabled instance is not placed, and a client may wait for its server. An
// instance that cannot be read or asked about is left out and named in err, so it hides no other server's outage.
func OpenVPNNotRunning(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (down []string, err error) {
	unitDir := filepath.Dir(openvpnUnitPrefix)
	entries, err := os.ReadDir(filepath.Join(root, unitDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var set []placed
	for _, e := range entries {
		set = append(set, placed{path: filepath.Join(unitDir, e.Name())})
	}
	var errs []error
	for _, name := range openvpnInstances(set) {
		conf := openvpnDir + name + "/openvpn.conf"
		data, err := os.ReadFile(filepath.Join(root, conf))
		if errors.Is(err, fs.ErrNotExist) {
			continue // an apply is taking the instance away
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		set = append(set, placed{path: conf, data: data})
	}
	for _, unit := range openvpnServerUnits(set) {
		ok, err := unitRunning(ctx, run, unit)
		if err != nil {
			errs = append(errs, fmt.Errorf("ask systemd about %s: %w", unit, err))
		} else if !ok {
			down = append(down, unit)
		}
	}
	return down, errors.Join(errs...)
}

// openvpnSum digests an instance's unit and files as they are on disk, so a certificate cert-sync placed counts as
// what the instance runs on.
func (r Realizer) openvpnSum(name string) (string, error) {
	paths := []string{openvpnUnitPrefix + name + ".service"}
	err := filepath.WalkDir(r.Root+openvpnDir+name, func(path string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			paths = append(paths, strings.TrimPrefix(path, r.Root))
		}
		return err
	})
	if err != nil {
		return "", err
	}
	slices.Sort(paths[1:])
	h := sha256.New()
	for _, path := range paths {
		data, err := os.ReadFile(r.Root + path)
		if err != nil {
			return "", err
		}
		if strings.HasSuffix(path, "/crl.pem") {
			data = crlRevocations(data) // OpenVPN reads a CRL issued again on its own; it revokes nothing new
		}
		fmt.Fprintf(h, "%s\x00%d\x00", path, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// crlRevocations is what decides which peers the CRLs in PEM data refuse: each one's issuer and revoked serials,
// sorted: a CA's first CRL, which revokes nothing, changes nothing either. Data that holds no CRL is itself.
func crlRevocations(data []byte) []byte {
	var out []string
	blocks := 0
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		blocks++
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return data
		}
		for _, e := range crl.RevokedCertificateEntries {
			out = append(out, hex.EncodeToString(crl.RawIssuer)+" "+e.SerialNumber.Text(16))
		}
	}
	if blocks == 0 {
		return data
	}
	slices.Sort(out)
	return []byte(strings.Join(out, "\n"))
}

// openvpn stops the instances the new set dropped, removing their directories, and starts the ones it carries. A
// running instance is restarted only when its files changed: a restart drops every client.
func (r Realizer) openvpn(ctx context.Context, from, to []placed) error {
	had, has := openvpnInstances(from), openvpnInstances(to)
	if len(had) == 0 && len(has) == 0 {
		return nil
	}
	if len(has) > 0 {
		if _, err := os.Stat(r.Root + restorecon); err == nil {
			if _, err := r.Run(ctx, restorecon, "-RF", strings.TrimSuffix(openvpnDir, "/")); err != nil {
				return fmt.Errorf("label %s: %w", openvpnDir, err)
			}
		}
	}
	if err := r.cycleUnits(ctx, had, has, openvpnUnitName, openvpnStamp, r.openvpnSum, "OpenVPN instance"); err != nil {
		return err
	}
	for _, name := range had {
		if !slices.Contains(has, name) {
			if err := os.RemoveAll(r.Root + openvpnDir + name); err != nil {
				return err
			}
			if err := os.Remove(r.Root + openvpnDir + name + ".restart-pending"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// cleanupOpenVPNOnTeardownIfPresent stops and removes instances a host runs with no live generation, as after a
// teardown that stopped half-way.
func (r Realizer) cleanupOpenVPNOnTeardownIfPresent(ctx context.Context) error {
	units, err := filepath.Glob(r.Root + openvpnUnitPrefix + "ovpn*.service")
	if err != nil || len(units) == 0 {
		return err
	}
	var had []placed
	for _, unit := range units {
		if path := strings.TrimPrefix(unit, r.Root); openvpnUnit.MatchString(path) {
			had = append(had, placed{path: path})
		}
	}
	if err := r.place(had, nil); err != nil {
		return err
	}
	return r.openvpn(ctx, had, nil)
}

// syncOpenVPNCertificates rewrites the CA, certificate and key files of running instances, by interface name, that
// changed, and restarts those instances so they present and verify against them. A restart-pending marker, written
// before the first file, carries a failed restart to the next sync.
func (r Realizer) syncOpenVPNCertificates(ctx context.Context, instances map[string]map[string]string) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(instances)) {
		dir := r.Root + openvpnDir + name + "/"
		if _, err := os.Lstat(dir + "openvpn.conf"); errors.Is(err, fs.ErrNotExist) {
			continue // not realized
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		pending := r.Root + openvpnDir + name + ".restart-pending"
		_, err := os.Lstat(pending)
		restart := err == nil
		files := instances[name]
		for _, file := range slices.Sorted(maps.Keys(files)) {
			mode := fs.FileMode(0o644)
			if strings.HasSuffix(file, ".key") {
				mode = 0o400
			}
			if sameRegularFile(dir+file, []byte(files[file]), mode) {
				continue
			}
			// OpenVPN reads a changed crl-verify file at each new TLS session: only a newly revoked certificate needs
			// the restart that ends the sessions it holds.
			if old, err := os.ReadFile(dir + file); file == "crl.pem" && err == nil && bytes.Equal(crlRevocations(old), crlRevocations([]byte(files[file]))) {
				if err := writeAtomic(dir+file, []byte(files[file]), mode); err != nil {
					return fmt.Errorf("place OpenVPN credential %s: %w", filepath.Join(name, file), err)
				}
				continue
			}
			if !restart {
				if err := writeAtomic(pending, []byte("1\n"), 0o600); err != nil {
					return fmt.Errorf("mark OpenVPN restart pending: %w", err)
				}
				restart = true
			}
			if err := writeAtomic(dir+file, []byte(files[file]), mode); err != nil {
				return fmt.Errorf("place OpenVPN credential %s: %w", filepath.Join(name, file), err)
			}
		}
		if !restart {
			continue
		}
		// try-restart leaves a stopped instance stopped: it reads the files when it next starts.
		// A server's restart is waited for and a failed one kept for the next sync; one that fails after OpenVPN reports
		// ready, as it does before it binds its port, is systemd's to retry. A
		// client is ready only once connected, which may never be while this holds the lock: its restart is queued.
		args := []string{"try-restart", openvpnUnitName(name)}
		if conf, err := os.ReadFile(dir + "openvpn.conf"); err == nil && openvpnClient(conf) {
			args = []string{"try-restart", "--no-block", openvpnUnitName(name)}
		}
		if _, err := r.Run(ctx, "/usr/bin/systemctl", args...); err != nil {
			errs = append(errs, fmt.Errorf("restart %s: %w", openvpnUnitName(name), err))
			continue
		}
		// The instance runs on the new files now: the next apply, rendering the same ones, leaves it running.
		if sum, err := r.openvpnSum(name); err != nil {
			errs = append(errs, err)
		} else if err := writeAtomic(r.Root+openvpnStamp(name), []byte(sum), 0o600); err != nil {
			errs = append(errs, err)
		}
		if err := os.Remove(pending); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OpenVPNStatus is the state of each realized instance, by interface name.
type OpenVPNStatus struct {
	Instances []OpenVPNInstanceStatus `json:"instances"`
}

// OpenVPNInstanceStatus is one instance's unit state and, while it runs, what its management interface reports.
type OpenVPNInstanceStatus struct {
	// ID is the saved instance the running configuration was rendered from.
	ID            string          `json:"id"`
	Ifname        string          `json:"ifname"`
	ActiveState   string          `json:"activeState"`
	State         string          `json:"state,omitempty"`
	LocalAddress  string          `json:"localAddress,omitempty"`
	RemoteAddress string          `json:"remoteAddress,omitempty"`
	DCO           *bool           `json:"dco,omitempty"`
	Clients       []OpenVPNClient `json:"clients"`
}

// OpenVPNClient is a client connected to a server.
type OpenVPNClient struct {
	ID             string `json:"cid"`
	CommonName     string `json:"commonName"`
	RealAddress    string `json:"realAddress"`
	VirtualAddress string `json:"virtualAddress,omitempty"`
	Virtual6       string `json:"virtualAddress6,omitempty"`
	BytesReceived  int64  `json:"bytesReceived"`
	BytesSent      int64  `json:"bytesSent"`
	ConnectedSince int64  `json:"connectedSince"`
	Cipher         string `json:"cipher,omitempty"`
}

// openvpnDial connects to an instance's management socket; tests replace it.
var openvpnDial = func(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// openvpnCommand sends one management command and returns its reply: the lines up to END, or the SUCCESS or ERROR
// line. Real-time notifications (lines starting with >) are skipped.
func openvpnCommand(ctx context.Context, root, ifname, command string, multiline bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := openvpnDial(ctx, root+openvpnDir+"run/"+ifname+".sock")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "%s\n", command); err != nil {
		return nil, err
	}
	var lines []string
	scan := bufio.NewScanner(conn)
	scan.Buffer(make([]byte, 64*1024), 1<<20)
	for scan.Scan() {
		line := strings.TrimRight(scan.Text(), "\r")
		switch {
		case strings.HasPrefix(line, ">"):
		case multiline && line == "END":
			return lines, nil
		case strings.HasPrefix(line, "ERROR:"):
			return nil, errors.New(strings.TrimSpace(strings.TrimPrefix(line, "ERROR:")))
		case !multiline && strings.HasPrefix(line, "SUCCESS:"):
			return []string{line}, nil
		default:
			lines = append(lines, line)
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("the management interface closed before replying")
}

// ReadOpenVPNStatus asks systemd whether each realized instance runs and, when it does, its management interface for
// its connection state and clients. It takes no lock: it changes nothing.
func ReadOpenVPNStatus(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (OpenVPNStatus, error) {
	status := OpenVPNStatus{Instances: []OpenVPNInstanceStatus{}}
	units, err := filepath.Glob(root + openvpnUnitPrefix + "ovpn*.service")
	if err != nil {
		return status, err
	}
	for _, unit := range units {
		name := strings.TrimSuffix(strings.TrimPrefix(unit, root+openvpnUnitPrefix), ".service")
		if !validOpenVPNIfname.MatchString(name) {
			continue
		}
		s := OpenVPNInstanceStatus{Ifname: name, Clients: []OpenVPNClient{}}
		if conf, err := os.ReadFile(root + openvpnDir + name + "/openvpn.conf"); err == nil {
			first, _, _ := strings.Cut(string(conf), "\n")
			if id, ok := strings.CutPrefix(first, openvpnInstanceID); ok {
				s.ID = id
			}
		}
		// is-active exits non-zero for anything but active; what it prints says which.
		out, _ := run(ctx, "/usr/bin/systemctl", "is-active", openvpnUnitName(name))
		s.ActiveState = strings.TrimSpace(string(out))
		// A client is activating until it connects: its management interface already answers.
		if s.ActiveState == "active" || s.ActiveState == "activating" {
			// A daemon still starting may not answer yet: its unit state says enough.
			if lines, err := openvpnCommand(ctx, root, name, "state", true); err == nil && len(lines) > 0 {
				f := strings.Split(lines[len(lines)-1], ",")
				if len(f) > 4 {
					s.State, s.LocalAddress, s.RemoteAddress = f[1], f[3], f[4]
				}
			}
			if lines, err := openvpnCommand(ctx, root, name, "status 3", true); err == nil {
				s.Clients, s.DCO = parseOpenVPNStatus(lines)
			}
		}
		status.Instances = append(status.Instances, s)
	}
	return status, nil
}

// parseOpenVPNStatus reads status 3 output: tab-separated rows, each CLIENT_LIST row's columns named by its HEADER.
func parseOpenVPNStatus(lines []string) ([]OpenVPNClient, *bool) {
	clients := []OpenVPNClient{}
	var dco *bool
	var columns []string
	for _, line := range lines {
		f := strings.Split(line, "\t")
		switch {
		case len(f) > 2 && f[0] == "HEADER" && f[1] == "CLIENT_LIST":
			columns = f[2:]
		case len(f) > 1 && f[0] == "CLIENT_LIST":
			col := func(name string) string {
				if i := slices.Index(columns, name); i >= 0 && i+1 < len(f) {
					return f[i+1]
				}
				return ""
			}
			number := func(name string) int64 { n, _ := strconv.ParseInt(col(name), 10, 64); return n }
			clients = append(clients, OpenVPNClient{ID: col("Client ID"), CommonName: col("Common Name"), RealAddress: col("Real Address"),
				VirtualAddress: col("Virtual Address"), Virtual6: col("Virtual IPv6 Address"), BytesReceived: number("Bytes Received"),
				BytesSent: number("Bytes Sent"), ConnectedSince: number("Connected Since (time_t)"), Cipher: col("Data Channel Cipher")})
		case len(f) == 3 && f[0] == "GLOBAL_STATS" && f[1] == "dco_enabled":
			on := f[2] == "1"
			dco = &on
		}
	}
	return clients, dco
}

// ValidOpenVPNClientID says cid is a client ID as OpenVPN numbers them.
func ValidOpenVPNClientID(cid string) bool {
	n, err := strconv.ParseUint(cid, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == cid
}

// ValidOpenVPNClient says ifname is an instance's interface and cid a client ID.
func ValidOpenVPNClient(ifname, cid string) bool {
	return validOpenVPNIfname.MatchString(ifname) && ValidOpenVPNClientID(cid)
}

// DisconnectOpenVPNClient ends one client's session on an instance. It takes no lock: OpenVPN's state is all it
// changes.
func DisconnectOpenVPNClient(ctx context.Context, root, ifname, cid string) error {
	if !ValidOpenVPNClient(ifname, cid) {
		return fmt.Errorf("invalid OpenVPN interface %q or client ID %q", ifname, cid)
	}
	// HALT tells the client to exit; by default it would reconnect at once.
	_, err := openvpnCommand(ctx, root, ifname, "client-kill "+cid+" HALT", false)
	return err
}

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the devices Netplane polls.
const (
	netplaneDeviceTwice           msg.Key = "config.netplane.deviceTwice"
	netplaneDeviceRefused         msg.Key = "config.netplane.deviceRefused"
	netplaneDocumentInvalid       msg.Key = "config.netplane.documentInvalid"
	netplaneDriverRequired        msg.Key = "config.netplane.driverRequired"
	netplaneEndpointCredentials   msg.Key = "config.netplane.endpointCredentials"
	netplaneIDInvalid             msg.Key = "config.netplane.idInvalid"
	netplaneLocalEndpointReserved msg.Key = "config.netplane.localEndpointReserved"
	netplaneNameTooLong           msg.Key = "config.netplane.nameTooLong"
	netplanePollIntervalRange     msg.Key = "config.netplane.pollIntervalRange"
	netplaneSettingInvalid        msg.Key = "config.netplane.settingInvalid"
	netplaneUnixSocketForbidden   msg.Key = "config.netplane.unixSocketForbidden"
)

const (
	// NetplaneLocalID is the ID of this firewall itself among the devices, which no saved one may take.
	NetplaneLocalID = "local"

	NetplaneMinPollInterval = 5 * time.Second
	// NetplaneMaxPollInterval is bounded by Netplane's store, which works out no rates from readings more than 15
	// minutes apart, poll time included.
	NetplaneMaxPollInterval = 10 * time.Minute

	netplaneMaxName    = 128
	netplaneSecretKind = "netplane"
	// netplaneSecretPrefix begins the names the engine gives their secrets.
	netplaneSecretPrefix = "netplane_"
)

type netplaneSettings struct {
	Devices []netplaneDevice `json:"devices,omitempty"`
}

// netplaneDevice is a device Netplane polls. It takes effect when saved; what its polls observe is kept by Netplane's
// own store.
type netplaneDevice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Driver   string `json:"driver"`
	Endpoint string `json:"endpoint"`
	Enabled  bool   `json:"enabled"`
	// PollInterval is in seconds.
	PollInterval int64 `json:"pollInterval"`
	// Settings are the driver's own, which only the driver checks.
	Settings json.RawMessage `json:"settings,omitempty"`
	// Secrets are the credentials, by the name the driver knows them by.
	Secrets map[string]*secretReference `json:"secrets,omitempty"`
}

// settings are the driver's own, their numbers as written: a float64 does not hold each of them.
func (n *netplaneDevice) settings() (out map[string]any, err error) {
	if len(n.Settings) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(n.Settings))
	decoder.UseNumber()
	err = decoder.Decode(&out)
	return out, err
}

func (n *netplaneDevice) secrets() []channelSecret { return namedSecrets(n.Secrets) }

// NetplaneDevice is a saved device with its credentials.
type NetplaneDevice struct {
	ID, Name, Driver, Endpoint string
	Enabled                    bool
	// PollInterval is saved in whole seconds.
	PollInterval time.Duration
	Settings     map[string]any
	// Secrets are the credentials, by the name the driver knows them by.
	Secrets map[string]secret.SecretValue
	// Version is the device's saved version; a change names the one it was made from, "0" for a new device.
	Version Version
}

var (
	netplaneID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// netplaneUserinfo finds credentials in an endpoint, which is shown to whoever may read the configuration.
	netplaneUserinfo = regexp.MustCompile(`^([^/?#]*://)?[^/?#]*@`)
)

// Check refuses a device no driver may be given, with the path of the field at fault.
func (n NetplaneDevice) Check() (string, *msg.Error) {
	endpoint := strings.ToLower(strings.TrimSpace(n.Endpoint))
	switch {
	// "." and ".." are no path segments: such a device could be saved, but not reached to remove it.
	case !netplaneID.MatchString(n.ID) || n.ID == NetplaneLocalID || n.ID == "." || n.ID == "..":
		return "/id", msg.New(netplaneIDInvalid)
	case utf8.RuneCountInString(n.Name) > netplaneMaxName:
		return "/name", msg.New(netplaneNameTooLong).With(map[string]any{"max": netplaneMaxName})
	case n.Driver == "":
		return "/driver", msg.New(netplaneDriverRequired)
	case endpoint == "":
		return "/endpoint", msg.New(netplaneDriverRequired)
	// The engine runs as root, and this firewall is already the built-in device.
	case strings.HasPrefix(endpoint, "unix://"):
		return "/endpoint", msg.New(netplaneUnixSocketForbidden)
	// The built-in device's, which runs diagnostics in process.
	case strings.HasPrefix(endpoint, "local://"):
		return "/endpoint", msg.New(netplaneLocalEndpointReserved)
	case netplaneUserinfo.MatchString(endpoint):
		return "/endpoint", msg.New(netplaneEndpointCredentials)
	case n.PollInterval < NetplaneMinPollInterval || n.PollInterval > NetplaneMaxPollInterval || n.PollInterval%time.Second != 0:
		return "/pollInterval", msg.New(netplanePollIntervalRange).With(map[string]any{"minimum": NetplaneMinPollInterval.String(), "maximum": NetplaneMaxPollInterval.String()})
	}
	if key, unfit := jsonprofile.Unfit(n.Settings); unfit {
		return "/settings", msg.New(netplaneSettingInvalid).With(map[string]any{"name": key})
	}
	return "", nil
}

// netplaneInterval is a saved interval, one past the limit when it is far past it, which would overflow.
func netplaneInterval(seconds int64) time.Duration {
	return time.Duration(max(0, min(seconds, int64(NetplaneMaxPollInterval/time.Second)+1))) * time.Second
}

// validateNetplane checks what every saved device meets, however it came to be saved. A driver checks its own settings
// and credentials, when a device is saved through the API and at every poll.
func validateNetplane(d *declaration) []FieldError {
	var out []FieldError
	seen := map[string]bool{}
	for i, n := range d.Netplane.Devices {
		at := fmt.Sprintf("/netplane/devices/%d", i)
		if path, m := (NetplaneDevice{ID: n.ID, Name: n.Name, Driver: n.Driver, Endpoint: n.Endpoint, PollInterval: netplaneInterval(n.PollInterval)}).Check(); m != nil {
			out = append(out, fieldError(at+path, m))
		}
		if seen[n.ID] {
			out = append(out, fieldError(at+"/id", msg.New(netplaneDeviceTwice).With(map[string]any{"id": n.ID})))
		}
		seen[n.ID] = true
	}
	return out
}

// netplaneDevicesOf are state's devices. A credential a recovery left unresolved is absent, which the driver refuses.
func netplaneDevicesOf(state *savedState) ([]NetplaneDevice, error) {
	out := make([]NetplaneDevice, 0, len(state.Config.Netplane.Devices))
	for i := range state.Config.Netplane.Devices {
		n := &state.Config.Netplane.Devices[i]
		device := NetplaneDevice{ID: n.ID, Name: n.Name, Driver: n.Driver, Endpoint: n.Endpoint, Enabled: n.Enabled,
			PollInterval: time.Duration(n.PollInterval) * time.Second, Secrets: map[string]secret.SecretValue{},
			Version: state.Versions[objectKey{CollectionNetplaneDevices, n.ID}].Version}
		var err error
		if device.Settings, err = n.settings(); err != nil {
			return nil, err
		}
		for key, ref := range n.Secrets {
			if !ref.Unresolved {
				device.Secrets[key] = coreValue(state.Secrets, ref.Secret)
			}
		}
		out = append(out, device)
	}
	return out, nil
}

// Package traffic evaluates hypothetical packets and domain lookups against Andaru's
// configuration using pfBlockerNG's shared firewall evaluator (fwsim).
package traffic

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// Mode selects which configuration snapshot the simulator evaluates.
type Mode string

const (
	ModeSaved Mode = "saved"
	ModeLive  Mode = "live"
)

// Protocol is the transport or network protocol of a simulated packet.
type Protocol string

const (
	ProtoTCP    Protocol = "tcp"
	ProtoUDP    Protocol = "udp"
	ProtoICMP   Protocol = "icmp"
	ProtoICMPv6 Protocol = "icmpv6"
)

// Verdict is the overall outcome of a simulation.
type Verdict string

const (
	VerdictAccept  Verdict = "accept"
	VerdictDrop    Verdict = "drop"
	VerdictReject  Verdict = "reject"
	VerdictNoRoute Verdict = "no_route"
	VerdictUnknown Verdict = "unknown"
)

// StepStage groups steps along the packet pipeline.
type StepStage string

const (
	StageDNS         StepStage = "dns"
	StageIngress     StepStage = "ingress"
	StagePrerouting  StepStage = "prerouting"
	StageRouting     StepStage = "routing"
	StageFilter      StepStage = "filter"
	StagePostrouting StepStage = "postrouting"
	StageVerdict     StepStage = "verdict"
)

// StepStatus is how an individual step ended.
type StepStatus string

const (
	StatusPass      StepStatus = "pass"
	StatusTransform StepStatus = "transform"
	StatusAccept    StepStatus = "accept"
	StatusDrop      StepStatus = "drop"
	StatusReject    StepStatus = "reject"
	StatusBlocked   StepStatus = "blocked"
	StatusUnknown   StepStatus = "unknown"
	StatusInfo      StepStatus = "info"
	StatusWarn      StepStatus = "warn"
	StatusAlert     StepStatus = "alert"
	StatusSkipped   StepStatus = "skipped"
	StatusError     StepStatus = "error"
)

// TargetKind indicates whether the requested destination is an IP address or a domain/URL.
type TargetKind string

const (
	TargetAddress TargetKind = "address"
	TargetDomain  TargetKind = "domain"
)

// Chain is the netfilter chain evaluated for a packet.
type Chain string

const (
	ChainInput   Chain = "input"
	ChainForward Chain = "forward"
	ChainNone    Chain = "none"
)

// ValidationCode identifies why a single request field failed validation.
type ValidationCode string

const (
	ValidationMode        ValidationCode = "mode"
	ValidationIngress     ValidationCode = "ingress"
	ValidationProtocol    ValidationCode = "protocol"
	ValidationSrcIP       ValidationCode = "srcIp"
	ValidationDestination ValidationCode = "destination"
	ValidationFamily      ValidationCode = "family"
	ValidationICMP        ValidationCode = "icmp"
	ValidationICMPv6      ValidationCode = "icmpv6"
	ValidationICMPType    ValidationCode = "icmpType"
	ValidationSrcPort     ValidationCode = "srcPort"
	ValidationDstPort     ValidationCode = "dstPort"
)

// CoreClient is the subset of pfblockerng.Client the simulator uses.
type CoreClient interface {
	LookupListed(ctx context.Context, addresses []netip.Addr) ([]pfblockerng.ListedAddress, error)
	SimulateDNS(ctx context.Context, req pfblockerng.DNSSimulateRequest) (pfblockerng.DNSSimulateResult, error)
	AddressChanges(ctx context.Context, client, target netip.Addr) ([]pfblockerng.Change, error)
	Update(ctx context.Context) (pfblockerng.UpdateState, error)
}

// Request is the user-supplied probe for POST /api/v1/traffic/simulate.
type Request struct {
	Mode             Mode     `json:"mode,omitempty"`
	IngressSegmentID string   `json:"ingressSegmentId"`
	Protocol         Protocol `json:"protocol"`
	SrcIP            string   `json:"srcIp"`
	SrcPort          *int     `json:"srcPort,omitempty"`
	Destination      string   `json:"destination"`
	DstPort          *int     `json:"dstPort,omitempty"`
	ICMPType         string   `json:"icmpType,omitempty"`
	ResolveUpstream  bool     `json:"resolveUpstream,omitempty"`
}

// Input carries the configuration declarations and host observations for one simulation.
type Input struct {
	// Declaration is the configuration being simulated (saved or live).
	Declaration json.RawMessage
	// LiveDeclaration is the live applied configuration, used when Mode == ModeSaved to tell
	// which pfBlockerNG sets exist unchanged in both.
	LiveDeclaration json.RawMessage
	// SavedDiffersFromLive says whether the simulated saved configuration differs from live.
	SavedDiffersFromLive bool
	// PfbWaiting says the engine has an unconfirmed apply or a pfBlockerNG settings file Core
	// has not yet been notified to follow, so live sets are not authoritative.
	PfbWaiting bool
	// ComparePfbSets reports the Core sets that can be used to simulate the saved settings.
	ComparePfbSets func(context.Context, *pfblockerng.Settings, *pfblockerng.Settings) map[string]bool
	// SuggestChanges permits advice for an account authorized to write the configuration.
	SuggestChanges   bool
	LiveLinks        []host.LinkStatus
	LiveLeases6      []generation.Lease6View
	Leases6Available bool
	LivePrefixes     *generation.PrefixView
	// Core is nil when pfBlockerNG Core is not wired or unreachable.
	Core CoreClient
	// Now is the time by which a rule's Schedule is active or not.
	Now time.Time

	// held is whether the sets of some tables hold the address heldAddr, whatever Core says: a change that is tried out.
	held            map[string]bool
	heldAddr        netip.Addr
	unchangedTables map[string]bool
}

// ReferenceCollection names the saved collection or simulator component an object reference points to.
type ReferenceCollection string

const (
	refDefaultPolicy ReferenceCollection = "policy"
	refCrowdSec      ReferenceCollection = "pfblockerng.crowdsec"
)

// ObjectRef identifies the configuration object or system component that decided a step.
type ObjectRef struct {
	Collection ReferenceCollection `json:"collection"`
	ID         string              `json:"id,omitempty"`
	Name       string              `json:"name,omitempty"`
	Number     int                 `json:"number,omitempty"`
	Kind       string              `json:"kind,omitempty"`
}

// ZoneBadge describes a zone badge shown beside an ingress or routing step.
type ZoneBadge struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color,omitempty"`
}

// Note is a structured localized message code with arguments (used for warnings and notes).
type Note struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
}

// Step is one stage of the trace, expressed as structured codes and arguments.
type Step struct {
	ID         string         `json:"id"`
	Stage      StepStage      `json:"stage"`
	Status     StepStatus     `json:"status"`
	Code       string         `json:"code"`
	Params     map[string]any `json:"params,omitempty"`
	Ref        *ObjectRef     `json:"ref,omitempty"`
	Zone       *ZoneBadge     `json:"zone,omitempty"`
	IsFirewall bool           `json:"isFirewall,omitempty"`
	Tuple      string         `json:"tuple,omitempty"`
	NoteCode   string         `json:"noteCode,omitempty"`
	NoteParams map[string]any `json:"noteParams,omitempty"`
}

// TargetTrace is the firewall trace for one destination IP address resolved from a domain.
type TargetTrace struct {
	Address       string     `json:"address"`
	Verdict       Verdict    `json:"verdict"`
	VerdictCode   string     `json:"verdictCode"`
	Chain         Chain      `json:"chain"`
	OriginalTuple string     `json:"originalTuple"`
	FinalTuple    string     `json:"finalTuple"`
	FinalNote     *Note      `json:"finalNote,omitempty"`
	DecidedBy     *ObjectRef `json:"decidedBy,omitempty"`
	Warnings      []Note     `json:"warnings"`
	Steps         []Step     `json:"steps"`
}

// Response is the JSON result of a traffic simulation.
type Response struct {
	Mode          Mode          `json:"mode"`
	Version       string        `json:"version,omitempty"`
	TargetKind    TargetKind    `json:"targetKind"`
	Target        string        `json:"target"`
	Verdict       Verdict       `json:"verdict"`
	VerdictCode   string        `json:"verdictCode"`
	Chain         Chain         `json:"chain"`
	OriginalTuple string        `json:"originalTuple,omitempty"`
	FinalTuple    string        `json:"finalTuple,omitempty"`
	FinalNote     *Note         `json:"finalNote,omitempty"`
	DecidedBy     *ObjectRef    `json:"decidedBy,omitempty"`
	Warnings      []Note        `json:"warnings"`
	Steps         []Step        `json:"steps"`
	Targets       []TargetTrace `json:"targets,omitempty"`
	// Changes turn the result around, the one with the narrowest effect first. Each works alone, but for
	// a target that is blocked at two layers, dns and another: it takes one of each.
	Changes []Change `json:"changes,omitempty"`
}

// ValidationIssue is a structured validation error for a single request field.
type ValidationIssue struct {
	Field  string
	Code   ValidationCode
	Params map[string]any
}

// ValidationError collects all probe validation failures.
type ValidationError struct {
	Issues []ValidationIssue
}

func (e *ValidationError) Error() string { return "traffic simulation request is invalid" }

// firewallZone is Andaru's built-in zone representing the firewall itself.
const firewallZone = "zon_firewall"

// webInterfacePort is where andaru-web listens on management addresses (internal/render/web.go).
const webInterfacePort = 8443

// Declaration JSON subset decoded for simulation (mirrors internal/render/model.go).
type declaration struct {
	Links    []savedLink    `json:"links"`
	Segments []savedSegment `json:"segments"`
	Zones    []savedZone    `json:"zones"`
	Aliases  struct {
		Addresses []addressAlias `json:"addresses"`
		Ports     []portAlias    `json:"ports"`
	} `json:"aliases"`
	Rules     []firewallRule `json:"rules"`
	Schedules []struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Ranges []struct {
			Weekdays []int  `json:"weekdays"`
			Start    string `json:"start"`
			End      string `json:"end"`
		} `json:"ranges"`
	} `json:"schedules"`
	Clock struct {
		TimeZone string `json:"timeZone"`
	} `json:"clock"`
	NAT struct {
		Outbound struct {
			Mode string `json:"mode"`
		} `json:"outbound"`
		PortForwards []portForward `json:"portForwards"`
		OneToOne     []oneToOne    `json:"oneToOne"`
	} `json:"nat"`
	Management *struct {
		Segment          string   `json:"segment"`
		AllowedSources   []string `json:"allowedSources"`
		RecoverySegments []string `json:"recoverySegments"`
		Zones            []string `json:"zones"`
		SSH              *struct {
			Enabled bool `json:"enabled"`
			Port    int  `json:"port"`
		} `json:"ssh"`
	} `json:"management"`
	DHCP  []dhcpEntry  `json:"dhcp"`
	DHCP6 []dhcp6Entry `json:"dhcp6"`
	DNS   *struct {
		Segments []string `json:"segments"`
	} `json:"dns"`
	VirtualAddresses []virtualAddress `json:"virtualAddresses"`
	Routes           []staticRoute    `json:"routes"`
	VPN              vpnSettings      `json:"vpn"`
	Logs             *struct {
		Firewall *struct {
			DefaultPolicy bool `json:"defaultPolicy"`
		} `json:"firewall"`
	} `json:"logs"`
}

type savedLink struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Kind         render.LinkKind `json:"kind"`
	Enabled      bool            `json:"enabled"`
	PermanentMac string          `json:"permanentMac"`
	Parent       string          `json:"parent"`
	VLANID       *int            `json:"vlanId"`
}

type savedSegment struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Link       string `json:"link"`
	Zone       string `json:"zone"`
	Addressing struct {
		IPv4 struct {
			Mode      render.IPv4Mode `json:"mode"`
			Addresses []string        `json:"addresses"`
			Gateway   string          `json:"gateway"`
		} `json:"ipv4"`
		IPv6 struct {
			Mode                render.IPv6Mode `json:"mode"`
			Addresses           []string        `json:"addresses"`
			Gateway             string          `json:"gateway"`
			RequestPrefixLength *int            `json:"requestPrefixLength"`
			From                string          `json:"from"`
		} `json:"ipv6"`
	} `json:"addressing"`
}

type savedZone struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
}

type addressAlias struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Address string   `json:"address"`
	Prefix  string   `json:"prefix"`
	First   string   `json:"first"`
	Last    string   `json:"last"`
	Members []string `json:"members"`
}

type portAlias struct {
	ID       string   `json:"id"`
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports"`
	Types    []string `json:"types"`
	Members  []string `json:"members"`
}

type ruleSide struct {
	Zones     []string `json:"zones"`
	Addresses []string `json:"addresses"`
	Not       bool     `json:"not"`
}

type firewallRule struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Action  string   `json:"action"`
	From    ruleSide `json:"from"`
	To      ruleSide `json:"to"`
	Ports   []string `json:"ports"`
	Log     bool     `json:"log"`
	// Schedule is the ID of the Schedule that the rule follows.
	Schedule string `json:"schedule"`
}

type natPoint struct {
	Self    bool   `json:"self"`
	Address string `json:"address"`
}

type portForward struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Enabled      bool      `json:"enabled"`
	Family       string    `json:"family"`
	IngressZones []string  `json:"ingressZones"`
	Protocol     string    `json:"protocol"`
	From         []string  `json:"from"`
	FromNegated  bool      `json:"fromNegated"`
	To           natPoint  `json:"to"`
	ToNegated    bool      `json:"toNegated"`
	Ports        string    `json:"ports"`
	NoRedirect   bool      `json:"noRedirect"`
	Target       *natPoint `json:"target"`
	TargetPort   *int      `json:"targetPort"`
	FilterRule   string    `json:"filterRule"`
	Reflection   bool      `json:"reflection"`
}

type oneToOne struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Enabled            bool     `json:"enabled"`
	Zone               string   `json:"zone"`
	NoBinat            bool     `json:"noBinat"`
	External           string   `json:"external"`
	Internal           string   `json:"internal"`
	Destination        []string `json:"destination"`
	DestinationNegated bool     `json:"destinationNegated"`
	Reflection         bool     `json:"reflection"`
}

type dhcpEntry struct {
	ID      string `json:"id"`
	Segment string `json:"segment"`
}

type dhcp6Entry struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Segment          string `json:"segment"`
	PrefixDelegation *struct {
		Prefix   string `json:"prefix"`
		SubnetID string `json:"subnetId"`
		Length   *int   `json:"length"`
	} `json:"prefixDelegation"`
}

type virtualAddress struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Address     string `json:"address"`
	HostSegment string `json:"hostSegment"`
}

type staticRoute struct {
	ID          string `json:"id"`
	Destination string `json:"destination"`
	Target      struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"target"`
	Gateway string `json:"gateway"`
	Metric  uint32 `json:"metric"`
	Enabled bool   `json:"enabled"`
}

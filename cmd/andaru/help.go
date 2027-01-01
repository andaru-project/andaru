package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
)

// Every help line stays within 80 columns; help_test.go checks it. The man pages in packaging/man are these texts,
// rendered: manpage_test.go checks them, and
// go test ./cmd/andaru ./cmd/andaru-web -update-man rewrites them.

const topUsage = `usage: andaru engine [OPTIONS]
       andaru ctl [--socket PATH] COMMAND [ARGUMENTS]
       andaru realize [--state-dir PATH] VERB [ARGUMENTS]
       andaru outbound [--bus-socket PATH] [--cache-dir PATH]
       andaru netplane
       andaru metrics [--credentials DIR]
       andaru firewall-log
       andaru addon-sockets UNIT... -- COMMAND [ARGUMENTS]
       andaru hash-password < PASSWORD
`

const topHelp = `Andaru is a Free Software firewall platform. The engine owns the saved
configuration and serves a root-only local API; ctl drives that API; realize
makes saved networking live on the host.

` + topUsage + `
Commands:
  engine    Run the engine: the local API, saved configuration and identities
  ctl       Read and change the configuration through the running engine
  realize   Privileged host steps the engine and systemd units run
  outbound  The unprivileged service that sends notifications and fetches lists
  netplane  The unprivileged service that reads the network's other devices
  metrics   The unprivileged listener that serves the box's metrics to scrapers
  firewall-log
            The service that writes the firewall log
  addon-sockets
            Put an add-on's passed sockets in order and run its container
  hash-password
            Hash a new admin password for the installer's seed

Run 'andaru <command> --help' for the options of a command.
`

const engineUsage = `usage: andaru engine [--socket PATH] [--state-dir PATH]
                     [--web-socket PATH --web-uid UID --web-gid GID
                      --web-origin HTTPS_ORIGIN ...]
`

const engineHelp = `Run the Andaru engine: it owns the state directory and serves the root-only
local API on a Unix socket. The web options also serve a dedicated socket to
andaru-web: give --web-socket and at least one --web-origin, and --web-uid
and --web-gid unless /etc/andaru/engine-web-peer holds them; without it,
they are the andaru-web account's.

` + engineUsage + `
Options:
  --socket PATH        absolute local engine socket path
                       (default ` + defaultSocket + `)
  --state-dir PATH     absolute private state directory
                       (default ` + defaultStateDir + `)
  --web-socket PATH    absolute dedicated web engine socket path
  --web-uid UID        exact non-root static web process UID
  --web-gid GID        exact non-root static web socket group GID
  --web-origin HTTPS_ORIGIN
                       exact HTTPS management origin; repeat for each origin
`

const realizeUsage = `usage: andaru realize [OPTIONS] activate|confirm|lists-follow N
       andaru realize [OPTIONS] rollback N deadline|requested
       andaru realize [OPTIONS] boot|leases|prefixes|aliases|schedules
       andaru realize [OPTIONS] lists
       andaru realize [OPTIONS] factory-reset|factory-reset-cleanup
       andaru realize [OPTIONS] addons-release-hold
       andaru realize [OPTIONS] addon-stage SLUG DIGEST
       andaru realize [OPTIONS] addon-unstage SLUG STORAGE IMAGE
       andaru realize [OPTIONS] addon-ctl start|stop|restart SLUG
       andaru realize [OPTIONS] addon-bus-tokens|cert-sync|addon-event PATH
       andaru realize [OPTIONS] addon-log SLUG NAME LINES PATH DIGEST
       andaru realize [OPTIONS] addon-catalog-fetch FLOOR SERIAL PATH
       andaru realize [OPTIONS] wg-status|ipsec-status|openvpn-status PATH
       andaru realize [OPTIONS] upnp-status|rule-counters PATH
       andaru realize [OPTIONS] rule-counters-save
       andaru realize [OPTIONS] ipsec-ctl initiate|terminate CONNECTION
       andaru realize [OPTIONS] upnp-ctl clear
       andaru realize [OPTIONS] upnp-ready
       andaru realize [OPTIONS] openvpn-ctl disconnect IFACE CLIENT
       andaru realize [OPTIONS] acme-http01-open IFACE...
       andaru realize [OPTIONS] acme-http01-close
       andaru realize [OPTIONS] update-check|update-stage
       andaru realize [OPTIONS] update-rollback|update-reboot
       andaru realize [OPTIONS] update-trial|update-baseline
       andaru realize [OPTIONS] set-hostname NAME
       andaru realize [OPTIONS] console-password < HASH
`

const realizeHelp = `Privileged host steps. The engine runs them in transient systemd units, and
Andaru's own units and timers run the rest; they are not meant to be typed.

` + realizeUsage + `
Verbs:
  activate N           Make generation N live
  rollback N REASON    Roll generation N back to the previous one; REASON is
                       deadline or requested
  confirm N            Keep generation N as the confirmed one boot uses
  boot                 Copy the confirmed generation into /run at boot
  leases               Publish DHCP lease names and route delegated prefixes
  prefixes             Follow delegated prefixes and management zone addresses
  aliases              Load the fetched URL and host-name alias lists into nft
  schedules            Turn each Schedule of the firewall rules on or off
  lists                Load the packet filter with pfBlockerNG's lists again,
                       after a boot or a rollback loaded it with them empty
  lists-follow N       Have pfBlockerNG put generation N's settings into effect,
                       once N is confirmed
  addons-release-hold  Release the boot add-on hold once settings are ready
  addon-stage S D      Pull and verify the container image of add-on S's
                       manifest D (pinned, or the catalog's entry)
  addon-unstage S T I  Remove add-on S's unreferenced staged copy of image I
                       from storage T (root or user)
  addon-ctl ACT SLUG   Start, stop, or restart an applied add-on unit
  addon-bus-tokens F   Sync runtime add-on event bus token files from file F
  cert-sync F          Place the certificates in file F where their services
                       read them, and reload the web server; F is removed
  addon-event F        Run the add-on event handler for the event in file F, and
                       carry out its actions; F is removed
  addon-log S N L F D  Read bounded tail of file log N of add-on S's manifest D
                       into file F
  addon-catalog-fetch FLOOR SERIAL F
                       Download the signed add-on catalog unless it is SERIAL
                       or older than FLOOR, for the engine to make current;
                       result in file F
  wg-status F          Write the WireGuard interfaces' and peers' state into
                       file F, keys left out
  ipsec-status F       Write strongSwan's state, its connections and their SAs,
                       into file F
  ipsec-ctl A C        Initiate or terminate (A) IPsec connection C (ips_...)
  upnp-status F        Write miniupnpd's state and its port mappings into file F
  rule-counters F      Write the firewall's counters into file F: packets,
                       bytes, refused attempts and connection traffic, by rule
                       and default policy, and their totals
  rule-counters-save   Add the loaded rules' counters to the totals kept across
                       reboots
  upnp-ctl clear       Restart miniupnpd, dropping every port mapping
  upnp-ready           Check that each UPnP listen interface has exactly the
                       IPv4 addresses listed for it in miniupnpd's file, and
                       that the uplink has an IPv4 address
  openvpn-status F     Write the OpenVPN instances' state and connected clients
                       into file F
  openvpn-ctl disconnect I C
                       Disconnect client ID C from OpenVPN interface I (ovpn...)
  acme-http01-open I.. Redirect port 80 on interfaces I to the HTTP-01 responder
  acme-http01-close    Stop redirecting port 80 to the HTTP-01 responder
  factory-reset        Install the running image afresh, with the install seed
                       left in the state tree, and restart into it
  factory-reset-cleanup
                       Delete the installation a factory reset replaced, once
                       the new one runs and is the default one
  update-check         Check for signed appliance image updates and cache status
  update-stage         Download and stage the next signed appliance image
  update-rollback      Queue rollback to the previous appliance image
  update-reboot        Reboot the appliance into the staged deployment
  update-trial         Watch an image that has not run well on this box yet, for
                       up to 10 minutes, and note that it has once it is healthy
  update-baseline      Write down what fails now, which the check of a later
                       update leaves out
  set-hostname NAME    Set the static appliance hostname via hostnamectl
  console-password     Give the console account admin the password whose hash
                       is on standard input: the web interface admin's

Options:
  --state-dir PATH   absolute private state directory
                     (default ` + defaultStateDir + `)
  --bus-socket PATH  the engine's event bus socket, told of each activate,
                     confirm and rollback; without it, the bus is not told
`

const outboundUsage = "usage: andaru outbound [--bus-socket PATH] [--cache-dir PATH]\n"

const outboundHelp = `Run andaru-outbound, the unprivileged service that talks to the outside world
for the engine: it reads delivery jobs from the event bus and sends them,
fetches the lists of the address aliases fed from a URL or from host names,
sends dynamic DNS updates, runs ACME orders, answering HTTP-01 challenges on
port 8480 while one is open, pushes the settings repository, and relays the
engine's connections to the OpenID Connect provider.
Its systemd unit runs it as the andaru-outbound user.

` + outboundUsage + `
Options:
  --bus-socket PATH  the bus socket for Andaru's services
                     (default /run/andaru-services/bus.sock)
  --cache-dir PATH   where sent job IDs, jobs waiting for a retry and the
                     settings repository's clone are kept
                     (default $CACHE_DIRECTORY, else /var/cache/andaru-outbound)
`

const netplaneUsage = "usage: andaru netplane\n"

const netplaneHelp = `Run andaru-netplane, the unprivileged service that reads the network's other
devices for the engine: it connects to a device only when the engine asks it to,
with the credentials the engine sends along, and only to addresses the engine
allows. Its systemd socket starts it as the andaru-netplane user when the engine
first reads a device. It forgets a device 15 minutes after it last read it, and
stops once it has forgotten them all.

` + netplaneUsage

const metricsUsage = "usage: andaru metrics [--credentials DIR]\n"

const metricsHelp = `Run andaru-metrics, the unprivileged listener that serves the box's metrics to
scrapers such as Prometheus: GET / lists the paths that answer, /metrics is
node_exporter's, proxied, and pfBlockerNG's, which the engine asks its Core for,
/addons/SLUG/metrics[/NAME] a running add-on's metric, proxied to its loopback
endpoint where the engine says it answers, and /addons/metrics every add-on's
CPU, memory, I/O, pressure, task and network figures, which the engine reads
from its unit. It listens on the addresses of the interfaces and on the virtual
addresses its configuration names, and follows them as they change. It reads its
configuration, and its certificate and key for HTTPS, from its systemd
credentials. Its systemd unit runs it as the andaru-metrics user.

` + metricsUsage + `
Options:
  --credentials DIR  absolute directory of metrics_metrics.json, .crt and .key
                     (default $CREDENTIALS_DIRECTORY)
`

const firewallLogUsage = "usage: andaru firewall-log\n"

const firewallLogHelp = `Run andaru-firewall-log, the service that writes the firewall log: it reads
the packets that Andaru's rules log from netlink group 1 and writes each to the
journal namespace firewall, with its rule, addresses and ports as fields. If
packets come faster than the journal takes them, the log says how many are
missing. Its systemd unit runs it as the andaru-firewall-log user, with
CAP_NET_ADMIN. To read the log, run journalctl --namespace=firewall.

` + firewallLogUsage

const addonSocketsUsage = "usage: andaru addon-sockets UNIT... -- COMMAND [ARGUMENTS]\n"

const addonSocketsHelp = `Put the sockets systemd passed an add-on's service in the order of its socket
units, then run COMMAND in its place. Each UNIT is a socket unit's
FileDescriptorName; descriptors go by their unit's place among the UNITs and
keep their order within a unit, from descriptor 3. systemd passes several
units' descriptors in no fixed order; LISTEN_FDNAMES says which is which.
An add-on's service runs it as the add-on's user.

` + addonSocketsUsage

const ctlUsage = "usage: andaru ctl [--socket PATH] COMMAND [ARGUMENTS]\n"

// ctlCommand is the help of one `andaru ctl` command: a one-line summary for the command
// list, the usage lines a usage error prints, and the details --help adds.
type ctlCommand struct{ name, summary, usage, details string }

var ctlCommands = []ctlCommand{
	{"links", "Show the host's network interfaces and their addresses",
		"usage: andaru ctl links\n",
		"\nThe interfaces the kernel reports now, as JSON on stdout.\n"},
	{"prefixes", "Show the delegated IPv6 prefixes and how they are used",
		"usage: andaru ctl prefixes\n",
		"\nEach WAN's requested length, its current prefix and lifetimes, each\ndelegated segment's /64 and each pool's range, as JSON on stdout.\n"},
	{"leases", "Show the DHCPv4 and DHCPv6 leases",
		"usage: andaru ctl leases\n",
		"\nThe DHCPv4 and DHCPv6 leases snapshot, as JSON on stdout.\n"},
	{"lldp", "Show live LLDP neighbors discovered on host interfaces",
		"usage: andaru ctl lldp\n",
		"\nThe LLDP neighbors systemd-networkd currently reports, as JSON on stdout.\n"},
	{"offloads", "Show the live offloads of the Ethernet devices",
		"usage: andaru ctl offloads\n",
		"\nWhether each offload Andaru manages runs on each Ethernet device, and whether\nthe device can change it, as JSON on stdout.\n"},
	{"ddns", "Show the dynamic DNS entries' state; update one now",
		`usage: andaru ctl ddns
       andaru ctl ddns update ID
`, `
Without a command, prints each entry's state as JSON on stdout: for each
family, the address it should publish, the address last published and when,
and the provider's last answer. The entries are the configuration
collection ddns.

Commands:
  update  Send entry ID's addresses now; this also lifts the hold a
          provider's refusal put on the entry. Within 10 seconds of the
          last update asked for the entry, the engine refuses with
          RATE_LIMITED and says how long to wait
`},
	{"pfblockerng", "Show pfBlockerNG's state, update groups, add unlocks",
		`usage: andaru ctl pfblockerng
       andaru ctl pfblockerng update [--force-parse] [--force-download WHAT]
       andaru ctl pfblockerng unlocks
       andaru ctl pfblockerng unlock ADDRESS [1m|5m|15m|1h|24h]
       andaru ctl pfblockerng lock ADDRESS
`, `
Without a command, prints as JSON on stdout whether a group, or a DNS setting
that blocks by itself, is on and, while one is, whether pfBlockerNG runs, its
last Update, whether a confirmed change still waits for one, each feed's last
successful check and that of the country data, and the groups, feeds, countries,
AS numbers and categories that failed, with why and since when. Without either,
core and outpost are false whether they run or not.
A change waits until it is confirmed; pfBlockerNG then puts it into effect in
an Update at the next quarter hour, whether or not a scheduled download is
due. A feed whose address or script changed keeps its entries until its next
scheduled check, or until a forced download. A changed script is also used
when --force-parse is given. A feed that is downloaded once, or never
updated, has no scheduled check: only --force-download feeds or all gets it
again.
The IP groups are the configuration collection pfblockerng/ipLists, and the
feeds that they hold are pfblockerng/ipFeeds. Those that block names in DNS are
pfblockerng/dnsLists and pfblockerng/dnsFeeds. An entry of kind category, such
as ut1/adult, takes a category blacklist of the university Toulouse Capitole;
categories in pfblockerng/dnsSettings says how often those update. DNS groups
need the DNS service, as do
the settings in pfblockerng/dnsSettings, of which some block without a group:
tldAllow, idn, safeSearch, youtube and blockDoh. The JSON calls the groups
lists. The policies, pfblockerng/policies, have DNS answer some clients in
another way, always or while a schedule is active, and the same five settings
of theirs block without a group too. They are in order, and the first decides,
but a DNS group of your own text comes before TLD Allow and IDN Blocking of any
policy, and those before feeds. Whom they are for are pfblockerng/userGroups,
of pfblockerng/users, networks and address aliases. A DNS group with policyOnly
blocks only for the clients of the policies that name it. The hooks,
pfblockerng/hooks, are Starlark scripts that pfBlockerNG runs, in order and not
as root, before an Update builds the lists (hook_pre_*.star) and after it
applies them (hook_post_*.star). They run only while a group or such a setting
is on: pre hooks when an Update builds something, post hooks after an apply
that put them in place, so none runs when the lists were not applied. One that
fails or runs out of time does not fail the Update. A hook can make web
requests with http, which refuses a redirect unless follow_redirects = True is
given; it cannot start programs. Keep secrets out of a hook's text: whoever may
read the configuration reads it, and history and backups keep it. A secret
written into a hook is the administrator's own responsibility.

Commands:
  update  Make the lists from the running configuration now instead of at
          a quarter hour. It downloads what is new or failed before.
          --force-parse reads every feed's last download again. Alone, it
          does not look up changed domain names in a Custom List: they
          wait for the next Update without it.
          --force-download also downloads again, whether due or not:
          none       nothing, which is the default
          scheduled  every feed, but one that has its list and is downloaded
                     once or never updated
          feeds      every feed
          all        every feed, the country data, the AS number data and
                     the category blacklists
          Refused while an Update runs (UPDATE_RUNS), while an apply awaits
          its confirmation (APPLY_PENDING) and while no group, and no DNS
          setting or policy that blocks by itself, is on
          (PFBLOCKERNG_OFF)
  unlocks Print as JSON the addresses that a group blocks and that are let
          through for a while, each with the groups and its end. queued says
          that the last change is not carried out yet: it takes seconds with
          very large lists, and waits while an Update runs or Outpost does
          not. It happens by itself, but an unlock that ends before that
          never opens anything
  unlock  Let one blocked address through for a while, 5m if no duration is
          given, in every group that blocks it. It acts at once and changes
          no group. Refused while no group is on (PFBLOCKERNG_OFF), when no
          group that blocks holds the address (NOT_BLOCKED), when a Custom
          List holds it, also as part of a network (CUSTOM_SOURCE), and
          when the lists have just changed (LISTS_CHANGE: see whether it is
          unlocked, and try again in a few minutes)
  lock    End an unlock before its time: the address is blocked again.
          Also refused as PFBLOCKERNG_OFF and LISTS_CHANGE
`},
	{"openapi", "Print the engine API's OpenAPI description",
		"usage: andaru ctl openapi\n", ""},
	{"config", "Read and change the saved configuration",
		`usage: andaru ctl config show
       andaru ctl config list|create COLLECTION
       andaru ctl config get COLLECTION ID
       andaru ctl config replace|delete --version V COLLECTION ID
       andaru ctl config delete --version V --settings keep|delete addons ID
       andaru ctl config get SINGLETON
       andaru ctl config replace|delete --version V SINGLETON
       andaru ctl config order LIST --version V ID...
       andaru ctl config changes
`, `
Commands:
  show     Print the whole saved configuration
  list     Print every object of a collection
  get      Print one object, or a singleton
  create   Create an object from the JSON document on stdin
  replace  Replace an object or singleton with the JSON document on stdin
  delete   Delete an object, or unset a singleton
  order    Set the order of a list: every entry's ID once, first to last
  changes  Save the batch of changes on stdin, all or nothing

Collections: links, segments, zones, aliases/addresses, aliases/ports, dhcp,
  dhcp6, virtualAddresses, notifications/channels, rules, nat/port-forwards,
  nat/one-to-one, routes, schedules, vpn/wireguard, vpn/ipsec, vpn/openvpn,
  ddns, pfblockerng/ipLists, pfblockerng/ipFeeds, pfblockerng/dnsLists,
  pfblockerng/dnsFeeds, pfblockerng/users, pfblockerng/userGroups,
  pfblockerng/policies, pfblockerng/scripts, pfblockerng/hooks,
  pfblockerng/credentials
Singletons: management, nat/outbound, dns, upnp, metrics, logs, system,
  oidc, clock, pfblockerng/ipSettings, pfblockerng/dnsSettings
Lists: rules, nat/port-forwards, nat/one-to-one, pfblockerng/ipLists,
  pfblockerng/dnsLists, pfblockerng/policies, pfblockerng/hooks

Options:
  --version V  the version your last read returned; 0 sets a singleton
               that is not set yet
  --settings keep|delete
               uninstalling an add-on: keep its settings and secrets for a
               later install, or delete them

Example:
  printf '%s\n' '{"name":"lan"}' | sudo andaru ctl config create zones
`},
	{"versions", "List the saved versions and show one",
		`usage: andaru ctl versions list [--limit N] [--before V]
       andaru ctl versions get V
`, `
Commands:
  list  List saved versions, newest first
  get   Print one saved version and its changes

Options:
  --limit N   maximum saved versions, 1-100 (default 50)
  --before V  list only the versions older than V
`},
	{"preview", "Show the files a saved version would give the network",
		"usage: andaru ctl preview network [--saved-version N]\n", `
Shows the files Andaru would hand systemd-networkd and pppd, and what would
stop them working. It changes nothing.

Options:
  --saved-version N  saved version to render (default: the saved head)
`},
	{"apply", "Make the saved network live behind a rollback timer",
		"usage: andaru ctl apply network --saved-version N [--confirm-timeout S]\n", `
Unless confirmed from a new session in time, the previous network returns.

Options:
  --saved-version N    saved version to apply; must be the saved head
  --confirm-timeout S  seconds until the change is rolled back unless
                       confirmed, 30-600 (default 120)

Example:
  sudo andaru ctl apply network --saved-version 12
  sudo andaru ctl applies confirm 1   # from a NEW session
`},
	{"sync", "Switch this node's settings sync role",
		"usage: andaru ctl sync role active|standby\n", `
A standby runs its standby configuration: the management segment at
management.standby's address, a default route through its gateway and the
box defaults, nothing else. Switching to standby applies it; unless
confirmed from a new session within 120 seconds, the previous network
returns, and the previous role unless that network is a standby
configuration. Switching to active changes nothing
the node runs: apply the saved version after it. Neither switch is made
while an apply awaits confirmation.

Example:
  sudo andaru ctl sync role standby
  sudo andaru ctl applies confirm 4   # from a NEW session
`},
	{"applies", "List applies; confirm or roll one back",
		`usage: andaru ctl applies list
       andaru ctl applies get|confirm|rollback ID
`, `
Commands:
  list      List every apply and the confirmed, last-known-good, pending
            and live pointers
  get       Show one apply
  confirm   Keep a pending apply; run it from a new session
  rollback  Undo a pending apply without waiting for its timer
`},
	{"backup", "Create, inspect and restore portable backups",
		`usage: andaru ctl backup create --output FILE [--include-secrets]
                                [--include-credentials] [--include-netplane]
       andaru ctl backup inspect --input FILE
       andaru ctl backup restore --input FILE --stores STORE[,STORE...]
                                 [--operation-id ID]
`, `
Commands:
  create   Write a backup of the saved stores; never overwrites FILE
  inspect  Validate a backup and print what it holds
  restore  Replace the selected saved stores from a backup, after a preview
           and typing RESTORE; it never applies networking

Options:
  --output FILE          backup file to create
  --input FILE           backup file to read
  --include-secrets      include secret values
  --include-credentials  include user password credentials
  --include-netplane     include the devices Netplane polls, with their
                         credentials
  --stores STORES        stores to restore: configuration,
                         configurationSecrets, users, userCredentials,
                         netplane
  --operation-id ID      restore operation ID; reuse it to retry the same
                         restore (default: a new one)

With any --include option, create asks for a passphrase twice and encrypts
the file; reading it asks for it again. A restore of netplane also reads a
backup made by standalone Netplane, and replaces every device.

Example:
  sudo andaru ctl backup restore --input andaru.zip --stores configuration
`},
	{"users", "Manage user accounts",
		`usage: andaru ctl users list [--cursor CURSOR] [--limit N]
       andaru ctl users get ID
       andaru ctl users create --login LOGIN --kind KIND --revision N
                               [--display-name NAME] [--roles ID,...]
                               [--disabled]
       andaru ctl users update ID --revision N [--login LOGIN]
                               [--display-name NAME] [--kind KIND]
                               [--roles ID,...] [--enabled true|false]
       andaru ctl users disable|delete|password-reset ID --revision N
       andaru ctl users admin-password
`, `
Commands:
  list             List accounts
  get              Show one account
  create           Create an account
  update           Change an account; give at least one field
  disable          Disable an account
  delete           Delete an account
  password-reset   Set an account's password; asks for it twice
  admin-password   Give the account admin a new password, asks for it
                   twice; for a forgotten password, or a box with no
                   administrator. It creates admin if it does not exist,
                   otherwise enables it, gives it back the administrator
                   role, and ends its sessions and API tokens. The
                   configuration and other accounts stay as they are

Options:
  --login LOGIN        login name, 3-64 characters: letters, digits, '.',
                       '_' and '-', starting with a letter or digit; stored
                       in lower case
  --display-name NAME  display name, at most 128 characters
  --kind KIND          human or service
  --roles ID,...       role IDs, comma-separated
  --disabled           create the account disabled
  --enabled BOOL       true enables the account, false disables it
  --revision N         identity revision your last read returned
  --cursor CURSOR      continue from a previous page's nextCursor
  --limit N            maximum accounts, 1-100 (default 50)

These commands require root.
`},
	{"tokens", "Manage API tokens",
		`usage: andaru ctl tokens create --account-id ID --name NAME --scope CAP,...
                                [--expires-at RFC3339 | --no-expiry]
                                [--revoke-on-password-change true|false]
       andaru ctl tokens list --account-id ID [--cursor CURSOR] [--limit N]
       andaru ctl tokens revoke SELECTOR
`, `
Commands:
  create  Issue a token; its secret is shown once
  list    List an account's tokens
  revoke  Revoke a token by its selector

Options:
  --account-id ID                 account the token belongs to
  --name NAME                     token name, 1-128 characters
  --scope CAP,...                 capabilities the token grants
  --expires-at RFC3339            expiry time
  --no-expiry                     never expire; revoke it explicitly
  --revoke-on-password-change B   true revokes the token when the
                                  account's password changes
  --cursor CURSOR                 continue from a previous page's nextCursor
  --limit N                       maximum tokens, 1-50 (default 50)

These commands require root.
`},
	{"audit", "List the audit log",
		"usage: andaru ctl audit list [--cursor CURSOR] [--limit N]\n", `
Options:
  --cursor CURSOR  continue from a previous page's nextCursor
  --limit N        maximum events, 1-100 (default 50)

This command requires root.
`},
	{"management", "Move the management LAN to another port or address",
		"usage: andaru ctl management\n", `
Lists the host's ports and asks for the management LAN's port and IPv4
address, and for its DHCP server's range when the address leaves its subnet
or enters the range; then saves the change and applies it, with any saved
change not yet applied. Run it on the console: a session over the management
LAN drops, and only an apply that fails rolls back, not a port or address
that cannot be reached. Interactive; requires root.
`},
	{"ssh", "Turn SSH on or off; set its port, sign-in and segments",
		`usage: andaru ctl ssh
       andaru ctl ssh enable|disable
       andaru ctl ssh port N
       andaru ctl ssh passwords on|off
       andaru ctl ssh keys FILE
       andaru ctl ssh segments ID...|none
`, `
SSH signs in as the console account admin, with admin's keys and, when
passwords are on, admin's password. Root cannot sign in. SSH listens where
the web interface does: on the management LAN, the management zones and, in
recovery, the recovery segments (where the allowed sources do not apply);
and on the segments chosen with "segments", where a firewall rule must
also allow it.
These settings are this node's own; settings sync does not share them, and a
factory reset turns SSH off.

Without arguments, shows SSH's state and keys and asks whether to turn it on,
its port and whether it accepts admin's password, then saves the change and
applies it, with any saved change not yet applied. With arguments, it
changes the one setting and saves and applies it without asking, again with
any saved change not yet applied. Requires root.

Commands:
  enable          Turn SSH on (port 22 and keys only, unless set before)
  disable         Turn SSH off; sessions already open stay
  port N          Listen on port N, 1-65535; another service's port is
                  refused
  passwords on|off
                  Accept admin's password, besides keys, or keys only
  keys FILE       Replace admin's keys with FILE's OpenSSH public keys, one
                  per line (authorized_keys lines without options; blank
                  lines and # comments are skipped; at most 16); an empty
                  file removes them, /dev/stdin reads standard input
  segments ID...|none
                  Listen on these segments too, replacing the ones chosen
                  before, or on none; andaru ctl config show lists the
                  IDs
`},
	{"factory-reset", "Install the running image afresh, with the LAN kept",
		"usage: andaru ctl factory-reset run\n", `
Commands:
  run     Install the running image afresh and restart into it. The new
          installation keeps the last management LAN an administrator used, or
          else the installer's, or else the one it asks for, and has the
          account admin with a new password it asks for twice. Every other
          account, setting, add-on, log and file is deleted; interactive

It requires root. An administrator can start the same reset in the web UI,
under System, Backups.
`},
}

func findCtlCommand(name string) (ctlCommand, bool) {
	for _, c := range ctlCommands {
		if c.name == name {
			return c, true
		}
	}
	return ctlCommand{}, false
}

func ctlHelp(w io.Writer) {
	fmt.Fprint(w, `Read and change Andaru's configuration through the running engine. Success
is JSON on stdout, except for management, ssh and factory-reset, which print
text;
diagnostics go to stderr.

`+ctlUsage+`
Commands:
`)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range ctlCommands {
		fmt.Fprintf(tw, "  %s\t%s\n", c.name, c.summary)
	}
	tw.Flush()
	fmt.Fprint(w, `
Options:
  --socket PATH  absolute local engine socket path
                 (default `+defaultSocket+`)

Run 'andaru ctl COMMAND --help' for the arguments of a command.
`)
}

func (c ctlCommand) help() string { return c.summary + ".\n\n" + c.usage + c.details }

// usageError prints a usage and the hint to its help, and returns the usage exit code.
func usageError(w io.Writer, usage, command string) int {
	fmt.Fprint(w, usage+"Run '"+command+" --help' for details.\n")
	return 2
}

// ctlUsageError prints the usage of the misused command, or of ctl for an unknown one.
func ctlUsageError(w io.Writer, name string) int {
	if c, ok := findCtlCommand(name); ok {
		return usageError(w, c.usage, "andaru ctl "+name)
	}
	return usageError(w, ctlUsage, "andaru ctl")
}

// isHelp reports a help flag, with or without a value (--help=true).
func isHelp(arg string) bool {
	arg, _, _ = strings.Cut(arg, "=")
	return arg == "-h" || arg == "-help" || arg == "--help"
}

// helpRequested reports a help flag anywhere among the arguments, even where a flag's value belongs.
func helpRequested(args []string) bool { return slices.ContainsFunc(args, isHelp) }

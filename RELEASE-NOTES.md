# Release notes

What a user has to know before updating, or notices after it: something to check or change first, an apply that is now
refused, a feature that is new, gone or works differently since the last release. Pull requests add it under
"Next release". For a release, a pull request gives that section the release's version as its heading (`## 1.2.3`), and
the release workflow publishes the section, up to the next line that starts with `## `. The steps are under "Releasing" in
[docs/dev/core-api.md](docs/dev/core-api.md).

## Next release

**Install every firewall again.** A firewall with Andaru 0.5.0-a.6 or older cannot be updated to this version, because the disk is now divided differently. Do not install the update on it: the firewall would not start. This version cannot restore a backup made by those versions either. Write down your settings first, install from the new ISO, and enter them again. The disk needs at least 24 GB, and 32 GB or more is recommended.

**Check devices with a DNS server typed in by hand.** DNS is no longer answered on a segment's 169.254.x.x address when the segment has another IPv4 address. Change a device that uses such an address. Network > DNS shows the addresses that answer on each segment.

pfBlockerNG's pfB-DNS now answers DNS. In recursive mode, Unbound resolves for it. In forward mode, pfB-DNS asks the upstream servers and Unbound does not run. The firewall therefore no longer checks DNSSEC in forward mode. pfB-DNS does not check DNSSEC itself, relying on the upstream servers for that. In recursive mode, Unbound still checks it. In forward mode, a name without a dot, such as `intranet`, is no longer sent to the upstream servers. DNS does not answer while pfblockerng-core.service is not running, and a notification says so.

In forward mode, pfB-DNS can now ask the upstream servers over HTTPS or QUIC, as well as over plain DNS or TLS. Choose the protocol under Network > DNS.

Network > DNS offers Oblivious DNS over HTTPS (ODoH) in forward mode. Enter the DNS server hostname and the relay’s full HTTPS URL for each upstream. The firewall contacts the server directly to fetch its public key. DNS queries go through the relay.

Network > DNS can now advertise encrypted DNS (DoT, DoH, DoQ) to DHCPv4 and DHCPv6 clients via DNR (RFC 9463), including an optional advertised DoH port (such as 443 when fronted by a reverse proxy). DHCPv6 can announce only one port, so with DoT or DoQ enabled, DoH is announced over DHCPv6 only on port 443. IPv6 Router Advertisement DNR is not yet emitted because the shipped `systemd-networkd` does not yet support `[IPv6SendRA]` DNR options.

Network > DNS now offers opt-in IPv4 and IPv6 Resolver VIPs (auto-managed or user-selected existing virtual IPs, plus optional VIP-only mode). Auto-managed Resolver VIPs serve DoH directly on port 443 (devices configured with the custom DoH port must be updated when turning one on), participate in DDR and DNR, and are advertised in DHCPv4, DHCPv6, and IPv6 Router Advertisements when no custom DNS servers are configured.

pfBlockerNG can now block other names for some people or devices than for everyone, always or at set times. Add users and user groups under pfBlockerNG > Users, schedules under Firewall > Schedules, and what is blocked under pfBlockerNG > Policies.

In recursive mode, Unbound now uses port 10053 inside the firewall. No change can be applied while SSH, WireGuard, OpenVPN or an add-on is set to that port. Give that service another port.

No change can be applied while a segment of the DNS service has only link-local (169.254.x.x) IPv4 addresses. Add an IPv4 address outside 169.254.x.x to the segment, or uncheck it under Network > DNS.

Changes are no longer applied while an enabled add-on listens on a port that Andaru keeps for a service of the firewall on the same addresses, such as SSH or WireGuard. The message names the service. Choose another port where one can be set, or disable the add-on.

Some settings that Andaru 0.5.0-a.6 took are now refused. A port forward or a 1:1 NAT entry cannot take over the ports or addresses that the web interface and SSH use, and an OpenVPN server cannot use a port that another service of the firewall uses.

The web interface now accepts 128 open connections and 256 open requests from one client address, twice that from one IPv6 network (/64), and 1,024 and 2,048 in all. It ends what is over these limits and writes a line about it to its log. A reverse proxy on another machine counts as one client, and what comes from the firewall itself, such as from a reverse proxy that runs on it, is not limited. The standalone Netplane has the same limits on connections. There Home Assistant's ingress counts as one client, and so does everyone behind a container's port forwarding that hides their addresses. Where that gives them the container's own address, as rootless Podman can, they are not limited. An answer from Netplane that nobody reads now ends after three minutes, but for the stream of events.

Without signing in, one address can no longer keep others from using the web interface with requests that it sends slowly or never completely.

Problems and warnings on Review and apply now link to the page of their setting. Before, they ended in a path such as /dns/segments/1. While Andaru says why an apply was refused, the notice of an older apply that failed or was rolled back is hidden, so that it does not look like a second failure. The older apply is still in the History table.

A scrape of the firewall's metrics now ends after about a minute, even when the answer is not complete. Each address that serves metrics answers 128 connections at once, and more connections wait.

A request to the firewall's metrics with a wrong username, password or token now leaves a warning in the log, with the address it came from. There is at most one such line a minute, which also says how many came unlogged since the line before.

The firewall log now says in words what happened to each packet, with the names its rule and interfaces have now. A row takes a few lines on a phone, and the line as it was logged opens under it.

The firewall log can be filtered by action, address, port and the rule that decided, over the whole period, and a link to the page keeps the filters.

The rules of pfBlockerNG's groups now log what they match, as on pfSense. The firewall log shows such a packet with the group, and with the feed, country or AS number that had the address. These entries count towards the size and age limits of the firewall log, and are forwarded to a syslog server together with it. To stop them for a group, turn off "Log what this group matches" in its settings under pfBlockerNG > IP.

Select an address under Diagnostics > Connections, in the firewall log, or on a host alias under Firewall > Aliases to see which of pfBlockerNG's groups have it now, and the feed, country or AS number behind each. Under Firewall > Rules and Firewall > NAT, each rule, pfBlockerNG group and port forward that logs links to the packets that it logged, and so does the default policy, for an account that may read the logs.

pfBlockerNG can now block domain names for every device that uses the firewall for DNS. Add a group of DNS feeds, categories or your own names under pfBlockerNG > DNS. Its settings also have SafeSearch, YouTube Restrictions, TLD Allow, IDN Blocking and the blocking of DNS over HTTPS servers. Nothing is blocked until you turn one of these on, or a group.

Andaru now logs each DNS query with the device that asked and the answer, or the group and feed that blocked it, as on pfSense. Choose the source DNS under Logs to read it. Each row says in words what happened to the query, with the line as it was logged behind a button. The log is kept as long as the other logs, grows to at most 1 GB, and is forwarded to a syslog server that gets the DNS logs. It writes to the disk all the time, so you may want it off on a box with small flash storage: turn off "Log DNS queries and their answers" in the settings under Logs.

The dashboard now opens with what needs attention, above the widgets. This takes the place of the Notifications widget, also for an account that had hidden it. A new widget shows how pfBlockerNG's last Update ended and which addresses are unlocked.

The review before an apply now names each object and shows what changed in words, now and after. The JSON stays behind Details, and a secret shows only that it changed.

No change can be applied while a 1:1 NAT entry has the external address that outbound traffic leaves the firewall from. On a segment with several subnets, that is the first address in the gateway's subnet. Give the entry another address, or enter another address of that subnet before it. When the gateway has a 169.254.x.x address, it is the first address that has not; give the entry another address then. Changes › Review and apply names the address.

A segment's addresses now stay in the order in which you enter them, and the first one is the segment's primary address. DHCP serves its network, and DNS answers on it. Andaru sorted the addresses before.

The traffic simulator (Diagnostics › Traffic simulator) now evaluates traffic on the firewall instead of in the browser, including pfBlockerNG IP lists and domain or URL targets. Domain names are looked up through pfB-DNS, and when pfBlockerNG Core cannot answer or a list is not yet applied, the simulator reports an unknown result rather than showing traffic as allowed. **Simulate**, on a row of Diagnostics › Connections, the firewall log or the DNS log, opens it with that traffic filled in.

When the traffic simulator can show how to allow or block a target, choose **Not what you expected? Click here.** below the result. The suggestions link to the rule, list or setting to change.

Behind another router, UPnP can now find the public address by itself: choose "Find it" under Services > UPnP & NAT-PMP. The firewall then asks stun.nextcloud.com for it.

A firewall rule can now follow a schedule, such as school nights from 21:00 to 07:00, and applies only while the schedule is active. Add schedules under Firewall › Schedules, and choose one on the rule. Open connections are closed with it too, unless you turn that off on the rule. Schedules follow the time zone set on their page, and UTC until you set one.

On an uplink with DHCP, UPnP and NAT-PMP map ports again after it lost its address for a moment, for example when the modem restarted. Before, they mapped nothing until the mappings were cleared or the firewall restarted. The mappings made before the loss are dropped, and devices ask for them again. While the uplink has no address, a warning says that UPnP waits for it.

Devices can now ask the firewall's DNS service over an encrypted connection: turn on DNS over TLS, HTTPS or QUIC under Network > DNS. Each is off at first, and they need a certificate that names the firewall. DNS over HTTPS uses port 4443 unless you choose another.

Check a download with a current cosign, at least 3.1.3, or 2.6.5 of version 2. Older ones can accept a `SHA256SUMS` signed with another key, and those before 2.4.2 refuse the signature even when the download is intact.

The firewall's metrics at `/metrics` now include pfBlockerNG's, while pfBlockerNG runs: with one of its lists or CrowdSec on, or the DNS service. With node metrics off, `/metrics` now answers with pfBlockerNG's alone, and with an error while pfBlockerNG does not run.

pfBlockerNG can now block the addresses that a CrowdSec server bans, in both directions. Andaru runs no CrowdSec server itself: enter the address of one that runs elsewhere, and a bouncer key from it, under pfBlockerNG > IP > CrowdSec. Its blocks are in the firewall log when "Log what CrowdSec blocks" is on, which it is not at first.

The HAProxy add-on can ask pfBlockerNG about each client and refuse one that is in a Deny group or that CrowdSec bans. Turn on "Let HAProxy ask pfBlockerNG" under pfBlockerNG > IP > HAProxy, then "Ask pfBlockerNG about each client" for a frontend in the add-on's settings, which needs a version of the add-on that has it. HAProxy lets requests pass when pfBlockerNG does not answer, unless AppSec is set to refuse them. An add-on that asks pfBlockerNG says so when it is installed.

Update the HAProxy add-on to 0.1.8 or later before using AppSec or CAPTCHA. Under pfBlockerNG > IP > CrowdSec, turn on “Block the addresses that CrowdSec bans” and set an AppSec address or choose a CAPTCHA provider. The settings take effect on HAProxy frontends that ask pfBlockerNG. HAProxy shows its block and CAPTCHA pages in the visitor’s browser language when available.

On a development firewall with HAProxy add-on 0.1.6 or 0.1.7, first update to signed intermediate nightly `v2027-01-02.1.570fcd1` (which includes [andaru#1180](https://github.com/andaru-project/andaru/pull/1180) and still advertises extension API 1.1.0). Update HAProxy to 0.1.8 in System > Add-ons, apply and confirm the change, then update Andaru to the build that advertises API 1.0.0.

Spaces and line breaks around what you type or paste into a setting are now removed when it is saved, also around keys, tokens and passwords of services and VPNs. The password of an account of Andaru and of an IPsec user, and the settings of an add-on, are kept as typed.

An add-on that asks for access to the system, to the logs or to pfBlockerNG can be installed and updated only on System > Add-ons, where you confirm that access. `andaru ctl config` and an API client that sends no confirmation are refused.

A backup now carries the access that you confirmed for each add-on. After a restore, or when settings arrive by sync, an add-on that asks for more than that does not run until you confirm it on that firewall, on System > Add-ons. The rest is applied as usual.

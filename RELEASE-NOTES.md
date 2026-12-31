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

In recursive mode, Unbound now uses port 10053 inside the firewall. No change can be applied while SSH, WireGuard, OpenVPN or an add-on is set to that port. Give that service another port.

No change can be applied while a segment of the DNS service has only link-local (169.254.x.x) IPv4 addresses. Add an IPv4 address outside 169.254.x.x to the segment, or uncheck it under Network > DNS.

Some settings that Andaru 0.5.0-a.6 took are now refused. A port forward or a 1:1 NAT entry cannot take over the ports or addresses that the web interface and SSH use, and an OpenVPN server cannot use a port that another service of the firewall uses.

A scrape of the firewall's metrics now ends after about a minute, even when the answer is not complete. Each address that serves metrics answers 128 connections at once, and more connections wait.

A request to the firewall's metrics with a wrong username, password or token now leaves a warning in the log, with the address it came from. While more follow, one line a minute says how many.

The dashboard now opens with what needs attention, above the widgets. This takes the place of the Notifications widget, also for an account that had hidden it. A new widget shows how pfBlockerNG's last Update ended and which addresses are unlocked.

A segment's addresses now stay in the order in which you enter them, and the first one is the segment's primary address. DHCP serves its network, and DNS answers on it. Andaru sorted the addresses before.

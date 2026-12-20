# pfBlockerNG as a part of Andaru

Status: proposed on 2026-12-20.
Issue: [#112](https://github.com/andaru-project/andaru/issues/112). pfBlockerNG's side:
[pfBlockerNG/pfBlockerNG#4739](https://github.com/pfBlockerNG/pfBlockerNG/issues/4739), done but for the gaps below.

Read at `1cda9ad0` (Andaru) and `e4cf1f136` (pfBlockerNG's `devel`). Nothing here was run, except where it says so.

## Decision

1. Two programs of pfBlockerNG's join the image: **Core**, which decides, downloads and answers DNS, and its small
   **Outpost**, which changes the firewall's sets. Each has its own unit, user and sandbox.
2. **Andaru's saved configuration holds every setting.** Each generation carries the settings file Core reads. The
   content of the lists is pfBlockerNG's state: it is in no generation and no backup.
3. **Andaru writes every firewall rule.** pfBlockerNG only fills the sets that those rules name.
4. **pfB-DNS answers on port 53** wherever Unbound does today. In recursive mode it asks Unbound, which moves to the
   loopback address. In forward mode Unbound does not run.
5. **No pfBlockerNG menu.** Its settings are in Andaru's Firewall and DNS pages, which name it.
6. IP lists come first and DNS second. The IP slices leave the DNS of a box as it is.

Decided earlier by the owner and not reopened here: the `pfB_` names and their 31 characters, full replacement of sets,
no switch to turn pfBlockerNG off, no hooks, two log spaces, and settings that take effect with the next Update.

## The parts

| | Core (`pfblockerng-core.service`) | Outpost (`pfblockerng-outpost.service`) |
| --- | --- | --- |
| User | `pfb-core` | `pfb-outpost` |
| Capability | `CAP_NET_BIND_SERVICE`, from the DNS slice on | `CAP_NET_ADMIN` |
| Reads | `/run/pfblockerng/settings.json`, `dns_platform.json` | Core's API |
| Writes | `/var/lib/pfblockerng/core` | `/var/lib/pfblockerng/sets` |
| Reached by | the engine and the Outpost, over a Unix socket | Core, over a Unix socket |

- **Build.** A stage of `image/Containerfile` builds both from a pinned commit of pfBlockerNG, and copies the data Core
  ships (`share`, the list scripts) to `/usr/lib/pfblockerng`, where Core finds it beside its program. The pin is raised
  by a pull request. Apache-2.0 code may be part of an AGPL-3.0 image; the image carries its licence file.
- **The engine is the only client for people.** The browser never reaches Core. The engine checks the user's rights,
  asks, and translates.
- The engine is root without capabilities, so file permissions do apply to it: it joins the group of Core's socket.
- **A factory reset** deletes all of it, as it deletes everything under `/var`. **A backup** holds the settings, and the
  lists are downloaded again after a restore.

## Settings

A typed section of the configuration, in Andaru's terms, is rendered to Core's document. Core's own form stays out of
the API, so Core can change it without a change of saved configurations.

1. **On a save and in the preflight**, `pfb-core --check-settings --current-settings` judges the rendered document. Its
   `sets` list is what the renderer declares. Andaru never works out a set's name itself.
2. **The render calls a program**, which it does nowhere else. The result goes into the render's input beside the facts of
   the host, so that the renderer stays a pure function.
3. **Secrets** (feed keys, the MaxMind key) stay in Andaru's secret store and are references in the configuration. Only
   the rendered file has the values. It is readable by Core alone and treated as the add-ons' secret files are.
4. **After an apply** the engine sends `SettingsChanged`. A rollback does the same with the earlier file.
5. **Then an Update has to run.** With a settings file, Core holds no mark that a change waits. The engine keeps the
   revision that the last successful Update applied, and asks for an `apply` Update at the next quarter hour while it
   differs. The page shows the wait, with an "Update now" button.

A new list therefore matches nothing until its first Update. The page says so on the list itself.

## The firewall

**Sets.** Each declared set gets `flags interval; auto-merge`, and a counter with its name. The load fills them from the
Outpost's files in the same transaction, as it fills URL aliases.

- The load holds the lock `<set-dir>/lock` from before it reads the files until `nft` returns. It takes the generations'
  lock first.
- **A file that does not read fails the load.** Filling the set empty would open the firewall without a word. At boot,
  where nothing else would filter, the set stays empty, the box starts, and a notification says which list is missing.
- **A missing file** is a list that no Update has filled yet, and not an error.

**Rules.** Andaru renders them from each set's action and direction:

| List | Rule |
| --- | --- |
| Deny, inbound | Drop what arrives from an uplink with a source in the set |
| Deny, outbound | Drop what goes out by an uplink with a destination in the set, the firewall's own traffic included |
| Permit | Accept, in the same direction |
| Match | Count and log only |
| Alias | No rule: the set can be picked in the administrator's own rules |
| CrowdSec | As a Deny list, with the sets `crowdsec_v4` and `crowdsec_v6` |

Outbound traffic is refused with a reset or an ICMP error, so that a program on the LAN fails at once.

**CrowdSec** uses the same files, lock, counters and kind of rule as the lists. Two things differ: Core changes its sets as
decisions arrive, without an Update, and `--check-settings` does not name them, so Andaru declares them when CrowdSec is on.

**Their place** is a setting, as it is in pfBlockerNG today (owner, 2026-12-20). It always comes after established
connections, the fixed protocol rules and management access:

| Setting | Order | On pfSense |
| --- | --- | --- |
| Lists first (default) | Permit lists, Deny lists, port forwards and UPnP, own rules | `order_0`, `order_3`, `order_4` |
| Own rules before Deny lists | Permit lists, port forwards and UPnP, own rules, Deny lists | `order_2` |
| Own rules first | Port forwards and UPnP, own rules, Permit lists, Deny lists | `order_1` |

- Three settings cover pfSense's five. The others only sort the administrator's rules into accepting and refusing ones.
  Andaru keeps its list of rules in the order the administrator gave it.
- With the default, published services are protected too. With the other two, a port forward wins over a Deny list, as an
  accepting rule of one's own does. The page says that a rule such as "LAN to anywhere: accept" then leaves the outbound
  Deny lists without effect.
- Match rules only count and log, so they stand first with every setting.
- The Rules page shows the lists' rules as a block in the place they have.

**Management access is never blocked by a list**, also not by one that holds the administrator's own network.

**Listing the table gets expensive, and is fixed first.** `loadedTable` (`internal/generation/filter.go`) lists the whole
table to read one comment and two small sets, at each load and each address change. Measured here with `nft` 1.1.3 and
one set of 300,000 addresses: 3.2 s and 363 MB of memory. With `-t`, which leaves the elements out, it took under 0.01 s
and 4 MB. It becomes `-t`, with the two small sets read by name.

**Memory.** `nft` needs about 706 MB to replace a set of 1,000,000 addresses (measured for #4739). The page shows the
number of entries, and the documentation gives a limit by memory size once the boot load is measured.

## DNS

| Mode | pfB-DNS | Unbound |
| --- | --- | --- |
| Recursive | On port 53, asks Unbound | On loopback, with a PROXYv2 port |
| Forward | On port 53, asks the upstream servers | Not started |

- **The platform document** tells Core the addresses to listen on, the local domain, the static leases, the DHCP
  clients' names and who may ask. Andaru writes it by a rename and sends `PlatformChanged`.
- **What changes outside an apply** is written by the jobs that write Unbound's files today: the lease sync, and the sync
  of delegated prefixes. An address also counts as changed once IPv6 has finished its check for duplicates.
- **Who may ask** is always written. Core allows everyone when the section is missing. For a delegated prefix, which the
  render does not know, the prefix sync writes the real one.
- **An apply waits** until `GetDNSStatus` reports that pfB-DNS serves the new settings, as it waits for Unbound today. If
  it does not, the apply fails and rolls back.
- **With no DNS service configured**, pfB-DNS does not answer, as Unbound does not today. The IP lists work all the same.

## HAProxy

The HAProxy add-on asks Core over a Unix socket and no TCP port (owner, 2026-12-20). pfSense uses loopback TCP only
because it runs HAProxy in a chroot that it gives no way to put a socket into. pfSense keeps that.

- **The socket has a folder of its own,** `/run/pfblockerng-spoa`, apart from the folder of Core's API: the add-on must
  never reach the API. The folder is mounted and not the socket, because a restarted Core makes a new one.
- **Who may connect:** the members of one group. The add-on's service holds the group while it runs and the container
  keeps it, as with the journal's group today.
- **The manifest declares it,** as it declares journal access, and the install dialog says so. Without the declaration
  the folder is not mounted.
- **SELinux:** `andaru.cil` lets a container connect to this socket, as it does for the add-on bus.
- HAProxy names it as `unix@<path>` in the backend of its SPOE filter. The add-on needs no `hostAccess` port for it.

## Logs, metrics, notices

- Core writes firewall entries to the `firewall` journal namespace and DNS entries to a new `dns` namespace, as designed
  in [log spaces](2026-12-19-log-spaces-design.md). The Logs page and the forwarding read both.
- The rules of pfBlockerNG's lists log to netlink group 2, which the Outpost reads, and never to Andaru's group 1.
- The metrics listener gains `/pfblockerng/metrics`. The engine asks Core on each scrape.
- A list that fails to download, and a program that does not run, become notifications. Their text has no URL, because a
  feed's URL can hold a key.

## Gaps in pfBlockerNG, to close there

| Gap | Effect | Needed by |
| --- | --- | --- |
| `--allow-uid` and `--core-uid` take numbers only | The image's users have no fixed number; they should take names, as `--socket-group` does | Slice 2 |
| `--check-settings` gives English messages | A field error has to be a code with arguments, to be translated | Slice 4 |
| In forward mode an unknown name of the local domain goes to the public server | Unbound answers "no such name" today; pfB-DNS has to do the same | Slice 7 |
| Core opens no SPOA listener when it reaches its Outpost over a socket, as here; only pfSense's Outpost binds one | HAProxy cannot ask Core. Core gets a flag for a Unix socket that it opens itself, with a group that may connect | Slice 11 |
| [pfBlockerNG#4830](https://github.com/pfBlockerNG/pfBlockerNG/issues/4830): counts of deleted DNS groups stay | Old rows in the statistics | Slice 8 |
| [pfBlockerNG#4299](https://github.com/pfBlockerNG/pfBlockerNG/issues/4299), [pfBlockerNG#4300](https://github.com/pfBlockerNG/pfBlockerNG/issues/4300): no trace yet | No answer to "why is this blocked?" | Slice 10 |

## Slices

Each is a pull request that leaves `main` working.

| # | Holds | A person sees |
| --- | --- | --- |
| 1 | The table is listed without its elements | Nothing |
| 2 | Both programs in the image, units, users, sandboxes, the engine's client. Core runs with empty settings | Nothing |
| 3 | The filter declares the sets, CrowdSec's included, fills them under the lock, and has the rules and counters | Nothing |
| 4 | IP lists in the configuration and the API, the settings file, the check, Updates, notifications | API and CLI |
| 5 | Firewall > Lists: the catalog of known feeds, own lists, when they update, the entries and hits of each; the rules on the Rules page | IP lists work |
| 6 | GeoIP, reputation, suppression, temporary unlocks, Kill States, the firewall log with the list's name | Countries, exceptions |
| 7 | pfB-DNS takes port 53; the platform document | The same DNS, answered by pfB-DNS |
| 8 | DNS blocking: lists, category blacklists (UT1 and others), whitelist, SafeSearch; the DNS log and its namespace | DNS blocking works |
| 9 | Metrics; DNS over TLS, HTTPS and QUIC to clients | Encrypted DNS |
| 10 | The traffic simulator and the explanations on the other pages, as described in #112 | "Why is this blocked?" |
| 11 | CrowdSec: its settings, status and key; HAProxy asks Core over SPOA, with the HAProxy add-on's side in `andaru-project/addons` | CrowdSec decisions block; HAProxy refuses listed clients |

Slices 1 and 2 do not depend on each other. Slice 7 needs only slice 2. Slice 11 needs only slices 3 and 4.

**Proof.** Unit tests and golden files for each slice, and the root suite for the sets, the lock and a load during a
refill. One real boot in the VM gate after slice 4 and one after slice 7, with SELinux enforcing.

**To measure in slice 3:** the filter's load at boot with large sets. `andaru-network-boot` ends after 30 s.

## Decided by the owner on 2026-12-20

- **The place of the list rules:** first by default, with a setting to change it.
- **A fresh box blocks nothing:** no list is on until the administrator picks one.
- **Nothing that Core already does is left out:** CrowdSec, the HAProxy connection, reputation and the category blacklists
  are in the slices above. Only hooks stay out, as decided earlier.

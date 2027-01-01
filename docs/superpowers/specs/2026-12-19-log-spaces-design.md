# Log spaces of their own for the firewall log and the DNS answers

Status: accepted on 2026-12-19.
Issue: [#674](https://github.com/andaru-project/andaru/issues/674). Used later by
[#112](https://github.com/andaru-project/andaru/issues/112), pfBlockerNG in Andaru.

## Decision

1. **The firewall log moves to a journal namespace, `firewall`**, with its own size limit and retention. The namespace
   for DNS answers, `dns`, came with [#803](https://github.com/andaru-project/andaru/issues/803).
2. **Andaru's rules log to netlink group 1** in place of the kernel log. A small reader of Andaru's own,
   `andaru firewall-log`, writes each packet to the namespace. pfBlockerNG's rules will log to group 2.
3. **The reader has one queue, the kernel's, and one loss count, the kernel's.** It writes to the journal and waits
   while the journal is busy, so packets pile up, and are lost, in one place only. The log says how many.
4. **A second rsyslog forwards the namespace.** The image's rsyslog cannot read a namespace, and reading two journals in
   one process loses entries without a word.
5. **`logs.firewall` holds three settings**: the retention, the size limit, and whether to log what the default policy
   drops (off by default, limited to 100 packets a second for each chain).

The Logs page and the forwarding keep their four sources.

## Why a reader is needed

systemd collects kernel messages in the default journal only, so a rule's `log prefix` can never reach a namespace. A
rule can instead hand the packet to a netlink group (`log prefix "…" group 1`), which one program reads.

## The reader: Andaru's own, not ulogd2

| | ulogd2 | `andaru firewall-log` |
| --- | --- | --- |
| Package | Not in Fedora 45's repositories: a build of our own to maintain | Part of `/usr/bin/andaru` |
| Writes to a namespace | Text only, through syslog; it has no output for journald's own protocol | Fields, through the namespace's native socket |
| Fields | In its files and databases, not in the journal | The table below |
| Losses | Logs that it loses events | Counts them, in the log itself |
| Privileges | `CAP_NET_ADMIN` | `CAP_NET_ADMIN` |
| Code of ours | Packaging, configuration, a unit | About 340 lines of Go |

The first row decides. The rest of the ulogd2 column is what is generally known of it: it was neither run nor read.

The reader follows `go/pfb_nft_outpost` in the pfBlockerNG repository, which reads its group in the same way:
`golang.org/x/sys/unix`, already a dependency here, and no `unsafe`.

**Unit.** `andaru-firewall-log.service` runs as a static user of the same name, with `CAP_NET_ADMIN` as its only
capability, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, and the rest of `andaru-outbound.service`'s sandbox. It always
runs. While nothing is logged it is idle, and so is the namespace's journald.

- It needs `systemd-journald@firewall.socket`, which stops when no unit wants it.
- It starts early (`DefaultDependencies=no`, wanted by `sysinit.target`). The namespace's socket comes later in the boot;
  until then the reader waits as it does for a busy journal.
- **The packet filter never waits for it.** No order is set between the two. In the probe the reader took 5.4 s to start
  that early, and a firewall must not come up later because of its log. What is logged before the reader holds the
  group is lost and not counted. The network starts after the filter, so this is little.
- SELinux needs no new rule: it runs as `unconfined_service_t`, as Andaru's other services do.

It asks the kernel for 128 bytes of each packet, an 8 MB buffer, sequence numbers, and delivery after at most 0.1 s. The
kernel's default is 1 s, which would put an entry's time up to a second late.

## An entry

The log prefix says what the rule is: `andaru <action> <rule id>`, as in `andaru drop rul_…`, at most 57 of the 127 bytes
the kernel keeps. The default policy's ID is `policy:input` or `policy:forward`, as its counters have it.

`MESSAGE` keeps the form the kernel's log has today, so a syslog server that understands it still does:

```text
andaru drop rul_00000001-… IN=eth0 OUT=eth1 SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=40000 DPT=443
```

The fields carry the same names as pfBlockerNG's after the prefix, so that one page can show both:

| Field | Value | pfBlockerNG's |
| --- | --- | --- |
| `ANDARU_ACTION` | `accept`, `drop`, `reject`, or `translate` for a port forward | `PFB_ACTION`: `permit`, `block`, `match` |
| `ANDARU_RULE` | The rule's, port forward's or policy's ID | `PFB_RULE` |
| `ANDARU_PROTOCOL` | `TCP`, `UDP`, `ICMP`, `ICMPv6`, `ESP`, `AH`; a number for any other | `PFB_PROTOCOL` |
| `ANDARU_SOURCE`, `ANDARU_DESTINATION` | The addresses | Same |
| `ANDARU_SOURCE_PORT`, `ANDARU_DESTINATION_PORT` | The ports, if the packet shows them | Same |
| `ANDARU_DEVICE` | The interface the packet came in on | `PFB_DEVICE` |
| `ANDARU_DEVICE_OUT` | The interface it leaves by, in the forward chain | Andaru's own |
| `ANDARU_DIRECTION` | `input`, `forward`, or `prerouting` for a port forward | Andaru's own |
| `ANDARU_LOST` | In a loss entry only: how many packets | Andaru's own |

- `PFB_DIRECTION` has no counterpart: it says which side of the packet a list holds, not where the packet goes.
- Lists, feeds, countries and host names are pfBlockerNG's alone.
- Left out: the IP version (the addresses say it), the protocol's number beside its name, TCP flags and ICMP details.
- `SYSLOG_IDENTIFIER` is `andaru-firewall`. The reader's own messages go to the main journal as `andaru-firewall-log`, so
  the Andaru source shows them and never the packets.
  What systemd says about the engine and the services that run as users of their own, the reader and Core
  among them, is in the main journal too, and the Andaru source shows it.

Who wrote an entry is judged by `_SYSTEMD_UNIT`, which journald sets. The namespace's socket is open to every program, as
the main journal's is.

## Losses

| Where | Counted | Where the user sees it |
| --- | --- | --- |
| The kernel's buffer is full, because packets come too fast or the journal stands still | Exactly, from the gap in the sequence numbers, once a later packet arrives | A warning in the Firewall source: `packets not logged: 1234` |
| journald's rate limit | By journald, in the same namespace, once entries pass again | journald's own entry: `Suppressed 16196 messages from andaru-firewall-log.service` |
| The default policy's 100 packets a second | Not in the log | The Rules page counts every packet the policy drops |
| The reader does not run, or stops with packets unread | No | The rule's counter still counts them |

The kernel numbers the whole group, so its count includes packets that another program's rule logs to group 1.

The issue expected that journald's drops go uncounted. The sender cannot count them, but journald does, and names the
unit, so `--unit=andaru-firewall-log.service` finds that entry too. No code of ours is needed.

journald's rate limit stays at its default, 10000 entries in 30 s for each unit, which journald raises with the free
space (27,499 got through in the probe). It is what bounds the disk writes of a flood. Because it counts each unit
apart, a flood on pfBlockerNG's lists does not use up the limit of Andaru's entries. The size limit is for both together, so
such a flood can shorten the history, as one on a logged rule can.

## Limits and retention

| | Main journal, as today | `firewall` |
| --- | --- | --- |
| Size | systemd's default: 10 % of the disk, at most 4 GB | `maxSizeMB`, 1024 by default, 100 to 10240 |
| Retention | `logs.retentionDays`, 30 days | `logs.firewall.retentionDays`, 30 days, 1 to 90 |
| Free space kept | systemd's default: 15 % of the disk, at most 4 GB | The same default |

- **1 GB** holds about 1.7 million entries, at the measured 600 bytes each: 20 days at one a second.
- **A flood can shorten the history.** With the default policy logged, an attacker who keeps both chains at their limit
  (200 entries a second) fills 1 GB in about 2.4 hours, and the oldest entries go, those of rules included. The setting
  is off by default, and the size limit is what keeps the flood from the rest of the disk.
- **Together** the journals are bounded by the space they keep free. Each stops growing, and deletes its own oldest
  files, when less than 15 % of the disk is free, whatever its limit. This is what protects the smallest disk the
  installer accepts, 24 GB. In the probe a namespace with a 1 GB limit on a 200 MB disk stopped at 122 MB.
- **Retention is approximate**, as it is today: journald deletes whole files, and starts a new one after a month or when
  one is full. A quiet log can keep entries past its retention.

An apply writes `/run/systemd/journald@firewall.conf.d/50-andaru.conf` over the image's file of the same name and
restarts `systemd-journald@firewall.service` if it runs: unlike the main journald, it has no reload. The restart loses
nothing, as systemd holds the socket.

## The Logs page

The Firewall source becomes `journalctl --namespace=firewall --unit=andaru-firewall-log.service`. Paging, periods and the
`logs.read` permission stay. The engine can read the namespace from its sandbox, and a namespace that does not exist yet
answers with no entries, not with an error.

The page has no live tail, search, export or clear today, and gets none here.

## Forwarding

The image has rsyslog 8.2604. Its `imjournal` refuses the option: `parameter 'namespace' not known`. The option came in
8.2608, and Fedora 46 has 8.2610, but there too it is one namespace for each rsyslog process. Four ways were run on a
Fedora CoreOS VM with SELinux enforcing:

| Way | Both journals busy | Over two restarts of rsyslog |
| --- | --- | --- |
| **A second rsyslog whose unit sees the namespace's folder as the main journal's** | 30,000 of 30,000 | 12,000 of 12,000 |
| One rsyslog reading both, through `Remote="on"` and a link | **48,610 of 60,000, no error** | 15,999 of 16,000 |
| The namespace's journald passes entries on (`ForwardToSyslog=yes`, `imuxsock`) | 30,000 of 30,000 | 11,412 of 12,000 |
| rsyslog runs `journalctl --follow` (`improg`) | Refused by SELinux | Refused by SELinux |

The first is the only one that keeps what forwarding does now: it continues where it stopped. The second loses entries
because two journals are written at once: by the code of systemd's reader, an entry stamped just before the last one
read from the other is skipped. The third is a few lines in place of about 100, but loses what is logged while rsyslog restarts or the box
boots.

So `andaru-syslog@.service` runs rsyslog on `/run/andaru-syslog/%i.conf` with
`BindReadOnlyPaths=/var/log/journal/%m.%i:/var/log/journal/%m`, and #112 can start it for `dns` too. Its position and queue
are in `/var/lib/rsyslog/firewall`, made by `tmpfiles.d`: SELinux refuses systemd a `StateDirectory=` there. The
`firewall` source moves from `rsyslog.conf` to this file; a forwarding of the firewall log alone runs only this rsyslog.
Each has a queue of at most 256 MB on disk, so a server that is down can cost twice what it does today.

What a syslog server sees change is the program's name, `andaru-firewall` in place of `kernel`, and the action, which
now comes before the rule's ID.

## Logging the default policy

`logs.firewall.defaultPolicy`, off by default, logs what no rule decided on, in both chains: traffic to the firewall
(`input`) and between networks (`forward`). These are the packets that the Rules page counts as "Dropped by the default
policy". Invalid packets and the fixed management drops are not among them, there or here. The output chain accepts by
default.

Each chain gets one more line before its last:

```text
limit rate 100/second burst 500 packets log prefix "andaru drop policy:input" group 1
```

A limit is needed here and not on a rule: anyone on the internet can fill this log, and without a limit a port scan would
use up journald's rate limit and push out the rules the administrator chose to log. Nothing is hidden, as the counters
still count every packet.

**Place:** System → Logs → Settings, in a new panel **Firewall log** with the size and the retention. Its texts:

| Key | English |
| --- | --- |
| `logs.firewall.title` | Firewall log |
| `logs.firewall.defaultPolicy` | Log what the default policy drops |
| `logs.firewall.defaultPolicyHelp` | Traffic that no rule matches is always dropped. The internet sends it constantly, so the log takes at most 100 of these packets a second for traffic to this firewall, and 100 for traffic between networks. |
| `logs.firewall.maxSize` | Maximum size (MB) |
| `logs.firewall.maxSizeHelp` | From 100 to 10240. The oldest entries are deleted when either limit is reached. |

The retention panel's help says that it covers every other log. The source is called Firewall, and its help becomes
"Packets matched by rules that have logging on, and what the default policy drops if that is logged."

## Everything else that touches logs

- **Backup:** holds no logs, and still does not. `logs.firewall` is in the configuration, so it is in the backup.
- **Factory reset:** deletes every journal, this namespace's and later ones' included, and all that forwarding keeps in
  `/var/lib/rsyslog` ([#681](https://github.com/andaru-project/andaru/issues/681)).
- **Safe mode:** keeps only the add-ons off, so the filter logs as the settings say. The filter of a box on which no
  generation runs logs nothing. The log stays readable in both.
- **Metrics:** node_exporter already watches `andaru-.+`, so it covers the reader and the second rsyslog. No series for
  losses: the log has them.
- **Dashboard:** shows counters, not logs. Nothing changes.
- **Add-ons with `journalAccess`:** the namespace's folder is inside the one they already see, but they must ask for
  the namespace to read it (Vector: `journal_namespace`). The design of that access gets a sentence about it.

## What #112 will need

| | Value |
| --- | --- |
| Core | `--firewall-journal /run/systemd/journal.firewall/socket`, `--dns-journal /run/systemd/journal.dns/socket`, `--firewall-events`, no `--log-dir` |
| Outpost | `--log-group 2`, `CAP_NET_ADMIN`, `AF_NETLINK` |
| Rules of pfBlockerNG's lists | `log prefix "pfB <action> <list> <side> <id>" group 2`, never group 1 as well: each packet is logged once |
| Units | Core's wants both `systemd-journald@….socket` units, and its sandbox allows `AF_UNIX` and shows both paths. The sockets are open to all users, so it needs no group |
| `dns` namespace | [Below](#the-dns-log) |
| Firewall source | Core's unit beside the reader's, on the page and in the forwarding |
| Core's own output | No `LogRateLimitBurst=` for its unit: systemd takes a unit's number for all that it logs, so it would replace that of the DNS log. Systemd's default `SyslogLevelPrefix=` left alone |

## The DNS log

Added with [#803](https://github.com/andaru-project/andaru/issues/803). What pfB-DNS answers and blocks goes to the
namespace `dns`. What Unbound and Core say about themselves stays in the main journal.

- **Limits:** 1024 MB, and the days of `logs.retentionDays`, which covers every log but the firewall log. Its one
  setting of its own, `logs.dns.enabled`, turns it off. At the measured 1.2 KB an entry, 1 GB holds about 900,000 answers: a day at 10 a second.
- **Files of 8 MB** ([#841](https://github.com/andaru-project/andaru/issues/841)): each flush rewrites the index pages
  that the new entries touched, and a small file has a small index. At two entries a second journald wrote about 4.4 GB a
  day in files of 8 MB, and 8.6 GB in those of its default size, in a container. `SystemMaxFiles=128` goes with the 1024 MB.
  journald may close a file before it is full, as its index fills first, so the log can hold less; how much is still to be measured on a box.
- **Rate limit:** 100000 in 30 s, at least 3,300 a second. journald multiplies the number by up to 3.25 with this size,
  and by less the fuller the log is, down to 1. Its default, 10000, let 32,500 through while the log was empty, and lost
  half of 2,000 answers a second. Without a limit journald wrote 35,000 a second and used a whole core, so a client that
  floods the resolver would fill the log in half a minute.
- **The DNS source** reads two journals with one `journalctl --namespace=+dns`: Unbound's entries in the main one and
  Core's `pfblockerng` entries in this one. Core's own messages (`pfblockerng-core`) stay in the Andaru source.
- **Forwarding** the DNS source runs `rsyslog.service` for Unbound's entries and `andaru-syslog@dns` for the answers.

Measured in a container with systemd 262.2 and rsyslog 8.2604, with entries as Core writes them. journald counts what
its limit dropped, and the page and the syslog server both got that count, with the first entry it took after the 30 s.
An apply that changes the retention restarts this journald, which then forgets a count it has not written yet.

## The gate on a booted box

Only what needs a real boot and an enforcing policy, in the services step of
[the gate](2026-12-18-vm-gate-design.md):

1. The default policy is logged, a host on the WAN tries a closed port, and `GET /api/v1/logs?source=firewall` shows it.
   The LAN client cannot: the installer's rule lets the LAN reach every port of the box. Its packet is one that a logged
   rule refuses.
   Only here do the rule, the reader, the journal and the API run together under the enforcing policy.
2. The forwarding has a listener on the LAN client, which receives that entry. It proves the second rsyslog's folder
   under SELinux.
3. The step's check for denials covers the reader, the namespace's journald and the second rsyslog.
4. A line that starts with `<3>` on a unit's standard error gets priority 3. It depends on the
   systemd that the image ships. It needs no pfBlockerNG, only `systemd-run`.

Below the gate, the root suite runs the reader against a real netlink group in a network namespace: fields for IPv4 and
IPv6, and an exact loss count, by filling a small buffer before the reader reads it.

## Slices

| PR | Holds | Production lines |
| --- | --- | --- |
| 1 | The reader, its unit and user, the namespace with the image's limits. No rule uses them yet | 430 |
| 2 | Rules and port forwards log to group 1; the Logs page and the forwarding read the namespace; gate checks 1 to 4, the first with a logged rule | 170 |
| 3 | `logs.firewall`: the settings, their panel and the default policy's line; gate check 1 moves to the default policy | 260 |

**What logs packets today**, and moves to group 1 in PR 2: the filter's rules (`internal/render/nft.go`) and the port
forwards (`internal/render/nat.go`). Nothing else does. The log line in `upnp.golden` is a port forward's of that test's
configuration; neither the rules Andaru renders for UPnP nor the ones miniupnpd adds log, and neither do 1:1 NAT,
outbound NAT, the add-ons' output rules or the fixed rules.

PR 2 moves the writing and both readings together, so no version of `main` loses the firewall log. Each PR updates
`core-api.md`.

## Ruled out

- **journald's limits alone, without a namespace.** They apply to a whole journal.
- **A queue and a counter in the reader.** The kernel has both. A second queue would only lose packets in a second place.
- **`DynamicUser=` for the reader.** It is one line less, but Andaru's services have static users. An early boot
  with it did not finish in the probe; the VM's process ended too, so the cause is not known.
- **A rate limit on each rule.** The administrator chose to log it, and journald's limit bounds it.
- **A notification for lost entries.** A flood would turn into notifications.

## What was run, and what was not

Run on Fedora CoreOS 45.20261201.3.2 (systemd 262.2, kernel 7.3.6, nftables 1.1.6, rsyslog 8.2604.0, selinux-policy
45.26), in a VM with SELinux enforcing and a prototype of the reader in the sandbox above:

| 200,000 packets at full speed | Written | Counted as lost by the reader |
| --- | --- | --- |
| No rate limit | 71,383 | 128,618 |
| journald stopped meanwhile (`SIGSTOP`) | 65,705 | 134,296 |
| A 208 KB buffer | 25,580 | 174,420 |
| journald's default rate limit | 27,499 | 126,140, and journald drops the other 46,361 |

The first two add up to 200,001: the test's own end marker was lost too. The namespace's journald was restarted twice
during 12,000 packets at 3,000 a second, and all were written. With the reader ordered before the rules, 50 of 50 packets
logged early in the boot were written. The second rsyslog, as the template unit above, passed on 24,000 of 24,000 over
two restarts of its own and one of journald's. 1,098 of 30,000 packets passed the default policy's limit in 6 s, as it
should be. None of this logged a denial in its final form.

Run later, in a VM that booted the first slice's image: the reader started early without an order to the filter, as
decided. Of 50 packets logged early in the boot, it wrote all in one boot and none in the next, where it took 4 s to
start.

Run with the third slice, in a container with systemd 259: the namespace's journald took its size limit from
`/run/systemd/journald@firewall.conf.d` after a restart, and the image's again once that file was gone.

Not run:

- an add-on reading the namespace;
- anything of pfBlockerNG's, whose documents were read at `32aa659f`;
- the retention, and systemd's default sizes (10 %, 15 %, 4 GB), which are taken as documented.

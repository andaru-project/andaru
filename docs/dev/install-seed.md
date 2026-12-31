# The install seed

The ISO's installer asks for the management port and its static IPv4 address, whether to run a DHCP server on the
management LAN and its range, and for the password of `admin`, and writes them to the installed disk as a seed, the password as its hashes only: `/var/andaru-install/install-seed.json`, mode 0600, in the `/var` of the installation. On the first Andaru
boot, once it has placed the files of the network, `andaru realize boot` gives the console account `admin` the seed's console password hash (`chpasswd --encrypted`,
the hash on standard input), then moves the seed to `/var/lib/andaru/engine/install-seed.json`, and the engine applies it once as the
first configuration ([first boot plan](../superpowers/plans/2026-12-03-first-boot-seed-and-web.md)): at its start,
before the API serves anyone, it renames the seed to `install-seed.applied.json` and saves it, then replaces that
record's content with the version it saved (`{"savedVersion": "1"}`). It applies that version while no apply ran yet,
and confirms the apply itself once it is live, trying again every few
seconds, also after an engine restart, until it is confirmed (the
operator chose these settings on the console, so a reboot before anyone signs in keeps them,
[#465](https://github.com/andaru-project/andaru/issues/465)), and deletes that record once the apply is confirmed.
A start that a power cut or a crash cuts short is finished at the next one
([#493](https://github.com/andaru-project/andaru/issues/493)): a record that still holds the seed saves it again, and
a store whose head already moved from the empty one then holds the seed's interrupted save, its version 1; a record
with a version applies it if no apply ran yet. A save the store answered never leaves the record holding the seed: a
refused seed goes; a store that failed in its commit, which may have saved it, saves nothing more before the next
start, which finishes the seed; any other failure saved nothing and puts the seed back, so a save someone makes before
the next start is never taken for the seed's. The apply API refuses a version that is not the saved head, so the seed is never applied over
settings saved since, and once an apply ran, the seed is never applied again. The generation the seed's apply stores
says so in its manifest (`"seed": true`), written as the generation is created, and the engine confirms no other: when
the seed's apply was refused and an administrator applies the same version, that apply waits for their confirmation
([#640](https://github.com/andaru-project/andaru/issues/640)).
A power cut in the moment between the apply going live and its confirmation still rolls the box back to its factory
network at the next boot, as for any apply awaiting confirmation.
No answer is written to `/boot` or passes through Ignition.
The seed's apply replaces the factory network on every port: a port the seed leaves out, which the factory network
gave an address (a WAN port on a DHCP network), loses it, and the apply gate's check for a cut-off session does not
apply to it, since no session runs yet
([#454](https://github.com/andaru-project/andaru/issues/454)). The default route a factory DHCP lease gave any port
goes too, the management port's included: the seed gives no default route, so the apply does not wait for one
([#559](https://github.com/andaru-project/andaru/issues/559)).

The seed holds the management interface, the same thing a factory reset keeps, its DHCP server, and the hashes of
`admin`'s password. It carries no WAN, no other segment, no other service, no other account and no key: the rest of the setup happens in the web
interface, where the administrator signs in as `admin` with the password given to the installer
([#489](https://github.com/andaru-project/andaru/issues/489)): there is no default password. The same password logs
`admin` in on the console, tty1 and the serial console, where `admin` administers the box with `sudo` (it is in
`wheel`; root stays locked). The two are one account
([#535](https://github.com/andaru-project/andaru/issues/535)): whenever the web interface's `admin` gets a new password
(a change in the web interface, `andaru ctl users admin-password`, a factory reset), the engine gives the console's
`admin` the same one, through `andaru realize console-password`. The identity store keeps the console's hash beside
`admin`'s web password, and backups and the settings repository carry it, so a backup restore that brings back
`admin`'s password, and a standby's settings sync, give the console the same one too
([#538](https://github.com/andaru-project/andaru/issues/538)). A console that fails to take it keeps its old password,
which still logs in; the engine logs the failure and gives the hash again at its next start. Otherwise a start leaves
the console's password alone, so one set on the console outside Andaru stays until the next change. The helper leaves a
hash the console already has alone. Only the human account that has the login `admin` and holds the administrator role
is followed, whichever account that is: after a rename, the account that takes the login gives the console its password
once it has the role. In the web interface's password page, only root or `admin` itself changes `admin`'s password; a
restore, which only the Administrator role and root may run, brings back the backup's. Other accounts of the web
interface have no console login.
On its first start, the
engine creates `admin` from the seed's hash, before it saves the seed; a failure to create it stops that start, so the
next one tries again with the seed still there. A hash the store refuses leaves the box with no administrator until
`andaru ctl users admin-password` sets one on the console. There is no setup assistant: the administrator then
configures everything else in the web interface's usual pages.

The installer hashes the password with the image's own `andaru hash-password`, which the ISO carries at `/andaru`
beside the archive: the password goes to it on standard input, never on a command line or into a file, and it applies
the box's password policy (8 to 128 characters, not a common password, not containing `admin`). It prints two hashes,
a line each: the web interface's and the console's.

The installer checks the address as Andaru's validator (`internal/config/validate.go`) would, and the DHCP range as it
checks a DHCP range (`internal/config/services.go`), so a seed it writes does not fail on a value first boot would
refuse.

The DHCP server is on by default ([#541](https://github.com/andaru-project/andaru/issues/541)), with a range derived
from the management address (`config.DefaultDHCP`, which the installer's `dhcp_default` repeats): in a block of the
subnet's size, at most 256 addresses, around the address, the offsets from 100/256 to 200/256 of it. So
`192.168.1.1/24` gets `192.168.1.100` to `192.168.1.199`, a `/16` or wider the same 100 addresses of the address's own
`/24`, and a `/29` the third to the fifth host. When the address falls inside that range, the larger side of it is
kept. A `/30` or smaller subnet has no room for one: the server is then offered off, and an operator who turns it on
types the range, or leaves it empty for none. The range is typed as `first-last`; it must lie in the subnet, in order, hold neither the subnet's
network nor its broadcast address (up to `/30`), and leave out the management address. The fixture in [`image/iso/testdata/`](../../image/iso/testdata/) is the
installer's expected output, byte for byte, and `internal/config` tests that it reads and saves.

## The disk

The installer needs a disk of 24 GB (24,000,000,000 bytes). It writes Fedora CoreOS, grows the root partition to 12 GiB, and makes the
partition `andaru-var` on the rest, with XFS or btrfs. At its top is a directory named after the installation (the
ostree stateroot, `fedora-coreos`), which is that installation's `/var`. The image's `andaru-var-generator` mounts it;
the one boot before Andaru's image has a `var.mount` from Ignition instead.

It refuses while another disk has a filesystem labelled `boot` or a partition named `andaru-var`, as a disk with an older
Andaru does: the first boot could take them for its own. Remove that disk, or rename what the message lists.

It asks for the file system after the disk, and for btrfs for its options. These kernel arguments of the install medium
answer instead, and an unknown value stops the installer:

| Argument | Values, the default first |
| --- | --- |
| `andaru.disk=` | A path to the disk. It is erased without the typed confirmation, and the file system is not asked for |
| `andaru.fs=` | `xfs`, `btrfs` |
| `andaru.btrfs.compress=` | `zstd`, `lzo`, `off` |
| `andaru.btrfs.atime=` | `off` (`noatime`), `on` (the kernel's default, `relatime`) |
| `andaru.btrfs.autodefrag=` | `off`, `on` |

The `andaru.btrfs.` arguments need `andaru.fs=btrfs`. An installation on btrfs gets all four as its own kernel
arguments: the generator reads them at every boot, and an update and a factory reset keep them. One that is missing or
unknown there gives the default, as a boot must not fail over it.

## Version 1

```json
{
  "version": 1,
  "management": {
    "mac": "52:54:00:aa:bb:01",
    "address": "192.168.1.1/24"
  },
  "dhcp": {
    "enabled": true,
    "first": "192.168.1.100",
    "last": "192.168.1.199"
  },
  "adminPasswordHash": "$argon2id$v=19$m=65536,t=3,p=1$fgKoxi0znklwPs3MOg7xMQ$ivchNjfh9HjMrBaRY2xhfn48o24Z/6K5PGXp8jZXZa0",
  "adminConsoleHash": "$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"
}
```

The installer writes the seed with `jq`, two-space indented, its keys in the order shown.

| Field | Form |
| --- | --- |
| `version` | `1`. |
| `management` or `lan` | Exactly one of them. The installer writes `management`. |
| `management.mac` | The NIC's permanent address (`permaddr` in `ip -j -d link`, or else `address`), lowercased: `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`. Andaru's renderer matches links by the same rule. |
| `management.address` | The static IPv4 address with its prefix length, `address/len`, `len` from 1 to 32. |
| `lan` | The management LAN that a factory reset keeps (below). |
| `dhcp` | Required. The DHCP server on the management LAN: `{"enabled": true, "first": …, "last": …}`, the range's first and last IPv4 addresses in Go's form, or `{"enabled": false}` with no addresses. |
| `reset` | The factory reset that wrote the seed (below). The installer writes none. |
| `adminPasswordHash` | The Argon2id hash of `admin`'s password, as `andaru hash-password` prints it (`$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`), at most 256 bytes. Never the password. |
| `adminConsoleHash` | The SHA-512 crypt(3) hash of the same password for the console account `admin`, as `andaru hash-password` prints it on its second line (`$6$rounds=500000$<salt>$<hash>`), at most 256 bytes. Never the password. |

The address has four decimal octets with no leading zero (Go's parser refuses them), and is not `0.0.0.0`, in
`127.0.0.0/8`, in `224.0.0.0/4` or `255.255.255.255` (`validUnicast`). With `len` 30 or less, it is neither the
subnet's network address nor its broadcast address (`validLocal`).

The first configuration holds the port as link `lan0`, its segment `Management LAN` with that address and no IPv6, in
a `LAN` zone, and the management object naming that segment. With them come the box's defaults, which a factory reset
gives too (`boxDefaults` in `internal/config/lan_closure.go`): an empty `WAN` zone, the rules "Allow LAN to this
firewall" and "Allow LAN to any network", automatic outbound NAT, and the DNS resolver (recursive, on the management
segment, local domain `home.arpa`, registering DHCP leases). With `dhcp` on, it holds the DHCP entry for the
management segment, named after it (`Management LAN`), with the seed's range and every other setting at its default.

### A factory reset's parts

Version 1 has two parts for the reset that installs afresh
([design](../superpowers/specs/2026-12-19-factory-reset-fresh-start-design.md),
[#688](https://github.com/andaru-project/andaru/issues/688)); `NewSeed` in `internal/reset` writes them.

`lan` is a kept copy of the management LAN, byte for byte as `/var/lib/andaru-kept/last-lan/last-lan.json` holds it
(`{"kind": "lan-closure", …}`): the management object, its segment, its zone, the links under it and its allowed
sources. It takes the place of `management`, which names one port, as a kept LAN can be a VLAN, a bridge or a bond. The
reader turns it into a configuration, with the same defaults as above, and refuses the seed if the validator refuses
that. The range in the seed's `dhcp` counts; one inside the copy is only what the reset offered. The engine saves it as
a restore, so its objects keep their IDs, then applies and confirms it as any seed.

`reset` says who asked for the reset, and all of its fields are required:

```json
"reset": {
  "at": "2026-12-19T12:00:00Z",
  "actor": {"kind": "account", "id": "11111111-1111-4111-8111-111111111111"},
  "source": "192.168.1.20",
  "backup": true
}
```

| Field | Form |
| --- | --- |
| `at` | When it was asked for, RFC 3339. |
| `actor` | The audit store's actor: `system` with `root` for the console, an `account` or a `token` with its ID. |
| `source` | Where from, as the audit store has it: `local`, or the client's address. |
| `backup` | Whether a backup was written first. |

Before it creates `admin`, the engine writes this as the new audit store's first event, `factory_reset.started`. An
`at` more than 5 minutes ahead of the box's clock, as on a box without a battery for it, or more than 365 days behind
it gives the event the box's time. Once the seed is confirmed, the console says that the factory reset is done rather
than that the install settings are live.

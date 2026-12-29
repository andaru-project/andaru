# SSH settings

Issue: [#574](https://github.com/andaru-project/andaru/issues/574). Andaru had no SSH setting: the image disabled
`sshd.service`, nothing managed authorized keys, and the anti-lockout rule accepted TCP 22 whether or not `sshd` ran.

## System-wide: `management.ssh`

```json
"management": { "segment": "seg_…", "ssh": { "enabled": true, "port": 22, "passwords": false, "keys": ["ssh-ed25519 AAAA… admin@laptop"],
  "segments": ["seg_…"] } }
```

- Absent means off. `enabled`, `port` (1-65535) and `passwords` are all required once the block exists, so a block
  turned off keeps its port, password choice, keys and segments. `keys` and `segments` are optional.
- **Node-local.** It lives in `management`, which settings sync already keeps per node (`splitDeclaration`). The
  standby configuration (`config.StandbyDeclaration`) keeps it, so a standby answers SSH as its own settings say, on
  its standby address, without `segments`. A factory reset drops it (the kept LAN closure clears `ssh`): SSH is off after a reset.
- **Port.** SSH counts among the firewall's own listeners (`hostListeners`) only while it is on. A port another of the
  firewall's services or an enabled add-on takes (DNS, the web interface, the metrics listener and so on) is refused at
  `/management/ssh/port`, and those services and add-ons are refused SSH's port. A port forward on a management zone
  (the management segment's, a recovery segment's or one of `management.zones`) whose destination can be the firewall
  itself is refused SSH's port and the web interface's ([#582](https://github.com/andaru-project/andaru/issues/582)):
  destination NAT runs before the input chain, so the forward would take the port from the anti-lockout rule. Only
  enabled forwards that translate TCP count. Only a single IPv4 address the firewall does not own (its segments',
  WireGuard interfaces' and held virtual addresses) is clearly another host's, and not on a `management.zones` zone,
  whose addresses are learnt at runtime; this firewall (negated too, since `fib`'s local is the incoming interface's), a
  negated address, an alias, a network, a range or an IPv6 address (SLAAC, delegated and link-local ones are learnt at
  runtime) can be the firewall's. A reflected forward also catches the internal segments' connections: it is refused
  when its destination is an alias or a literal that holds a management or recovery segment's address (a reflected "this
  firewall" leaves the internal segments' addresses out). The forward is refused at its ports and, for SSH,
  `/management/ssh/port` too.
- **Anti-lockout rule.** The fixed management accept, the recovery accept and the allowed-sources drop take SSH's port
  while SSH is on, and drop the SSH half while it is off. The Rules screen's "Before any rule" texts follow.
- **Root login** stays off (`PermitRootLogin no`), with no field. SSH answers on the management
  segment, the management zones and, in recovery, the recovery segments, under the allowed sources except in recovery.
- **Listening** ([#703](https://github.com/andaru-project/andaru/issues/703)). By default sshd listens only there, by address, so management through a VPN to the management
  address works: on loopback, on the management segment's addresses, on those andaru-web listens on in the management
  zones, and in recovery on the recovery segments' addresses. `render` names loopback and the static IPv4 management
  addresses in `sshd_config`; `andaru realize` writes the others to `/run/andaru-ssh/listen.conf`, which it includes, at
  each apply and boot, and then with the prefix sync. sshd leaves out an address the box does not hold, for good, and
  goes on with the others; the sync restarts it once such an address is there and nothing listens on it. A restart
  ends the listening sshd alone (`KillMode=process`): open sessions stay. IPv6 link-local addresses are left out, as for
  the web interface. The filter's rules stay as a second barrier.
- **The gap after an address arrives.** sshd does not retry an address it could not bind. SSH on an address that comes
  after sshd started (at boot, when a cable is plugged back in, when an address changes, while IPv6 checks for a
  duplicate) waits for the sync, at most about one minute. The web interface has no
  such gap on its static addresses, which it binds before the box holds them (`IP_FREEBIND`). This is accepted rather
  than `ip_nonlocal_bind`, which would change every program on the box. Loopback always binds, so sshd reads as running
  even when another process holds the management address and port; port validation prevents that for Andaru's own
  services, add-ons and port forwards.
- **Further segments.** `segments` (up to 64, none by default) names more segments, a WAN one included, on whose
  interfaces' addresses sshd listens too, followed in the same way. The choice only makes sshd listen: the filter does
  not change, so a firewall rule must also allow SSH there, and `allowedSources`, when set, still drops every other
  source. A save refuses a segment that does not exist or is listed twice, as for the metrics listener; naming the
  management segment changes nothing. Settings sync drops one that another node deleted or the joined repository lacks.
- **At most 16 addresses,** loopback included. OpenSSH's sshd ends when it is given more than it has room for
  (`MAX_LISTEN_SOCKS`; seen with Fedora 44's 10.2p1), and `sshd -t` does not say so, so SSH would be gone from
  management too. The realizer never names more, in this order: loopback and management's static IPv4 addresses, its
  other addresses, the management zones', the recovery segments', then those of the further segments, IPv4 before IPv6
  in each. It logs the rest and names them in a comment of `listen.conf`. A save is refused while SSH is on when the
  static addresses of the management segment and the further segments alone are more than 15.
- **Interface names.** `sshd_config` names the interfaces in comments, each card with its MAC, so the realizer finds a
  card the kernel names differently after a reboot, as it does for the filter.

`render` writes `/run/andaru-ssh/sshd_config` and `/run/andaru-ssh/authorized_keys` while SSH is on; `andaru realize` starts `sshd.service` on it,
restarts it when it changes and stops it when it goes, as it runs node_exporter; a boot queues it. The image's
`sshd.service.d/50-andaru.conf` runs sshd with `-f` on that file, and only while it exists. The file puts Andaru's
settings first and includes Fedora's `/etc/ssh/sshd_config` after them; sshd keeps the first value it reads.

```
Port 22
# listen-interfaces ["ens19"]
# interface ens19 52:54:00:aa:bb:02
ListenAddress 127.0.0.1
ListenAddress 192.0.2.1
Include /run/andaru-ssh/listen.conf
PermitRootLogin no
AllowUsers admin
AuthorizedKeysFile /run/andaru-ssh/authorized_keys
AuthorizedKeysCommand none
AuthorizedPrincipalsFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
Include /etc/ssh/sshd_config
```

SELinux: `/run/andaru-ssh` and the files in it are `etc_t`, which `sshd_t` reads; `sshd_t` may bind any port
(`andaru.cil`), since the port is the administrator's choice.

## Admin's keys: `management.ssh.keys`

- **OS account.** Every SSH sign-in is the console account `admin` (#535), the one Unix account, which has `sudo`
  through `wheel` with the admin password. So the keys are admin's, in the system-wide setting, not per Andaru user:
  `AllowUsers admin` and `AuthorizedKeysFile` name nothing else.
- `keys` are OpenSSH public keys as `authorized_keys` writes them, without options; at most 16, each at most 4096
  characters, none twice. A key that is not one is refused at `/management/ssh/keys/N`. Keys are not secrets, but
  they are in no notification or log.
- **Who sets a key** ([#741](https://github.com/andaru-project/andaru/issues/741)). A key is a shell with `sudo` on the
  box, so only who has that access already gives one: root, or a signed-in session of the account `admin` while it holds
  the Administrator role (`identity.MainAdmin`, whose password is the console's). `users.manage` is not enough, nor is
  another administrator, nor an API token, one of `admin` included, since it outlives the session that made it.
  - **Saving.** The configuration API refuses anyone else a change that gives `management.ssh.keys` a key the saved
    value lacks (`api.config.sshKeysForbidden`). Keys compare as written: a changed comment is a changed key, since it
    tells people whose key it is; whitespace around a key is not. Such a caller's change to `management` must name the
    version it replaces, so the keys compared are the ones it replaces.
  - **Applying.** A key works as soon as its apply is live, before anyone confirms it, and no rollback ends the session it
    opened. So an apply, a switch to standby included, is refused to anyone else (`api.apply.sshKeysForbidden`) when its
    `authorized_keys` holds a key the live generation's lacks. While SSH is off no key is live, so turning it on with
    keys takes `admin` too.
    A refused switch puts the node back to active, except while a standby configuration is live: the node then stays a
    standby, as after any refused switch, and no key goes live.
  - **Restoring** a backup, restoring or joining from the settings repository, and accepting an import are refused to
    anyone else (`api.backup.restoreSSHKeysForbidden`) when they bring a key the saved settings lack.
  - **Unchanged:** rolling back, a boot and a factory reset bring no key that was not live before; confirming an apply
    only keeps what `admin` or root applied.
- **Who removes a key.** Root, `admin`, or a signed-in session with `users.manage`, deleting the management settings
  included (`api.config.sshKeysRemovalForbidden`). A restore without the key removes it too, as an administrator's or
  with an API token that may restore. The other SSH settings take `configuration.write`.
- `render` writes them to `/run/andaru-ssh/authorized_keys` (root, 0644) beside `sshd_config`, so they change with an
  apply and roll back with it. sshd reads the file at each sign-in, so a change of keys alone does not restart it.
  `AuthorizedKeysCommand none` and `AuthorizedPrincipalsFile none` leave no other key source.
- **Passwords.** With `passwords` on, sshd accepts admin's password, which is the web interface admin's.
- Removing a key stops new sign-ins with it; sessions already open stay.
- Keys are node-local with the rest of `management.ssh`: settings sync does not share them, and a factory reset drops
  them with it.

Per-user OS accounts, with their own `sudo` rule by role or capability, would let each administrator sign in under
their own login with their own keys; they need account lifecycle (creation, renames, removal, homes) that this change
does not take on.

## Console and CLI

- `andaru ctl ssh` shows SSH's state and admin's keys, asks whether to turn SSH on, its port and whether it accepts
  admin's password, then saves and applies as `andaru ctl management` does. `andaru ctl ssh enable|disable`,
  `port N`, `passwords on|off`, `keys FILE` and `segments ID...|none` change one setting and save and apply it without
  asking; `keys FILE` replaces admin's keys (one per line, blank lines and `#` comments skipped; `/dev/stdin` reads standard input).
- The console menu (#499) does not exist yet; its SSH entry comes with it.

## Web UI

- Network, Interfaces, Management access: an SSH block (enable, port, accept the admin password, further segments,
  admin's keys one per line) and a summary line.

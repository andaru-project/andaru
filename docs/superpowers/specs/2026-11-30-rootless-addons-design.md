# Rootless add-ons, inherited ports and reloads

Status: draft for the owner's review, 2026-11-30. It changes the runtime of the
[add-ons design](2026-11-27-addons-design.md) and of the [richer add-ons design](2026-11-30-addon-settings-haproxy-design.md),
on the evidence of the [privileged-ports spike](../../research/addon-privileged-ports-spike.md). Andaru has not been
released, so nothing here keeps the old runtime working alongside the new one.

## Owner decisions, 2026-11-30

- **Rootless by default.** Every add-on runs without root, as a host user of its own.
- **System access is the exception, and the UI says so.** An add-on that needs more declares it with its reasons. The UI marks
  it **Privileged**. Only the add-on's details page gives the reasons. The UI never calls it insecure.
- **No pasta on the inbound path.** Root binds the ports, and the container receives them already open: socket activation,
  the same bind-then-hand-over pattern pfBlockerNG uses.
- **Ports come from the manifest,** plus ports and ranges the administrator adds (a "+" button). The add-on serves only
  those.
- **Outbound uses the host's network,** limited by rules Andaru renders for the add-on's user.
- **A settings change reloads the add-on when it can,** and restarts it only when it must.

## Runtime

### Users

Each add-on gets a host user, `andaru-addon-<slug>`, with a fixed home and a range of subordinate UIDs and GIDs of its own,
65 536 wide. `andaru realize` creates them on install, and removes them when the add-on's state is garbage-collected.

- Container root maps to that user, and the container's other UIDs map into its range. An escape lands as an
  unprivileged host user that owns nothing but the add-on's own state.
- Add-ons are kept apart from each other by their UIDs, on top of their SELinux labels.
- The ranges sit above 1 000 000 and never overlap. Andaru records them in `/etc/subuid` and `/etc/subgid`.
- The home is the add-on's state directory, `/var/lib/andaru-addons/<slug>`: its storage and its user's images. Add-ons with
  system access keep their storage there too. Each add-on stages its own copy of its image, even one another add-on uses
  too, and the index tracks copies by add-on, storage (root's or the user's) and digest. Staging an image creates the user; removing an add-on's last staged image
  removes its state and its user.
- Inside the user's directories, the realizer works only through an `os.Root` on each, so a symlink the user puts there
  is never followed out of it, and it hands over only what it owns, never a hard link. The paths it still uses directly
  are safe because root owns their parents: the home and runtime directory themselves (staging creates them), and
  removing them (`os.RemoveAll` unlinks symlinks rather than following them). An add-on's start stamp lives beside
  its runtime directory, not in it.

### Units

Quadlet cannot run a rootless container from a system unit (`User=` is unsupported). So `andaru realize` renders two plain
systemd units per add-on into the generation, in place of today's `.container` file:

- **Socket units**, owned by root:
  - **For IP addresses:** one unit, `andaru-addon-<slug>.socket`, holds one `ListenStream=` (TCP) or `ListenDatagram=` (UDP)
    line per port and address. It has `FreeBind=yes`, so the socket binds before the address arrives: a virtual IP, or a
    static address networkd has not set yet.
  - **For interfaces:** one unit per interface, `andaru-addon-<slug>@<interface>.socket` (the `@` keeps the slug apart from
    the interface name, since both may hold hyphens). It listens on `[::]:<port>` with `BindIPv6Only=both` and
    `BindToDevice=<kernel name>`, so it takes every address of that interface, including ones that change (DHCP, a
    delegated prefix). It is bound to the interface's device unit (`BindsTo=` and `After=`): when the interface goes away,
    the socket closes and the service stops with it. A drop-in on the device unit,
    `sys-subsystem-net-devices-<interface>.device.d/andaru-addon-<slug>.conf`, holds `Wants=` the service, so a link that
    appears later, such as a PPPoE session, starts the add-on with its sockets when it comes up. An add-on stopped by
    hand therefore starts again when one of its interfaces appears, as after a reboot. While an interface is down, the
    add-on waits for it, and an apply does not count that as a failure: its verification passes an add-on that has
    waited 5 seconds on an inactive device, or still waits on one when verification ends. An enabled add-on needs its WireGuard interfaces enabled.
  - Each socket unit is `PartOf=` the service, so stopping or restarting the add-on does the same to its sockets, and
    carries the service's four safe-mode `Condition*` lines, so safe mode and the boot hold keep the ports closed too.
  - **Descriptor order (lab, slice 2):** systemd passes each unit's descriptors in its `Listen` lines' order, but the units
    in no fixed order: one service with three socket units got its descriptors in a different order on each start, whatever
    order `Sockets=` named. So the service runs `andaru addon-sockets <name>... -- /usr/bin/podman ...`: each unit has a
    `FileDescriptorName=` (`addresses`, or `if-<interface>`), and the command reads `LISTEN_FDNAMES`, moves the descriptors
    into the order of the names it was given (the addresses' unit, then the interfaces' by name), and runs Podman in its
    place. The descriptor numbers are then fixed, from 3.
  - **SELinux (lab, slice 2):** systemd labels a socket unit's sockets for the domain its service's `ExecStart=` enters.
    With `andaru` (`bin_t`) there, they were `unconfined_service_t`'s, and SELinux replaced every one with `/null` as the
    container started, with no audit record. The service therefore sets
    `SELinuxContext=system_u:system_r:container_runtime_t:s0`, the domain Podman runs in anyway, which keeps the sockets
    usable in the container as when Podman is `ExecStart=` itself.
  - An add-on with no ports has no socket unit, no `andaru addon-sockets` and no `SELinuxContext=`.
- **`andaru-addon-<slug>.service`**, which runs Podman as the add-on's user:

  ```ini
  [Unit]
  # only when the add-on has ports: its socket units, and Sockets= and SELinuxContext= below
  Requires=andaru-addon-<slug>.socket andaru-addon-<slug>@<interface>.socket
  After=andaru-addon-<slug>.socket andaru-addon-<slug>@<interface>.socket
  # the four safe-mode Condition* lines, as today

  [Service]
  User=andaru-addon-<slug>
  Group=andaru-addon-<slug>
  Delegate=yes
  # with the add-on's sockets, andaru-addon-<slug>/sockets too, mounted at /run/andaru/sockets
  RuntimeDirectory=andaru-addon-<slug>
  Environment=XDG_RUNTIME_DIR=/run/andaru-addon-<slug>
  ExecStart=/usr/bin/podman --cgroup-manager=cgroupfs run --rm --replace --name andaru-addon-<slug> \
    --cgroups=split --network=host --cap-drop=all --security-opt=no-new-privileges --pull=never ... <image>@<digest>
  SuccessExitStatus=143
  ```

  - **Delegation:** `Delegate=yes` with `--cgroup-manager=cgroupfs --cgroups=split` keeps Podman, conmon and the payload inside
    the unit's cgroup. No lingering and no user manager is needed. The spike checked this (its case b3).
  - **Runtime directory:** it is fixed per add-on from the first start. Podman records the run root in its database and
    refuses a different one later.
  - **What stays the same:** the mounts (storage, secrets, certificates, settings, bus), the environment file and the
    hardening Andaru renders today.
  - **Stopping** (lab, slice 1): `ExecStop=` runs `podman stop --time=<stopTimeoutSeconds>` with `KillMode=mixed`. With
    the default `KillMode=control-group`, systemd sends SIGTERM to Podman's own helpers too, and a container whose
    process 1 ignores SIGTERM ran into the unit's stop timeout and was left `failed`.
  - **Readiness** (lab, slice 1): `Type=notify` with `NotifyAccess=all` and `podman run --sdnotify=conmon`, so the
    unit turns active only once the container has started. A plain `Type=simple` unit was active as soon as Podman forked.
  - **No `healthCmd`:** `podman exec` from outside the unit cannot join its delegated cgroup, and Podman's health timers
    need a user manager. A rootless add-on's health check is an internal HTTP endpoint.

Everything else carries over unchanged. Generations place and roll back these units as they do the Quadlet files today, the
boot hold releases them, and safe mode stops them. Image staging pulls into the add-on user's own storage, by digest.

### Ports

- **The manifest** names the ports the add-on always serves, under `ports.fixed`: a `name` (`[a-z][a-z0-9_]{0,31}`),
  `protocol` (`tcp` or `udp`), `port`, and for a range its `lastPort`. The administrator picks where each of them listens,
  as for their own ports. It also says whether the administrator may add ports (`ports.userDefined: true`). Only a
  rootless add-on takes `ports`; one with system access binds its own. The settings file name `ports` is reserved for
  `ports.json`.
- **The administrator's ports** live in the add-on's saved entry, beside its settings. Each has a name, protocol, port or
  range, and where it listens. There is no "all addresses": every port names where it listens. A range is capped at 256
  ports. The entry's `ports` list holds the manifest's ports too, as the manifest declares them, with the places the
  administrator chose: `{"name", "protocol", "port", "lastPort", "listen"}`. `listen` is one list, mixing as needed:
  - **Interfaces, by ID:** Andaru's segments (a LAN, the WAN, a VLAN) and WireGuard interfaces. A socket on an interface
    takes every address of it.
  - **Virtual addresses, by ID,** as pfSense lists `_vip<uniqid>` among its listen choices: only one the firewall holds
    (`kind` address) as a single /32 or /128. It renders as an address socket on the virtual address's current address,
    so changing that address moves the socket. Deleting a virtual address a port names is refused where the port names
    it, as the DNS service's are; renaming changes nothing, as the ID stays.
  - **The segments' and WireGuard interfaces' own static addresses,** as written.

  An enabled add-on places every port its manifest fixes. One add-on listens on at most 512 sockets, a port of a range on
  one place each.
- **Saving** refuses a port that Andaru itself takes: SSH, DNS, DHCP, DHCPv6, the web UI, WireGuard, IPsec, OpenVPN,
  UPnP and NAT-PMP, the ACME responder. Andaru's services count as listening on every address, as OpenVPN's own check
  has them, except the web UI, which listens on the management segment's addresses at 8443. A socket bound to an
  interface on `[::]` cannot bind a port that any socket without an interface holds, on any address (lab, slice 2: the
  web UI on 192.168.1.1:8443 kept `[::]:8443` bound to the WAN interface from binding). So a port on an interface
  conflicts with any of those services on its port and protocol; a port on an address, with one on every address or
  on that address. Only enabled add-ons are checked.
- **TCP clashes between add-ons, or within one, are the kernel's to refuse,** not saving's: the socket unit that cannot
  bind fails, the add-on's service stays down, and the apply's verification reports the socket unit and systemd's bind
  error, then rolls back. In the lab (slice 2), the second of two socket units on 192.168.1.1:18450 ended `failed` with
  `Failed to create listening socket (192.168.1.1:18450): Address already in use`, and its service stayed inactive.
  - **Limits:** a clash on an interface that is down during the apply shows only when the link comes up, as that socket
    unit fails then; and safe mode and the boot hold skip verification, so a clash shows as a failed socket unit once
    add-ons start.
- **UDP clashes are refused on saving,** as the kernel does not refuse them: systemd sets `SO_REUSEADDR` on every
  socket, and two UDP sockets with it both bind one address and port, or `[::]` and a port on one interface, and split
  its datagrams (lab, slice 2: both socket units active). A UDP port collides with another on the same interface, the
  same address, or on an interface over an address (a socket on an interface takes every address); ones on different
  addresses or interfaces may share a number.
  Ports an add-on binds itself (its endpoints, any unprivileged port) fail the same way when they clash. Port forwards
  and an HTTP-01 challenge's redirect of port 80 are not checked: they route traffic, they take no socket. A port name
  may not be a range's per-port variable (`rtp_10000` beside a range `rtp`).
- **The descriptor map:** Andaru passes it to the container in the environment, since HAProxy cannot read
  `LISTEN_FDNAMES`. One variable per port, `ANDARU_PORT_<NAME>=fd@<n>`, and one per port in a range, `..._<port>`. A port
  on several places has a descriptor on each, listed with commas (`fd@3,fd@4`), which HAProxy takes as one `bind` line.
  It also writes `/run/andaru/settings/ports.json`, one entry per descriptor with its port's name, protocol and port, and
  its `address` or `interface`, for add-ons that read files.
- **No firewall rules:** ports open no firewall rule. Who may reach them is the administrator's to decide, as before.

### Network

Add-ons run with `--network=host`. Inbound traffic arrives through the inherited sockets, and outbound traffic leaves
natively, so there is no pasta at all.

Host networking would otherwise let the add-on reach anything on the box, so Andaru renders rules for the add-on in its own
`inet andaru` table. They match on the socket owner (`meta skuid`) in the output path. The match covers the add-on's user and
its whole subordinate range, since a program that switches users in the container (HAProxy's workers run as its `haproxy`
user) shows up on the host as a subordinate UID.

- **Allowed:** connections from the add-on to destinations off the box.
- **Refused:** connections to the box's own addresses, loopback, broadcast and multicast (the box hears those too),
  except DNS (port 53, as the box is the add-on's resolver), the add-on's own endpoints on loopback, and the ports the manifest
  declares in `runtime.hostAccess` (`[{"protocol": "tcp", "port": 8443}]`). For example, an add-on that proxies the web
  UI declares that. An add-on that needs discovery on the LAN (mDNS, SSDP) declares those ports too.
- **Privileged ports:** root binds an add-on's `ports` at any number. An endpoint the add-on binds itself still may not be
  below port 1024.
- **No filter, no add-on:** without a management segment Andaru renders no packet filter, so a rootless add-on then
  does not render either (`MANAGEMENT_REQUIRED`).
- **Not touched:** Unix sockets, such as the event bus. Those pass through file permissions.
- **Inherited sockets:** root creates these, so their traffic carries root's UID and the `skuid` rules don't match it. An
  add-on could otherwise send through one of its inherited ports to a service on the box. So Andaru drops anything new
  (`ct state new`) that leaves an inherited port, TCP or UDP, for the box's own addresses, loopback, broadcast or
  multicast (`fib daddr type { local, broadcast, multicast }`), as for the `skuid` rules.
  - **Match:** `meta skuid 0`, the protocol and the source port, never the source address: a socket bound to one
    address may send from another of the box's with `IP_PKTINFO`. For TCP only a connection's opening
    (`tcp flags & (syn | ack) == syn`), since conntrack may take a lost connection's next segment for a new one.
  - **No exceptions:** no DNS, `hostAccess` or own endpoints. An inherited socket only answers its clients; the add-on's
    own lookups and connections use sockets of its own, which the `skuid` rules cover.
  - **Replies pass:** answers to remote clients, and to clients on the box, are established, as long as the answer
    comes from the address the client asked.
  - **Limit:** while an add-on is down its ports are free, and a root client the kernel gives one as its ephemeral port
    cannot reach the box from it.
  - **Shared ports:** two add-ons may hold one port number on different addresses. The rule is the same for every
    add-on, so one rule per protocol holds all their ports.
  - **Lab (slice 2):** with the earlier rule that named the bound address, a datagram from a socket bound to
    192.168.1.1, sent as from 127.0.0.1 with `IP_PKTINFO`, reached chronyd. Two add-ons with UDP 18445 on different
    interfaces shared one's NAT-PMP exception. With this rule, both sends failed with `EPERM`, and nothing reached
    chronyd or miniupnpd. A client on the box still got its replies from an add-on's inherited TCP and UDP ports.

The add-on can still listen on unprivileged ports of its own choosing. Nothing reaches them unless the administrator's rules
allow it.

### Add-ons that run with system access

`systemAccess: {"reasons": ["…"]}` in the manifest, one to eight distinct reasons of up to 200 characters, each
literal or `{"i18n": "key"}`, keeps today's runtime: a rootful system Quadlet with host networking and the allowlisted
capabilities. The `network-interface` profile and its allowlist move under it.

- **UI:** the catalog listing and the install dialog show the **Privileged** mark. Only the add-on's details
  page explains it: an informative **Privileged mode** panel lists the manifest's reasons as bullets. Install asks the administrator to confirm.
- **Validation:** an add-on without `systemAccess` may not request capabilities or devices.
- **Tailscale** declares it (owner, 2026-11-30). Its reasons: "Create the tailscale0 network interface", "Route your tailnet
  through tailscale0" and "Create routes to exposed subnets (if enabled)". That needs `NET_ADMIN` and `/dev/net/tun` on the host.
  Tailscale's userspace networking runs without system access, but it gives no `tailscale0`. Tailnet traffic then can't
  join a zone, and LAN hosts see the box's address instead of the tailnet client's.

### Journal access

`journalAccess: {"reasons": ["…"]}` in the manifest, with the same rules for its reasons as `systemAccess`, lets a
rootless add-on read the host's journal: every log on the box, so a log shipper (Vector) can forward it (owner,
2026-12-05, #447). It grants read access to the journal and nothing else of the host. An add-on with system access may
not declare it. The whole journal includes every other add-on's container output, which Andaru does not scrub of
secrets (#499): only its own programs' logs and the lines an add-on's script logs are scrubbed.

The firewall log is a journal namespace of its own, `firewall` (#674). Its folder is inside the one the add-on sees,
but a reader of the journal leaves it out unless it asks for the namespace (Vector: `journal_namespace`). `journalctl
--follow` never sees a namespace's folder that is made after it started, so the add-on's service starts the namespace's
journald, which makes the folder, first.

- **UI:** the install dialog and the add-on's details page show **Reads every log on this firewall** with the reasons,
  and say it includes other add-ons' output, which Andaru does not clear of secrets. A reviewed update that newly
  declares it asks the administrator to confirm, as one that newly runs with system access does, and says the same.
- **Mounts:** `/var/log/journal`, `/run/log/journal` and `/etc/machine-id`, read-only and never relabelled (no `:z`
  or `:Z`): journald, and every other reader, keep their labels. A reader needs the machine ID to find the box's own
  journal.
- **Group:** journal files are `root:systemd-journal 0640`. The service runs with `SupplementaryGroups=systemd-journal`,
  so the add-on's user holds the group only while its service runs, and Podman's `--group-add=keep-groups` has crun
  keep it for the container. Inside, the group is unmapped and shows as `nogroup`; the kernel checks the host's. The
  add-on user is not added to the group in `/etc/group`.
- **SELinux:** the container runs as `container_logreader_t` (`--security-opt=label=type:container_logreader_t`), a
  type container-selinux has shipped since 2018 for this: `container_t`'s rules plus reading log files (`logfile`,
  which holds `/var/log/journal`'s `var_log_t`) and the audit log file. It keeps the container's MCS categories and
  confinement. `label=disable` would drop confinement altogether, and relabelling would change the host's files. The
  type falls short in three ways, which `andaru.cil` fills for it alone:
  - `watch` on `var_log_t` directories: `journalctl --follow` (Vector's `journald` source) learns of new entries only
    through inotify, and sd-journal ignores a failed watch, so without it the reader prints the backlog and then
    nothing;
  - reading `syslogd_var_run_t`, the volatile journal's type in `/run/log/journal`;
  - connecting to the add-on bus, as `container_t` does.

  Every domain reads `machineid_t`, `/etc/machine-id`'s type, already.
- **What it reads:** the audit log file is not mounted, but the audit records journald collects are in the journal,
  and so is every add-on's output (`--log-driver=passthrough`), which Andaru does not scrub: only its own programs'
  output is scrubbed at the source. "Every log on this box" means all of it.
- **Lab (2026-12-05, Debian 13, no SELinux):** Podman 5.4 with crun 1.31, as a system unit with `User=` like an add-on's:
  without the group, or with it but without `keep-groups`, `journalctl` opened no journal file ("insufficient
  permissions"); with both, `journalctl` read the box's journal and Vector 0.51's `journald` source forwarded it.
  Without the machine ID, `journalctl` found no journal unless given `--directory`. Writing to the journal failed
  (read-only file system). `andaru.cil` loads (`semodule -i`) into Fedora 43's `selinux-policy-targeted` 43.10 with
  `container-selinux` 2.251, and `sesearch` shows `container_logreader_t` reading and mapping `var_log_t` and
  `syslogd_var_run_t` files, watching `var_log_t` directories, reading `machineid_t` and connecting to
  `unconfined_service_t`; `matchpathcon` gives `var_log_t` for `/var/log/journal`, `syslogd_var_run_t` for
  `/run/log/journal` and `machineid_t` for `/etc/machine-id`. **Not verified:** the add-on on Fedora CoreOS with SELinux enforcing, which the lab
  qualification checks.

## Reloads

`settingsActivation` takes `reload` beside `recreate`. With `reload`, a change to the add-on's settings reaches it while it
runs. What a reload does is the add-on's `reload(ctx)` handler ([add-on scripts](2026-11-30-addon-scripts-design.md),
"Events and reloads"): it returns actions, such as a command on the add-on's admin socket, and Andaru carries them out. The
manifest declares no reload command, and nothing is run in the container.

- **The reload** runs the handler on the new generation's context and carries out its actions. The service has no
  `ExecReload=`: Andaru reloads, not systemd. An add-on that is not running is left for the apply to start. A reload
  fails when the handler or one of its actions fails.
- **On apply,** Andaru compares the add-on's files in the new generation with those it last started or reloaded it on.
  - If only the settings files differ, with the context they were rendered from (the scripts' bundle), it writes them
    and reloads the add-on. The settings sit in a directory mount, so the running container sees them. A changed file
    keeps the settings directory's owner and SELinux label, which Podman gave the container's user (`:U`, `:Z`), so
    that user can read it.
  - Anything else restarts the service: the ports (the socket units), the image, the environment, grants or capabilities.
  - An add-on that is not running, such as one stopped by hand, is started, as after any other change. Safe mode and the
    boot hold keep add-ons off, so a change while they hold, or one they begin to hold during, restarts the add-on once
    they release it.
  - **A port change** stops the service, which stops its old socket units with it (`PartOf=`), before `daemon-reload` loads
    the new ones; the new files may already be in place, as systemd reads them only then. Starting the service then
    starts the socket units first (`Requires=` and `After=`), so the container never starts on old sockets. Rollback runs
    the same steps with the previous units. In the lab (slice 2), a `daemon-reload` while the socket unit ran kept the old
    port open although its file named a new one. Every changed add-on that does not reload stops before the reload.
- **A failed reload** fails the apply. The apply's rollback restores the previous settings files and reloads again, so the
  add-on stays on its last good settings. A failed second reload restarts the add-on on the previous generation. So
  does any failed reload while a rollback restores the previous files, such as after an apply whose reload succeeded
  but whose verification failed.
  - **Interruption:** the add-on is marked as due a reload when its new settings files are written, since it may read
    them before the reload (a crash restarts it). The mark stays until a reload succeeds. If Andaru stops before then,
    the next rollback reloads it, or restarts it if that fails. A mark from files that are neither those replaced nor
    those coming, as after a fallback to another generation, restarts the add-on.
- **Certificate renewals** arrive on the bus, and the add-on's event handler acts on them: HAProxy's reloads
  ([add-on scripts](2026-11-30-addon-scripts-design.md), "HAProxy").

## HAProxy

- **Runtime:** rootless, `settingsActivation: reload`, ports declared by the administrator. It has no `systemAccess`, no
  capabilities and no `NET_BIND_SERVICE`.
- **Ports:** the manifest declares none of its own and sets `userDefined: true`. The settings page lists the add-on's ports
  next to the frontends.
- **Binds:** a frontend's `binds` becomes a list of the add-on's ports by name, in place of an address and port typed in.
  Each bind is a row with `port`, the port's name, and its `custom` options. A `reference` names only rows of a settings
  list, and the ports are not one, so `port` is a string with the port name's pattern; render refuses a name that is
  not one of `ctx.ports`, at the bind's `port`. It writes
  `bind fd@<n>`, or `quic+fd@<n>` for a UDP port, from the port's descriptors (`ctx.ports[].fd`, as
  `ANDARU_PORT_<NAME>`). A UDP port serves HTTP/3, on an `https` frontend only.
- **QUIC:** the default configuration sets `tune.quic.socket-owner listener`, since an unprivileged HAProxy shares the
  inherited UDP socket. HTTP/3 has a short gap on each reload. TCP has none.
- **Reload:** the add-on's `reload` handler returns `socket("master", "reload")` and checks the master's answer
  ([add-on scripts](2026-11-30-addon-scripts-design.md), "HAProxy"). The master holds the inherited sockets, so it can
  check and load the new configuration. On failure it keeps the old workers running, and the handler fails with HAProxy's
  message. A separate `haproxy -c` cannot check this configuration, because the `fd@` sockets exist only in the master
  ([haproxy#3565](https://github.com/haproxy/haproxy/issues/3565)).
- **Image:** the official `haproxy:3.2`, unmodified. Scripts render its configuration and handle its reloads, in place
  of an image of our own ([add-on scripts](2026-11-30-addon-scripts-design.md)).

## Lab qualification

On a nightly, before the HAProxy add-on is published:

- the units after a reboot, with the boot hold and safe mode;
- a port on an interface (`BindToDevice=`) across a DHCP address change and a delegated-prefix change, on a PPPoE link that
  comes up after the add-on, and a virtual IP with `FreeBind=yes`;
- the descriptor order with an address unit and two interface units;
- a port on a virtual address, by ID, moving with the virtual address's address;
- two add-ons on the same TCP port and place: the apply fails, naming the socket unit and `Address already in use`; on
  the same UDP port and place: saving refuses it;
- a range of 256 ports in one socket unit;
- each `skuid` rule: refused to the box's own addresses, allowed off the box; anything new sent through an inherited TCP
  or UDP port to the box, refused, a spoofed source address (`IP_PKTINFO`) included, while a client on the box still gets
  its replies;
- a settings reload with open connections, a failed reload (the master CLI must report it), and a port change that restarts;
- load: requests per second and CPU, over HTTPS (TCP) and HTTP/3, against the rootful bind-then-drop configuration from the
  spike;
- Tailscale with system access, unchanged.
- an add-on with `journalAccess` following the journal (`journalctl --follow` sees new entries), with no AVC denial,
  and refused a write.

The results go into `docs/research/rootless-addons-lab-qualification.md`.

## Slices

1. **Rootless runtime** (andaru): users and subordinate IDs, the two units, the generation, boot, safe-mode and
   garbage-collection wiring, image staging per user, the `skuid` rules, and `systemAccess` with its UI mark. Tailscale
   declares `systemAccess` in the same change (addons).
2. **Ports** (andaru): manifest and administrator ports, conflict checks, the descriptor map, and the ports editor in the
   add-on page.
3. **Reloads** (andaru): `settingsActivation: reload`, the reload-or-restart split, and failure handling. The reload
   itself is the scripts' `reload(ctx)`, which their first slice delivers.
4. **HAProxy** (addons): port references in binds, `fd@` binds, the master-CLI reload, then the manifest (the earlier 3b).
5. **Lab** as above.

## Security

- **Privilege:** root binds only the declared ports on the declared addresses, and then holds no part of the add-on's
  work. The add-on runs as an unprivileged user, with no capabilities, `no-new-privileges` and SELinux `container_t`.
- **Reach:** the `skuid` rules keep an add-on away from the box's own services unless its manifest says otherwise. Inbound
  reach is the administrator's firewall rules, as for anything else on the box.
- **System access** is marked before install, explained on the add-on's details page, and limited to add-ons from the signed catalog, as
  `network-interface` is today.
- **Podman support:** running Podman from a system unit with `User=` is not a configuration Podman promises to keep. Andaru
  ships a fixed Podman with its image, and the lab qualification pins the behaviour. If Podman breaks it, the spike's
  fallback is a user manager per add-on holding `CAP_NET_BIND_SERVICE`.

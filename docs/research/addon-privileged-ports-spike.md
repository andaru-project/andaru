# Add-ons: rootless containers on privileged ports without pasta

## Conclusion

**A root-owned systemd `.socket` unit can bind 80/TCP, 443/TCP and 443/UDP and hand them to a rootless HAProxy container. HAProxy serves HTTP/1.1, HTTP/2 and HTTP/3 on those sockets with the real client address, and no pasta on the inbound path.** The receiving unit is a plain system service with `User=`. It runs `podman run` with `Delegate=yes`, `--cgroup-manager=cgroupfs` and `--cgroups=split`, and a `RuntimeDirectory=` as the user's runtime directory. Every process, conmon and the container included, stays in that unit's cgroup. The user needs no lingering and no user manager. The unmodified `docker.io/library/haproxy:3.2` image takes the sockets with `bind fd@3`, `bind fd@4` and `bind quic+fd@5`. A reload (`SIGUSR2` to the master, as `ExecReload=`) keeps all three listeners. SELinux stayed enforcing and logged no denials.

A second method also works: a `user@<uid>.service` drop-in with `AmbientCapabilities=CAP_NET_BIND_SERVICE` lets that user's manager bind low ports for its own `.socket` units. Without the drop-in, the manager is refused (`Permission denied`), as expected.

Recommendation: render each rootless add-on as a root `.socket` unit plus a system service with `User=`, as above. Use `Network=host` when the add-on needs fast outbound connections, such as HAProxy to its backends. Use a pasta network without published ports when the add-on should be isolated: inbound traffic still comes through the inherited sockets, and only outbound traffic passes through pasta. Podman does not support `User=` in Quadlet units, so Andaru would render these units itself rather than through Quadlet; see [Recommendation](#recommendation-for-andaru).

## What worked

All rows ran on the Andaru lab box with the unmodified `docker.io/library/haproxy:3.2` image (HAProxy 3.2.27). Requests came from the LAN client 192.168.1.100 to 192.168.1.1. "Source" is the address HAProxy logged and returned through `%[src]`.

| Case | 80 | 443/TCP | 443/UDP (HTTP/3) | Source | Outbound to backend | Reload keeps listeners | AVCs | Host UIDs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| a1. User manager, user `.socket`, no drop-in | Refused: `Permission denied` | Refused | Refused | n/a | n/a | n/a | None | n/a |
| a2. User manager with `AmbientCapabilities=CAP_NET_BIND_SERVICE`, user Quadlet, `Network=host` | Yes | Yes | Yes, through an nftables redirect to 8443 (see below) | 192.168.1.100 | Yes | Yes | None | conmon 1001, HAProxy 589922 |
| b1. Root `.socket`, system service `User=`, plain `podman run`, `Network=host` | Yes | Yes | Yes, redirect to 8443 | 192.168.1.100 | Yes | Yes | None | conmon 1001, HAProxy 589922 |
| b2. As b1, plus `Delegate=yes`, `cgroupfs`, `--cgroups=split` | Yes | Yes | Yes, redirect to 8443 | 192.168.1.100 | Yes | Yes | None | Same |
| b3. As b2, no lingering, `RuntimeDirectory=`, `ExecReload=` | Yes | Yes | Yes, redirect to 8443 | 192.168.1.100 | Yes | Yes (`systemctl reload`) | None | Same |
| b3 with an inherited UDP socket, `quic+fd@5` | Yes | Yes | **Yes, inherited** | 192.168.1.100 | Yes | Yes | None | Same |
| c1. As b3, `--network=none` | Yes | Yes | Not tested | 192.168.1.100 | **No** (503, `SC--`) | Yes | None | Same |
| c2. As b3, `--network=pasta`, no published ports | Yes | Yes | Yes with `quic+fd@5` | 192.168.1.100 | Yes, through pasta; backend saw 192.168.1.1 | Yes | None | Same |
| d. Rootful, `Network=host`, HAProxy `user`/`group`, only `NET_BIND_SERVICE`, `SETUID`, `SETGID` | Yes | Yes | Yes | 192.168.1.100 | Yes | Yes; HTTP/3 failed once just after the reload, then worked | None | Master 0, worker 99 |

Notes on the table:

- The HAProxy 3.2 user is UID 99 in the image. In the rootless cases the test user's subordinate range started at 589824, so HAProxy ran as host UID 589922. conmon and podman ran as the test user, UID 1001.
- In b1 Podman moved itself and the container out of the system unit into the user manager's cgroup (`/user.slice/user-1001.slice/user@1001.service/user.slice/podman-10022.scope`). The system unit then no longer tracks the container. b2 and b3 fix this.
- The rows marked "redirect to 8443" ran before the `quic+fd@` test. HAProxy rejects `fd@5` on a UDP socket. The research then found `quic+fd@`, which worked (row "b3 with an inherited UDP socket").

## Environment

- Proxmox VM 130, Andaru nightly `45.20261118.2.1` on Fedora CoreOS, SELinux enforcing.
- Podman 6.2.0 with the netavark backend and pasta `0^20261002.gcba3570`, systemd 262, `net.ipv4.ip_unprivileged_port_start = 1024`.
- The LAN client was VM 131 at 192.168.1.100. The client's own curl has no HTTP/3, so HTTP/3 requests used the static curl 8.17.0 build from [stunnel/static-curl](https://github.com/stunnel/static-curl/releases/tag/8.17.0).
- The backend was a Python `http.server` on the client at 192.168.1.100:18080 that returned `backend-ok`.
- The LAN zone of Andaru's firewall accepts all traffic on `ens19`, so the test needed no firewall change.

Everything the test created was removed afterwards: the test user and its subordinate IDs, its storage, the units and drop-ins, `/srv/hatest`, the image, the temporary nftables tables, and the client's files. A rootful `podman run` without `--network` created a `table inet netavark`, which was deleted as well. Andaru's configuration was not touched, and the existing Tailscale add-on kept running.

## Method

### HAProxy configuration

One configuration served every case. The bind addresses come from environment variables, so each case sets only `B80`, `B443` and `BQUIC`:

```haproxy
global
    log stdout format raw local0
    stats socket /tmp/admin.sock mode 600 level admin

defaults
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend fe
    bind "${B80}"
    bind "${B443}" ssl crt /srv/cert.pem alpn h2,http/1.1
    bind "${BQUIC}" ssl crt /srv/cert.pem alpn h3
    http-response set-header alt-svc "h3=\":443\"; ma=60"
    http-request return status 200 content-type text/plain lf-string "src=%[src] worker=%pid ver=%[req.ver]\n" unless { path_beg /be }
    use_backend be

backend be
    http-request set-path /be
    server s1 192.168.1.100:18080
```

`/srv` was `/srv/hatest` on the host, labelled `container_file_t` and mounted read-only. It held the configuration and a self-signed P-256 certificate for `IP:192.168.1.1`. Case d added `user haproxy` and `group haproxy` to `global`.

Each probe from the client ran:

```sh
C=/tmp/sc/curl
$C -s  -m5 http://192.168.1.1/          # src, worker and HTTP version
$C -s  -m5 http://192.168.1.1/be        # outbound to the backend
$C -sk -m5 https://192.168.1.1/         # TLS, HTTP/2
$C -sk -m5 https://192.168.1.1/be
$C -sk -m5 --http3-only https://192.168.1.1/
```

A reload was `SIGUSR2` to the master (`podman kill --signal USR2 <name>`, or `systemctl reload` in b3), followed by the same probe. The worker number in the reply changed from 3 to 6, and `ss -lntup` showed the same sockets still held by HAProxy.

### Case a: user manager and user Quadlet

The test user was created with `useradd -m -s /sbin/nologin hatest` (UID 1001, subordinate IDs 589824–655359) and `loginctl enable-linger hatest`.

`~hatest/.config/containers/systemd/ha.container`:

```ini
[Container]
Image=docker.io/library/haproxy:3.2
Network=host
Volume=/srv/hatest:/srv:ro
Exec=haproxy -f /srv/haproxy.cfg
Environment=B80=fd@3 B443=fd@4 BQUIC=fd@5
DropCapability=ALL
NoNewPrivileges=true

[Service]
Restart=no
```

`~hatest/.config/systemd/user/ha.socket`:

```ini
[Socket]
ListenStream=192.168.1.1:80
ListenStream=192.168.1.1:443
ListenDatagram=192.168.1.1:443

[Install]
WantedBy=sockets.target
```

`systemctl --user -M hatest@ start ha.socket` failed:

```text
ha.socket: Failed to create listening socket (192.168.1.1:80): Permission denied
```

The drop-in `/etc/systemd/system/user@1001.service.d/50-netbind.conf`:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

After `systemctl daemon-reload` and `systemctl restart user@1001.service`, the manager's capability sets changed from `CapEff: 0000000800000000` (only `CAP_WAKE_ALARM`) to `0000000800000400`, with `CapAmb: 0`. The socket unit then started and the manager held 80 and 443. A transient user service (`systemd-run --user`) still had `CapEff: 0000000000000000`: the manager keeps the capability for itself and does not pass it to services. This matches systemd's [user manager clearing the ambient set](https://github.com/systemd/systemd/pull/23988).

HAProxy then refused the UDP descriptor:

```text
[ALERT]    (3) : config : parsing [/srv/haproxy.cfg:16] : 'bind' : socket on file descriptor '5' is of the wrong type.
```

`quic4@fd@5` is not valid syntax either (`missing port specification`). For the rest of case a and for b1–b3, the socket unit held only the two TCP sockets. HAProxy bound QUIC itself on `quic4@192.168.1.1:8443`, and a temporary nftables table redirected UDP 443 to it:

```nft
table inet hatest {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 192.168.1.1 udp dport 443 redirect to :8443
  }
}
```

HTTP/3 then worked, and HAProxy logged the client's own address for it. The redirect rewrites only the destination, so the source address stays.

### Case b: root socket unit, system service with `User=`

b1 used a socket unit and a service that runs Podman as the test user:

`/etc/systemd/system/hab.socket`:

```ini
[Socket]
ListenStream=192.168.1.1:80
ListenStream=192.168.1.1:443
```

`/etc/systemd/system/hab.service` (b1):

```ini
[Unit]
Requires=hab.socket
After=hab.socket

[Service]
User=hatest
Group=hatest
WorkingDirectory=/
Environment=XDG_RUNTIME_DIR=/run/user/1001
ExecStart=/usr/bin/podman run --rm --name hab --replace --network=host -v /srv/hatest:/srv:ro -e B80=fd@3 -e B443=fd@4 -e BQUIC=quic4@192.168.1.1:8443 --cap-drop=all --security-opt=no-new-privileges docker.io/library/haproxy:3.2 haproxy -f /srv/haproxy.cfg
```

It served correctly, but `/proc/<pid>/cgroup` placed Podman, conmon and HAProxy under `user@1001.service`, outside `/system.slice/hab.service`. Podman reached the user manager over D-Bus and created its own scopes there.

b2 added `Delegate=yes` and changed the command to `podman --cgroup-manager=cgroupfs run --cgroups=split ...`. `systemd-cgls -u hab.service` then showed everything inside the unit:

```text
Unit hab.service (/system.slice/hab.service):
├─libpod-payload-c9eea2ce…
│ ├─10306 haproxy -W -db -f /srv/haproxy.cfg
│ └─10309 haproxy -W -db -f /srv/haproxy.cfg
└─runtime
  ├─10294 /usr/bin/podman --cgroup-manager=cgroupfs run --rm --name hab …
  └─10304 /usr/bin/conmon --api-version 1 -c c9eea2ce…
```

b3 dropped lingering (`loginctl disable-linger hatest`, so `/run/user/1001` and `user@1001.service` were gone). The final units:

`/etc/systemd/system/hab.socket`:

```ini
[Socket]
ListenStream=192.168.1.1:80
ListenStream=192.168.1.1:443
ListenDatagram=192.168.1.1:443
```

`/etc/systemd/system/hab.service`:

```ini
[Unit]
Requires=hab.socket
After=hab.socket

[Service]
User=hatest
Group=hatest
WorkingDirectory=/
Delegate=yes
RuntimeDirectory=hatest
Environment=XDG_RUNTIME_DIR=/run/hatest
ExecStart=/usr/bin/podman --cgroup-manager=cgroupfs run --rm --name hab --replace --cgroups=split --network=host -v /srv/hatest:/srv:ro -e B80=fd@3 -e B443=fd@4 -e BQUIC=quic+fd@5 --cap-drop=all --security-opt=no-new-privileges docker.io/library/haproxy:3.2 haproxy -f /srv/haproxy.cfg
ExecReload=/usr/bin/podman --cgroup-manager=cgroupfs kill --signal USR2 hab
```

The cgroup tree also held Podman's pause process (`catatonit -P`). After `systemctl stop`, no process of UID 1001 or 589922 was left and `/run/hatest` was gone.

Problems met on the way:

- Podman records its run root in its database. Storage first used with `XDG_RUNTIME_DIR=/run/user/1001` kept using that path even with `XDG_RUNTIME_DIR=/run/hatest` (`Overriding run root "/run/hatest/containers" with "/run/user/1001/containers" from database`), and every start failed. Andaru should give each add-on user one fixed runtime directory from the start. In the lab the user's storage was deleted and the image pulled again.
- Because `RuntimeDirectory=` is removed on stop, Podman runs `system refresh` on each start and logged one harmless `Refreshing container …: file exists` error for a container from an earlier run.
- `systemctl stop` left the unit `failed`, because `podman run` exits with 143 on `SIGTERM`. Andaru should add `SuccessExitStatus=143` (not tested).
- `ExecReload=` must only send the signal. systemd does not pass the sockets to `ExecReload=`, so `haproxy -c` there fails ([haproxy#3565](https://github.com/haproxy/haproxy/issues/3565)).

With `quic+fd@5`, HAProxy logged `Permission error on QUIC socket binding for proxy fe. Consider using setcap cap_net_bind_service (Linux only) or running as root.` By default HAProxy opens one socket per QUIC connection, bound to the listener's address and port; as an unprivileged process it cannot bind 443, so it falls back to the inherited listener socket. HTTP/3 kept working across three probes after the reload.

### Case c: isolated networks

Only `--network=` changed in the b3 service, and QUIC was moved to `quic4@127.0.0.1:18443` inside the container for c1.

- **c1, `--network=none`:** HTTP and HTTPS worked through the inherited sockets with the real source address. The backend request failed with 503 and termination state `SC--`: the container has no route out. Backends would have to be reached over Unix sockets mounted into the container, with something on the host relaying them.
- **c2, `--network=pasta` without `-p`:** inbound traffic came through the inherited sockets. HAProxy logged 192.168.1.100, and pasta was in the unit's cgroup only to carry outbound traffic. The backend logged 192.168.1.1, because pasta makes outbound connections from the host's own sockets. HTTP/3 then worked with `quic+fd@5` too, with and without `quic-socket listener` on the bind line.

### Case d: rootful, HAProxy binds and drops privileges

```sh
podman run -d --name had --network=host --user=root \
  --cap-drop=all --cap-add=NET_BIND_SERVICE,SETUID,SETGID \
  --security-opt=no-new-privileges -v /srv/hatest:/srv:ro \
  -e B80=192.168.1.1:80 -e B443=192.168.1.1:443 -e BQUIC=quic4@192.168.1.1:443 \
  docker.io/library/haproxy:3.2 haproxy -f /srv/haproxy-d.cfg
```

The master stayed root with `CapEff: 00000000000004c0` (`NET_BIND_SERVICE`, `SETUID`, `SETGID`), and the worker ran as UID 99 with no capabilities. The worker logged the same QUIC `Permission error` as in b3 and used the listener socket. After a reload the old worker stayed alive for more than 80 seconds, finishing its QUIC connection, and the first HTTP/3 request after the reload was refused. The next four requests reached the new worker. This is the cost HAProxy's manual gives for listener-owned QUIC sockets (see Sources, HAProxy).

## Sources

Podman:

- [Socket activation tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/socket_activation.md): supported for rootless containers since Podman 3.4.0; the socket "will be first inherited by conmon and then by the OCI runtime and finally by the container"; traffic on it "does not pass through pasta so it has the same performance characteristics as the normal network on the host"; `Network=none` "has no effect on activated sockets".
- [Performance tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/performance.md): pasta is the only rootless network driver since Podman 6.0.0.
- [podman-systemd.unit(5)](https://github.com/containers/podman/blob/main/docs/source/markdown/podman-systemd.unit.5.md): "Quadlet units do not support running as a non-root user by defining the User, Group, or DynamicUser systemd options."
- [Discussion #20573](https://github.com/containers/podman/discussions/20573): maintainers on `User=` in system units. Without a user session there are no runtime directories and no systemd cgroups, and no official support is planned.
- [`--network` options](https://github.com/containers/podman/blob/main/docs/source/markdown/options/network.md): pasta port forwarding keeps the source address; the experimental `rootless_port_forwarder="pasta"` for custom networks.
- [Red Hat: socket activation with Podman](https://www.redhat.com/en/blog/socket-activation-podman): needs container-selinux 2.183.0 or newer.

Erik Sjölund's Podman networking notes:

- [podman-networking-docs](https://github.com/eriksjolund/podman-networking-docs): table of source-address, speed and lowest-port properties per method; socket activation "can be combined with the other methods"; outbound: `none` has none, only `host` runs at host speed; changing `ip_unprivileged_port_start` "impacts all users".
- [podman-nginx-socket-activation, example 3](https://github.com/eriksjolund/podman-nginx-socket-activation/blob/main/examples/example3/README.md): root socket unit and a system service with `User=`, `Delegate=yes`, `--cgroups=split`, marked as of unknown reliability. Example 5 reaches backends over Unix sockets with `Network=none`.

systemd:

- [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html): capability settings in user units imply `PrivateUsers=`, so they cannot bind host ports.
- [PR #23988](https://github.com/systemd/systemd/pull/23988) and [systemd-devel, July 2022](https://lists.freedesktop.org/archives/systemd-devel/2022-July/048070.html): the user manager clears its ambient set so services do not inherit capabilities given to `user@.service`; the manager keeps its own permitted and effective sets.
- [sd_listen_fds(3)](https://www.freedesktop.org/software/systemd/man/latest/sd_listen_fds.html) and [systemd.socket(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html): descriptors of one socket unit arrive in configuration order; across socket units the order is undefined.
- [systemd-socket-proxyd(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-socket-proxyd.html): stream sockets only, and a new connection per client, so no QUIC and no client address. Not an option here.

HAProxy:

- [Configuration manual 3.2, section 2.9](https://raw.githubusercontent.com/haproxy/haproxy/v3.2.0/doc/configuration.txt): `fd@<n>` is "a file descriptor <n> inherited from the parent. The fd must be bound and may or may not already be listening"; `sockpair@` carries accepted connections, not listeners; `tune.quic.socket-owner`: per-connection sockets are "the only way to ensure soft-stop is conducted properly without data loss for QUIC connections".
- [haproxy#3341](https://github.com/haproxy/haproxy/issues/3341) and [haproxy#766](https://github.com/haproxy/haproxy/issues/766): HAProxy does not read `LISTEN_FDS` or descriptor names; a maintainer has an unmerged patch for an `sd@NAME` syntax.
- [haproxy#3565](https://github.com/haproxy/haproxy/issues/3565): `haproxy -c` in `ExecReload=` fails with socket-activated descriptors.

Kernel and privileged ports:

- [ip-sysctl](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html): `ip_unprivileged_port_start` is per network namespace. The host's value applies to anything binding in the host namespace, for every user.
- [af_inet.c](https://github.com/torvalds/linux/blob/master/net/ipv4/af_inet.c): the bind check is `ns_capable(net->user_ns, CAP_NET_BIND_SERVICE)`, so a capability inside a rootless container's user namespace does not count in the host namespace.
- [Podman discussion #27150](https://github.com/podman-container-tools/podman/discussions/27150): `setcap` on pasta or rootlessport does not help, because Podman starts them in the container's user namespace.
- [nftables NAT](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)): `redirect` is a destination NAT to the local machine, valid in prerouting and output chains. Connections from the box itself would need an output rule as well.

pasta, for the trade-off:

- [passt.top](https://passt.top/passt/about/): a bypass path for local connections using `splice(2)` and `recvmmsg(2)`/`sendmmsg(2)`; "4 to 50 times IPv4 TCP throughput" of similar tools; multithreading still planned, so it is one thread per container.
- [Quarkus: the hidden cost of rootless container networking](https://quarkus.io/blog/hidden-cost-rootless-container-networking/): "pasta caps at ~18K TPS… With --network=host, throughput jumps from 18K to 53K TPS", measured from host to container.
- Bugs, all closed: [a transfer regression](https://github.com/podman-container-tools/podman/issues/28219) (2m32s against 17s with host networking, fixed in passt 2026_06_11); UDP: [an assertion crash](https://github.com/podman-container-tools/podman/issues/26073), [large UDP/IPv4 transfers](https://github.com/podman-container-tools/podman/issues/24147), [multicast](https://github.com/podman-container-tools/podman/issues/24871); IPv6: [ports not mapped](https://github.com/podman-container-tools/podman/issues/23403), [no start with IPv6 disabled](https://github.com/podman-container-tools/podman/issues/28834).
- The earlier [pasta dual-stack spike](pasta-dualstack-spike.md) and [client IP spike](container-client-ip-spike.md) found that pasta keeps client addresses for TCP and UDP on both IP versions. The case against pasta on the inbound path is speed (one thread per container) and the extra moving part, not lost addresses.

## Recommendation for Andaru

1. **Bind as root, run as the add-on's user.** For each port in the manifest, plus ports and ranges the user adds, `andaru realize` renders `ListenStream=` and `ListenDatagram=` lines into one root `.socket` unit per add-on. One unit keeps the descriptor order fixed: 3, 4, 5 and so on, in the order the lines appear. Specific box addresses are one line each. Untested here: `[::]:443` with `BindIPv6Only=both` for all addresses, and `FreeBind=yes` for virtual IPs that may not be up yet.
2. **Run the container from a system service with `User=`**, as in b3: `Delegate=yes`, `RuntimeDirectory=`, `XDG_RUNTIME_DIR` set to it, and `podman --cgroup-manager=cgroupfs run --cgroups=split`. No lingering and no user managers are needed. Podman does not support `User=` in Quadlet, so Andaru renders this service itself, keeping the hardening it renders today (`--cap-drop=all`, `no-new-privileges`). Pin the behaviour with a lab test: Podman does not promise to keep this working, but Andaru ships a fixed Podman with the image.
3. **Pass descriptor numbers to the add-on in the environment.** HAProxy cannot read `LISTEN_FDNAMES`, so the add-on's configuration needs the numbers, as `bind "${B80}"` did here. The add-on manifest could name each port, and Andaru would set one variable per port with its `fd@N` (or `quic+fd@N`) value.
4. **Choose the network by what the add-on needs:**
   - `Network=host` gives native-speed inbound and outbound traffic. HAProxy needs this to reach backends anywhere. The container can then also bind any unprivileged port on every box address, which the add-on's firewall rules must take into account.
   - `--network=pasta` without published ports keeps the add-on in its own namespace. Inbound traffic comes through the inherited sockets, at native speed and with the client's address. Only outbound traffic goes through pasta.
   - `Network=none` is for add-ons that make no outbound connections.
5. **QUIC:** use `quic+fd@N` with the inherited UDP socket and set `tune.quic.socket-owner listener` in the HAProxy add-on's default configuration, so the fallback is explicit rather than a log warning. Expect a short HTTP/3 gap on reload, as case d showed. The alternative, per-connection QUIC sockets, needs `CAP_NET_BIND_SERVICE` in the HAProxy worker and therefore a rootful container.
6. **Keep the user-manager method (case a) as the fallback.** If Podman ever breaks `User=` services, a `user@<uid>.service` drop-in with `AmbientCapabilities=CAP_NET_BIND_SERVICE` gives the same inherited sockets through supported Quadlet paths. It costs a user manager per add-on and lingering, and that manager may bind any low port for that user's `.socket` units.
7. **"Runs with system access" add-ons** can keep today's rootful Quadlets. Case d shows a rootful container still needs only `NET_BIND_SERVICE`, `SETUID` and `SETGID` when the program drops privileges itself.

Not established here: performance under load, many listeners or port ranges in one socket unit, IPv6 listeners, virtual IPs with `FreeBind=`, behaviour after a reboot, and HAProxy's master CLI reload (`reload` command) instead of the signal.

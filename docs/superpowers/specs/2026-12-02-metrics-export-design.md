# Metrics Export Design

Status: proposed (2026-12-02).
Issue: [#364](https://github.com/andaru-project/andaru/issues/364).
Parent spec: [2026-11-18-appliance-image-design.md](2026-11-18-appliance-image-design.md).
Sibling slices: [2026-11-28-upnp-natpmp-design.md](2026-11-28-upnp-natpmp-design.md), whose service, unit and
firewall conventions this follows, and [2026-11-28-vpn-pki-acme-design.md](2026-11-28-vpn-pki-acme-design.md), whose
certificate binding it reuses.

---

## Objective

Let a Prometheus-style monitoring stack (Prometheus, vmagent, Grafana Alloy) scrape the box: its node metrics, the
resources each add-on uses, and the metrics add-ons declare in their manifests. One listener, configured once on a new
**System → Metrics** page, serves all of them behind one credential.

Key user outcomes:

1. **Settings (`metrics`):** one singleton at **System → Metrics** (`/system/metrics`): enable, node metrics on or off,
   the segments and virtual addresses to listen on, the port (9100 by default), HTTP or HTTPS with a certificate from
   System → Certificates, and how scrapers authenticate (basic auth by default, a bearer token, or none).
2. **Scrape targets:** `/metrics` (node_exporter and pfBlockerNG), `/addons/metrics` (each add-on's CPU, memory, I/O, pressure, tasks
   and network), `/addons/<slug>/metrics/<name>` (each metric an add-on declares) and `/`, an index of these paths.

Out of scope, as in the issue: log shipping, and a built-in scraper, time-series store or dashboards.

## Delivery stages

Each stage is one pull request, complete and green on its own:

1. This design.
2. node_exporter in the image, the `metrics` settings, the listener serving `/` and `/metrics` with authentication and
   TLS, and the firewall. Settings are reachable through the API and `andaru ctl`.
3. The **System → Metrics** page.
4. `/addons/<slug>/metrics/<name>` and `/addons/<slug>/metrics`: add-on metrics proxied per request, and the default
   metric in the manifest.
5. `/addons/metrics`: add-on resource metrics from cgroup v2 and systemd's IP accounting.

The page comes after the engine side so each pull request stays reviewable; the listener is usable through the API in
between.

## node_exporter

The image installs Fedora's `node-exporter` package beside the other system tools. It ships
`/usr/bin/prometheus-node-exporter`, the unit `prometheus-node-exporter.service` running as the `prometheus` user, and
its arguments in `/etc/default/prometheus-node-exporter` (`ARGS=`, read through `EnvironmentFile=`). The image disables
the unit, as it does `miniupnpd.service`.

Andaru adds a drop-in, `prometheus-node-exporter.service.d/50-andaru.conf`:

```ini
[Unit]
ConditionPathExists=/run/andaru-metrics/node-exporter.env

[Service]
EnvironmentFile=/run/andaru-metrics/node-exporter.env
```

A later `EnvironmentFile=` overrides an earlier one's `ARGS`, so the package's file stays untouched. The realizer
starts the unit when a generation carries `node-exporter.env`, restarts it when that file changed, and stops it when the
file goes, exactly as it runs `andaru-upnp.service` on `miniupnpd.conf`. Disabled, the unit is stopped and nothing
listens.

The rendered arguments are fixed:

- `--web.listen-address=127.0.0.1:9199`: loopback, on a fixed port. It is reached only through the listener, so its
  own `--web.config.file` is never used. 9199 rather than node_exporter's 9100 keeps the listener's default port free
  on every address; the listener's port may not be 9199.
- The default collectors.
- `--collector.systemd` with `--collector.systemd.unit-include='(andaru-.+|systemd-networkd|kea-dhcp[46]|unbound|strongswan)\.service'`
  and `--collector.systemd.enable-start-time-metrics`, `--collector.systemd.enable-restarts-metrics` and
  `--collector.systemd.enable-task-metrics`. `andaru-.+` covers the engine, the web interface, the listener, every
  add-on (`andaru-addon-<slug>`), OpenVPN (`andaru-openvpn-<ifname>`) and miniupnpd (`andaru-upnp`).
- `--collector.textfile.directory=/run/andaru-textfile`, a root-owned `0755` directory from `tmpfiles.d`, outside
  `/run/andaru-metrics`, which the `prometheus` user cannot enter, so
  later features can publish their own series (gateway or VPN status, as pfSense setups do with cron scripts).
  Nothing writes there yet.

## Listener

`andaru-metrics.service` runs `andaru metrics` as the static user `andaru-metrics` (from `sysusers.d`), hardened like
`andaru-web.service`. The realizer starts, restarts and stops it on `/run/andaru-metrics/listener/metrics.json` as above.

Generation files belong to root, so the unit hands the listener its files as credentials:
`LoadCredential=metrics:/run/andaru-metrics/listener` loads each file of that directory (`metrics.json`, and
`metrics.crt` and `metrics.key` for HTTPS) as root, and the listener reads them from `$CREDENTIALS_DIRECTORY`
(`metrics_metrics.json` and so on). No file needs another owner, and a listener without HTTPS has no certificate
files to miss.

The engine cannot run it: it has no IP sockets (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`), and a network-facing
parser belongs in an unprivileged process, as the web interface's does. The listener holds no secret but its own
credential's digest and its certificate's key.

### Listening

The listener binds its port on the addresses of the chosen segments' interfaces (IPv6 link-local ones left out) and on the
chosen virtual addresses, and nowhere else ([#703](https://github.com/andaru-project/andaru/issues/703)). It reads the interfaces' addresses every 5 seconds: an address that
comes (DHCP, SLAAC, a virtual address that moved to this box) is listened on, one that goes is closed, and one that is
not there stops neither the listener nor its other addresses. None of it restarts the unit.
At its start, addresses that cannot be read or a port another process holds end the listener, which fails the apply;
later, it keeps what is open, logs the fault once and tries again at each look. A boot, a rollback or
an apply that fails brings back a generation that may name a card otherwise than the kernel does now: the listener then
gets the name of now, as the filter does. The web form starts a new listener with the management segment. The
firewall, as a second barrier, opens the port only on the chosen segments' interfaces, and on the chosen virtual addresses
(`ip daddr`/`ip6 daddr`) from any interface but an uplink, as it opens UPnP's ports on its listen segments. Rendering therefore needs the packet filter: an
enabled listener without a management segment is a `MANAGEMENT_REQUIRED` error, as for UPnP and WireGuard.

Root's and Andaru's own processes reach it at those addresses (`iif lo accept`), as they reach every service on the box, and
still need the credential. Rootless add-ons do not: their output to the box's own addresses is refused but for the
ports their manifests declare.

### Transport

Without `certificate`, the listener speaks plain HTTP. With one, it speaks HTTPS only, with a PKI or ACME certificate.
It follows OpenVPN's pattern: the render places the certificate and its key in the generation as
`metrics.crt` and `metrics.key` beside `metrics.json`, and `andaru realize cert-sync` rewrites them when the certificate is
renewed and restarts the listener (`try-restart`), which loads them again as credentials. A scrape that lands during
the restart fails and the next one succeeds.

### Authentication

`auth.method` is one of:

- `basic` (the default on the page): `username` and `password`. The password is a secret in the store
  (`secretRef`/`secretWrite`, as ACME's DNS credentials and dynamic DNS's are). Andaru checks it itself: the
  administrator computes no hash.
- `bearer`: `token`, a secret, sent as `Authorization: Bearer <token>`.
- `none`: a deliberate choice on the page, never the default.

`metrics.json` is a secret file (`0600 root`) holding the SHA-256 of the password or token, never the
secret itself; the listener hashes what a request sends and compares the digests in constant time, and compares the
username the same way. A failed check answers `401` with `WWW-Authenticate: Basic realm="Andaru metrics"` (or
`Bearer`), and the same answer for a wrong username or password.

One certificate and one method are enough: Prometheus, vmagent and Grafana Alloy each support both methods, and every
scraper of one box shares its credential.

### Paths

Only `GET` and `HEAD`; anything else is `405`. Unknown paths are `404`.

| Path | Answer |
| --- | --- |
| `/` | A short plain-text index of the paths below, so a scraper can be configured by reading it: `/metrics`, and the add-on paths as a pattern. |
| `/metrics` | With node metrics on, node_exporter, proxied to `127.0.0.1:9199`; `502` when it does not answer. After it, pfBlockerNG's metrics ([design](2026-12-20-pfblockerng-design.md)). With node metrics off, pfBlockerNG's alone; `502` when they cannot be read. |
| `/addons/metrics` | The add-on resource metrics below. |
| `/addons/<slug>/metrics` | The add-on's default metric, proxied (below); `404` when it declares none. |
| `/addons/<slug>/metrics/<name>` | The add-on's declared metric `<name>`, proxied (below). |

Proxying uses `httputil.ReverseProxy`, streaming, with a 30-second response timeout. Hop-by-hop and credential headers
(`Authorization`, `Cookie`) are not forwarded.

The listener ends a request that takes more than about a minute, its answer included, and serves 128 connections on each
of its addresses at once; the next ones wait (#960). So a client that can reach it may keep scrapers waiting, but cannot
take the box's memory.

## Add-on metrics

A manifest declares metrics as `{name, title, permission, endpoint, path, format}`; the endpoint is an `internal`
(loopback) `http` or `https` endpoint and the format `prometheus`. Add-ons stay unchanged: their endpoints remain on
loopback.

**Default metric.** An add-on may name one of its metrics `/`, the reserved default, served at
`/addons/<slug>/metrics` with no name; its other metrics keep `/addons/<slug>/metrics/<name>`. Manifest validation
takes `/` beside the usual names and refuses a second `/` with its own keyed message
(`addon.manifest.metricDefaultDuplicate`); `andaru-addon-lint` runs the same validator. A reserved name, rather than a
`default` flag, needs no new field and makes a second default the duplicate-name check it already is.

The listener looks each request up as it comes; nothing maps add-ons ahead of time (no registry, cache or refresh
loop). For `GET /addons/<slug>/metrics/<name>` (or `/addons/<slug>/metrics`, name `/`), it asks the engine, which
finds add-on `<slug>` among those the live generation runs and the metric named `<name>` in its manifest as that
generation pinned it, and answers with the endpoint's scheme, port (honouring the endpoint's `portSetting`, from the
settings of that generation's saved version) and path: the add-on as it runs, not edits not yet applied. The listener then proxies the request to `127.0.0.1:<port><path>`.

- Add-on not installed or not enabled, or no declared metric with that name: `404`.
- The endpoint does not answer (connection refused, timeout, a stopped unit): `502`.
- Otherwise the add-on's response passes through.

An `https` endpoint is reached without verifying its certificate: it is the add-on's own loopback listener, whose
certificate is usually self-signed.

The engine answers on a dedicated socket, `/run/andaru-metrics/engine.sock` (`0660`, in a `0710 root:andaru-metrics`
directory, as the web interface's), which accepts only the `andaru-metrics` user and serves only these lookups,
`/addons/metrics` and pfBlockerNG's metrics.

**Exposure.** Every declared metric of an enabled add-on is exposed while the listener runs, with no per-metric
setting: the listener's credential is the one gate, so whoever holds it reads every path. The manifest's `permission`
keeps governing access inside Andaru (its web interface and API), not the listener. This answers the issue's first
two open questions; a per-metric opt-in can be added later if an add-on ever declares a metric too sensitive for the
listener's audience.

## Add-on resource metrics

Every add-on, rootless or rootful, runs as the system unit `andaru-addon-<slug>.service`, and its container sits in
that unit's cgroup (Podman's `--cgroups=split`). For `/addons/metrics`, the engine reads, for each add-on the live
generation runs, its unit's cgroup v2 files under `/sys/fs/cgroup/system.slice/andaru-addon-<slug>.service/`,
and serves them in Prometheus text format, labelled `addon="<slug>"`:

| Source | Series |
| --- | --- |
| `cpu.stat` | `andaru_addon_cpu_usage_seconds_total`, `_user_seconds_total`, `_system_seconds_total`, `andaru_addon_cpu_throttled_periods_total`, `andaru_addon_cpu_throttled_seconds_total` |
| `memory.current`, `memory.peak`, `memory.swap.current` | `andaru_addon_memory_bytes`, `andaru_addon_memory_peak_bytes`, `andaru_addon_memory_swap_bytes` |
| `memory.stat` | `andaru_addon_memory_anon_bytes`, `_file_bytes`, `_kernel_bytes` |
| `memory.events` | `andaru_addon_memory_oom_total`, `andaru_addon_memory_oom_kill_total` |
| `io.stat` | `andaru_addon_io_read_bytes_total`, `_write_bytes_total`, `_read_ops_total`, `_write_ops_total`, labelled `device="<major:minor>"` |
| `cpu.pressure`, `memory.pressure`, `io.pressure` | `andaru_addon_pressure_waiting_seconds_total` and `andaru_addon_pressure_stalled_seconds_total`, labelled `resource` |
| `pids.current`, `pids.max` | `andaru_addon_tasks`, `andaru_addon_tasks_max` (absent for `max`) |
| systemd's `IPIngressBytes`, `IPEgressBytes`, `IPIngressPackets`, `IPEgressPackets` | `andaru_addon_network_receive_bytes_total`, `_transmit_bytes_total`, `_receive_packets_total`, `_transmit_packets_total`, one series per unit, labelled `unit="<unit name>"` besides `addon` |

Add-on units get `IPAccounting=yes`; add-ons use the host network, so this is the only per-add-on network figure. It
includes loopback traffic. The socket units that open a rootless add-on's ports get it too, since systemd counts a
socket unit's traffic to that unit, never to the service it hands the sockets to. Each unit is its own series, never
summed in the engine: the units start and stop apart (a service restarts while its sockets stay open), and a sum of
counters that restart apart would drop, which `rate()` reads as a reset. A scraper sums the rates instead: `sum by
(addon) (rate(andaru_addon_network_receive_bytes_total[5m]))`. The engine reads the four properties with one `systemctl
show` for all add-on units, bounded by its own short deadline so a slow systemd costs only these series. An add-on whose
unit is not running has no cgroup and contributes only `andaru_addon_up{addon="<slug>"} 0`; a running one has `1`. A
file that cannot be read omits its series, never the whole answer.

cAdvisor and `systemd_exporter` were considered and rejected: with host networking cAdvisor's per-container network
figures are the host's, each rootless add-on has its own Podman instance and storage, and reading the host cgroup tree
from an add-on would need host mounts the add-on contract does not allow; `systemd_exporter` exports no CPU, memory
or I/O metrics and is not packaged in Fedora.

## Configuration

Additive to `schemaVersion: 4`; a singleton versioned and written like `upnp` (`replace`/`delete`).

```text
metrics: {
  enabled,              // bool: the listener runs
  nodeExporter,         // bool: node_exporter runs, and /metrics has its metrics beside pfBlockerNG's
  segments[],           // segmentIDs to listen on, 0..64, as the DNS service's
  virtualAddresses[],   // virtualAddressIDs to listen on, 0..64, as the DNS service's
  port,                 // 1..65535; the page proposes 9100
  certificate?,         // certificateID: HTTPS with it; absent: HTTP
  auth: {
    method,             // "basic" | "bearer" | "none"
    username?,          // basic: 1..64 printable characters, no ':'
    password?,          // basic: secretRef or secretWrite
    token?              // bearer: secretRef or secretWrite
  }
}
```

It is the first singleton with a secret: its view shows each secret as a `secretView`, as the collections with
secrets do, and its secrets are of a new kind, `metrics`, in the store, backups and settings sync.

### Validation (rejected at save, restore and apply)

A disabled listener renders nothing, so it keeps only its references and its own syntax, and never blocks other
saves.

- Each listen segment and virtual address exists and appears once.
- `certificate` names an existing certificate.
- `auth` carries exactly the fields of its method.
- When enabled: at least one listen segment or virtual address, each virtual address a single address the firewall
  holds (not a block, nor proxy ARP or proxy NDP), and the method's secret set. `port` is not 9199
  (node_exporter) nor a TCP port the box's own services take (`hostListeners`: SSH, DNS, the web interface's 8443,
  UPnP's 2869, the ACME responder's 8480). The listener joins `hostListeners` on every address, so an enabled
  add-on's port on it is refused as for the other services. With node_exporter on, 9199 joins them on loopback, and
  no other service may take it.
- Rendering needs the packet filter: an enabled listener without a management segment is `MANAGEMENT_REQUIRED`.
- A secret that does not resolve is `SECRET_UNRESOLVED` at render, as for PPPoE.

## Files

| File | Owner, mode | Content |
| --- | --- | --- |
| `/run/andaru-metrics/` | `root:andaru-metrics 0710` | From `tmpfiles.d`; the listener's user may reach the socket only. |
| `/run/andaru-metrics/listener/metrics.json` | `root 0600`, secret | Port, TLS on or off, auth method, username and digest, node metrics on or off. |
| `/run/andaru-metrics/node-exporter.env` | `root 0644` | `ARGS=` as above, while node metrics are on. |
| `/run/andaru-metrics/listener/metrics.crt`, `metrics.key` | `root 0644`, `root 0400` | From the generation, rewritten by cert-sync. |
| `/run/andaru-metrics/engine.sock` | `root:andaru-metrics 0660` | The engine's lookup socket. |
| `/run/andaru-textfile/` | `root 0755` | node_exporter's textfile directory. |

## APIs

| Method and path | Capability | Purpose |
| --- | --- | --- |
| `GET`, `PUT`, `DELETE /api/v1/config/metrics` | `configuration.read` / `configuration.write` | The singleton, with `If-Match: "metrics.<version>"`. |

## Page

**System → Metrics** shows, in order: an **Enable** switch; **Node metrics**; **Listen on**, the segment and virtual
address picker the other services use; **Port**; **HTTPS** with the certificate picker; **Authentication** as a
segmented control (Basic, Bearer token, None) with the username and password fields, or the token field (with
**Generate**), and a warning under None that anyone who reaches the port reads every metric. Below the form, the
scrape URLs that will answer, ready to copy. Add-on metrics are listed in a collapsed section.

## Testing

- `internal/config`: validation table tests for every rule above, secrets, change attribution.
- `internal/render`: golden `metrics.json`, `node-exporter.env` and firewall lines; `MANAGEMENT_REQUIRED`;
  unresolved secret.
- `internal/generation`: start, unchanged-content no-op, restart on change, stop on removal, for both units;
  cert-sync of the listener's certificate and its restart.
- `internal/metrics` (the listener): authentication (basic, bearer, none, wrong user, wrong password), method and path
  handling, proxying with a stub upstream (pass-through, 404, 502), the index, TLS.
- `internal/engine`: the lookup socket's peer check and answers; `/addons/metrics` from a fixture cgroup tree and a
  stub `systemctl show`.
- `web`: Vitest for the form, the auth modes and the scrape URLs.

All tests use fixed inputs: no real clock, host time zone or network.

## Decisions

- **A default add-on metric is the reserved name `/`** (the owner's direction), at `/addons/<slug>/metrics`.
- **Per-request lookup for add-on metrics** (the owner's direction): no registry or refresh loop; a stopped, failing
  or removed add-on is a `502` or `404` for its path only.
- **Every declared add-on metric is exposed** while the listener runs; the manifest's `permission` applies inside
  Andaru only.
- **One certificate and one authentication method** per listener.
- **One socket for each address**, followed by the listener itself, rather than a wildcard socket that only the firewall
  scopes: a rule that is too wide does not open it on a WAN address.
- **node_exporter on `127.0.0.1:9199`**, not its default 9100, so the listener's default port is free.

<p align="center">
  <img src="assets/andaru-icon.svg" alt="Andaru" width="160">
</p>

<h1 align="center">Andaru</h1>

<p align="center">
  <strong>A Free Software firewall and router appliance built on Fedora CoreOS, <code>nftables</code>, and native pfBlockerNG.</strong>
</p>

<p align="center">
  <a href="docs/README.md">Documentation</a> &middot;
  <a href="docs/getting-started.md">Getting Started</a> &middot;
  <a href="docs/pfblockerng.md">pfBlockerNG</a> &middot;
  <a href="docs/operations.md">Operations</a> &middot;
  <a href="https://github.com/andaru-project/andaru/releases">Releases</a>
</p>

---

Andaru is an open-source firewall and router appliance shipped as an immutable,
cosign-signed [Fedora CoreOS](https://fedoraproject.org/coreos/) operating system image
for `x86_64` and `aarch64`. It replaces mutable package-managed firewall hosts with a
single Go engine, atomic `bootc` / ostree image updates, transactional `nftables`
configuration with automatic rollback protection, and native
[pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG) integration.

> **Status:** Early public preview (prereleases<!-- TODO: set target prerelease version before launch -->).
> Every release passes an automated VM gate covering offline ISO installation, image
> updates, rollback, and factory reset with SELinux enforcing. Configuration schemas and
> API contracts remain provisional until 1.0.

## Why Andaru?

- **Immutable Linux base.** Built on Fedora CoreOS for `x86_64` and `aarch64`, signed
  with cosign, and updated atomically via `bootc` / ostree. Rolling back an OS update is
  a single reboot, and a factory reset deploys a clean stateroot instead of trying to
  scrub a live filesystem.
- **Tight pfBlockerNG integration.** pfBlockerNG's Go Core and `nftables` Outpost ship
  inside the appliance image under dedicated sandboxed users, managed through Andaru's
  own UI, API, configuration history, and backups — not as a bolt-on package.
- **Configuration management.** Every setting lives in one versioned store. Edits are
  validated and saved without touching live networking, previewed before activation, and
  applied atomically behind a confirmation rollback timer (30–600 seconds), with portable
  encrypted backups and Git-backed active/standby settings sync.
- **Containerized add-ons and event bus.** Curated, digest-pinned Podman containers
  (rootless systemd services by default, or rootful Quadlet units when `systemAccess` is
  needed) with manifest-rendered settings (zero third-party JavaScript in the web UI),
  one-boot safe mode, and an authenticated event bus where add-ons request
  publish/subscribe topics that administrators explicitly grant or revoke.
- **Modern Linux firewall stack & security.** `nftables`, `systemd-networkd`, Kea
  DHCPv4/v6, Unbound DNS, WireGuard, strongSwan IPsec, OpenVPN, SELinux enforcing,
  anti-lockout rules, typed secrets with automatic scrubbing, RBAC + OIDC SSO, and
  built-in Netplane topology.

## Event bus & add-on permissions

Andaru's subsystems, services, web UI, and containerized add-ons coordinate over an
embedded SQLite-backed event bus (JSON lines over isolated Unix sockets) with explicit,
double-sided topic permissions:

```mermaid
flowchart LR
    R["andaru realize<br>(root socket)"]:::sys
    S["System services<br>(SO_PEERCRED socket)"]:::sys
    A["Podman add-ons<br>(per-addon token + queue)"]:::addon

    subgraph E["Andaru Engine"]
        G["Publish &amp; Subscribe<br>Topic Grants"]:::gate
        B[("Event Bus<br>SQLite log + live pub/sub")]:::bus
        N["Notifications<br>(durable consumer)"]:::sys
        W["Web UI SSE<br>(session + RBAC)"]:::ui
    end

    R <--> G
    S <--> G
    A <--> G
    G <--> B
    B --> N
    B --> W

    classDef sys fill:#6ea8fe,stroke:#3d6fd9,color:#111
    classDef addon fill:#c9a0f5,stroke:#9059d1,color:#111
    classDef gate fill:#ffd27d,stroke:#c48b28,color:#111
    classDef bus fill:#7ed6a2,stroke:#3d9e6a,color:#111
    classDef ui fill:#e2e8f0,stroke:#64748b,color:#111
```

- **Separate trust boundaries:** Root tools (`andaru realize`), unprivileged services
  (verified via `SO_PEERCRED`), and containerized add-ons (per-add-on runtime token) each
  connect on their own Unix socket. Browsers never touch the bus directly; the engine
  streams allowed events over SSE.
- **Permissions at both ends:** Every publish and subscribe topic (`config/head`,
  `apply/+`, `alias/+`, `certificate/+`, `notification/<source>`) is checked against
  explicit grants. Only the notification subsystem may subscribe to `notification/#`.
- **Android-style add-on grants:** An add-on's manifest requests the topics it wants; the
  administrator grants or denies each explicitly at install or when an update asks for a
  new topic. Grants are never auto-added, revoking one disconnects and restarts the
  add-on, and every add-on must function with any grant denied.

## What's included today

- **Networking & routing:** Physical links (matched by permanent MAC), VLANs, bonds,
  bridges, PPPoE, IPv4/IPv6, DHCPv6 prefix delegation, static routes, virtual IPs (Proxy
  ARP / Proxy NDP), routed blocks, Kea DHCPv4/v6, Unbound DNS, Dynamic DNS, UPnP/NAT-PMP.
- **Firewall & NAT:** Zone-based `nftables` rules with live counters, port forwarding
  (with reflection/hairpin), outbound and 1:1 NAT, address/port aliases, dynamic alias
  feeds, traffic simulator, and live connection viewer.
- **Built-in pfBlockerNG (IP):** IPv4 and IPv6 Deny, Permit, Match, Alias, and Exempt
  lists; curated Feeds catalog, shared feeds, Custom Sources, local `file://` feeds,
  GeoIP, Reputation, Kill States, Temporary Unlocks, and sandboxed Starlark scripts and
  Update hooks.
- **VPNs & PKI:** WireGuard, IPsec (strongSwan), OpenVPN, internal CA/certificates, and
  ACME (Let's Encrypt).
- **Identity, backups & observability:** Web UI and `andaru ctl` CLI with man pages,
  local users, custom RBAC roles, API tokens, OpenID Connect SSO, audit log, portable
  encrypted backups, Git-backed settings sync (including active/standby nodes),
  Prometheus metrics, journald log spaces, rsyslog forwarding, and notifications.
- **Topology & Netplane:** Built-in topology map, VLAN flow, devices, clients, and
  diagnostics; also published as standalone `ghcr.io/andaru-project/netplane` for
  multi-vendor fleets (Andaru, OpenWrt, OPNsense, pfSense, UniFi, SNMP).

## Roadmap — what's coming next

- **pfBlockerNG DNS & full integration ([#112](https://github.com/andaru-project/andaru/issues/112)):**
  - `pfB-DNS` on port 53 (recursive via Unbound on loopback, or direct forwarding) and
    encrypted DNS to clients (DoT, DoH, DoQ).
  - DNSBL blocking, category blacklists, whitelists, and SafeSearch.
  - Per-list firewall rule logging and pfBlockerNG Prometheus metrics.
  - CrowdSec decision blocking and HAProxy SPOA integration over a Unix socket.
  - Unified traffic simulator powered by pfBlockerNG's shared evaluator.
  - Users, User Groups, and time-based DNS policies.
- **Firewall rule schedules ([#697](https://github.com/andaru-project/andaru/issues/697)):**
  Time-based firewall rules with optional termination of open connections at schedule
  boundaries, sharing the schedule engine with pfBlockerNG.
- **Automatic rollback on failed image updates ([#712](https://github.com/andaru-project/andaru/issues/712)):**
  Dedicated `andaru-var` data partition (XFS or btrfs, 32 GB minimum disk) with trial
  boots and a pre-boot state snapshot that automatically reverts both the OS image and
  state if a newly updated image fails to come up healthy.
- **Networking enhancements:** Multi-address IPv6 local DNS overrides
  ([#289](https://github.com/andaru-project/andaru/issues/289)) and CARP / additional
  virtual IP modes ([#43](https://github.com/andaru-project/andaru/issues/43)).

## Quick start

1. **Download** `andaru-<version>-x86_64.iso` (or `aarch64`), `SHA256SUMS`, and
   `SHA256SUMS.cosign.bundle` from
   [GitHub Releases](https://github.com/andaru-project/andaru/releases), along with the
   release public key [`image/cosign.pub`](image/cosign.pub):
   ```sh
   curl -fsSLO https://raw.githubusercontent.com/andaru-project/andaru/main/image/cosign.pub
   ```
2. **Verify** the signed checksum manifest and the exact ISO you are installing:
   ```sh
   cosign verify-blob \
     --key cosign.pub \
     --bundle SHA256SUMS.cosign.bundle \
     SHA256SUMS

   grep '  andaru-<version>-x86_64\.iso$' SHA256SUMS | sha256sum -c -
   ```
3. **Install offline:** Write the ISO to USB or attach it to a VM, boot, and pick the
   target disk, management interface, static IPv4 address, optional management DHCP range,
   and `admin` password. When installation finishes, press Enter to power off, remove the
   install medium, and power the machine back on.
4. **Sign in:** On first boot, Andaru deploys the embedded image, reboots once, and
   prints the management URL and TLS certificate fingerprint on the console. Open
   `https://<management-ip>:8443` and sign in as `admin`.

See **[Getting Started](docs/getting-started.md)** for the full walkthrough.

## Security & isolation

- **Signed images only:** The appliance enforces cosign signature verification for all OS
  updates (`ghcr.io/andaru-project/andaru` and its Quay mirror) and refuses unsigned
  images.
- **SELinux enforcing & least privilege:** Core services, pfBlockerNG Core, pfBlockerNG
  Outpost, and add-ons run under dedicated users and strict sandboxes.
- **Secret hygiene:** Stored secrets travel as typed values in Go and are scrubbed as a
  backstop from logs, event-bus messages, API errors, and notifications.
- **Lockout & recovery safety:** Built-in anti-lockout rules, rollback timers, optional
  trusted recovery LAN segments, one-boot safe mode (disabling add-ons), and clean
  stateroot factory resets.

## Reference & documentation

Browse the full [documentation index](docs/README.md) or jump straight to a guide:

| Topic | Guide |
| --- | --- |
| **Installation & first boot** | [Getting Started](docs/getting-started.md) |
| **Networking, firewall & VPNs** | [Networking, Firewall & VPNs](docs/networking-and-firewall.md) |
| **pfBlockerNG** | [pfBlockerNG in Andaru](docs/pfblockerng.md) · [pfBlockerNG docs](https://github.com/pfBlockerNG/pfBlockerNG) |
| **Backups & active/standby sync** | [Settings Sync](docs/settings-sync.md) |
| **Authentication & OIDC** | [Single Sign-On](docs/single-sign-on.md) |
| **Updates, recovery, resets & add-ons** | [Operations & Recovery](docs/operations.md) |
| **Standalone Netplane** | [`packaging/netplane/README.md`](packaging/netplane/README.md) |
| **Building, VM gate & dev CLI/API** | [Core Engine, Build & Release Guide](docs/dev/core-api.md) · [Install Seed](docs/dev/install-seed.md) |
| **Architecture & specs** | [Design Specifications](docs/superpowers/specs/) · [Design Research](docs/research/) |

## License

[AGPL-3.0](LICENSE).

Third-party components shipped in the appliance image retain their own licenses;
pfBlockerNG components are licensed under the Apache License 2.0
(`/usr/share/licenses/pfblockerng/LICENSE` in the image).

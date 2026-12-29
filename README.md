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

> **Status:** Early public preview (`v0.5.0-a.*` prereleases). Every release passes an
> automated VM gate covering offline ISO installation, image updates, rollback, and
> factory reset with SELinux enforcing. Configuration schemas and API contracts remain
> provisional until 1.0.

## Why Andaru?

- **Immutable appliance OS.** Built on Fedora CoreOS for `x86_64` and `aarch64`, signed
  with cosign, and updated atomically via `bootc` / ostree. Rolling back an OS update is
  a single reboot, and a factory reset deploys a clean stateroot instead of scrubbing a
  live filesystem.
- **Safe, transactional configuration.** Edits are validated and saved without touching
  live networking. You preview the diff and rendered state, apply behind a confirmation
  rollback timer (30–600 seconds), and confirm once connectivity is verified. Lose access
  and Andaru rolls back automatically.
- **Modern Linux networking.** Powered by `nftables`, `systemd-networkd`, Kea DHCPv4/v6,
  Unbound DNS, WireGuard, strongSwan IPsec, OpenVPN, PPPoE, and MiniUPnPd — driven from
  one versioned configuration store and a clean web UI.
- **Native pfBlockerNG.** pfBlockerNG's Go Core and `nftables` Outpost ship inside the
  appliance image under dedicated sandboxed users, managed through Andaru's own UI, API,
  configuration history, and backups — not as a fragile third-party package.
- **Security by architecture.** SELinux enforcing, anti-lockout rules that track your
  management and SSH ports, typed secrets with automatic log/event/notification
  scrubbing, RBAC with OpenID Connect SSO, and a full audit log.
- **Sandboxed add-ons.** Curated, digest-pinned Podman Quadlet containers with
  Android-style event-bus permission grants, one-boot safe mode, and manifest-rendered
  settings with zero third-party JavaScript in the web UI.
- **Built-in topology & fleet view.** Includes Netplane's interactive network topology,
  VLAN flow, device, and client views — also available as a standalone container for
  multi-vendor networks.

## How Andaru works

```mermaid
flowchart LR
    E["Edit &amp; Save<br>(versioned store)"]:::cfg
    P["Preview &amp; Diff<br>(rendered state)"]:::cfg
    A["Apply Generation<br>(nftables + networkd)"]:::live
    T{"Confirmed within<br>30–600 s?"}:::gate
    K["Live &amp; Kept<br>(pfBlockerNG Update)"]:::ok
    R["Auto Rollback<br>(previous generation)"]:::warn

    E --> P --> A --> T
    T -- yes --> K
    T -- no / timeout --> R

    classDef cfg fill:#6ea8fe,stroke:#3d6fd9,color:#111
    classDef live fill:#c9a0f5,stroke:#9059d1,color:#111
    classDef gate fill:#ffd27d,stroke:#c48b28,color:#111
    classDef ok fill:#7ed6a2,stroke:#3d9e6a,color:#111
    classDef warn fill:#f5989d,stroke:#c4454d,color:#111
```

1. **Validate before touching the host.** Every edit is checked against JSON Schema and
   subsystem validators (including `pfb-core --check-settings` for pfBlockerNG) and saved
   as a versioned revision. Saving never alters live interfaces or rules.
2. **Preview and apply atomically.** Applying renders an immutable generation and swaps
   networking and `nftables` atomically behind a confirmation timer.
3. **Confirm or roll back.** Confirming locks in the generation and signals pfBlockerNG
   Core to apply pending list updates. If you do not confirm in time, Andaru restores the
   previous generation automatically.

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
  Trial boots with a pre-boot `/var` state snapshot that automatically reverts both the
  OS image and state if a newly updated image fails to come up healthy.
- **Networking enhancements:** Multi-address IPv6 local DNS overrides
  ([#289](https://github.com/andaru-project/andaru/issues/289)) and CARP / additional
  virtual IP modes ([#43](https://github.com/andaru-project/andaru/issues/43)).

## Quick start

1. **Download** `andaru-<version>-x86_64.iso` (or `aarch64`), `SHA256SUMS`, and
   `SHA256SUMS.cosign.bundle` from
   [GitHub Releases](https://github.com/andaru-project/andaru/releases).
2. **Verify** the download with `cosign` using [`image/cosign.pub`](image/cosign.pub):
   ```sh
   cosign verify-blob \
     --key image/cosign.pub \
     --bundle SHA256SUMS.cosign.bundle \
     SHA256SUMS

   sha256sum -c --ignore-missing SHA256SUMS
   ```
3. **Install offline:** Write the ISO to USB or attach it to a VM, boot, and pick the
   target disk, management interface, static IPv4 address, optional management DHCP range,
   and `admin` password.
4. **Sign in:** After reboot, open `https://<management-ip>:8443` (verify the TLS
   certificate fingerprint shown on the console) and sign in as `admin`.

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

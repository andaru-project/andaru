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
for `x86_64` and `aarch64`. It pairs a single Go engine and modern web interface with
atomic OS updates, transactional `nftables` configuration with automatic rollback,
containerized add-ons, and native [pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG)
integration.

Andaru is based on Fedora CoreOS. It is not provided or supported by the
[Fedora Project](https://fedoraproject.org/).

> **Status:** Early public availability. Andaru is ready to try in labs and home
> networks, with active iteration ahead of 1.0.

## Why Andaru?

- **Immutable Linux base.** Built on Fedora CoreOS for `x86_64` and `aarch64`, signed
  with cosign, and updated atomically. An update that starts and does not run
  well is undone by itself, with the state from before it, once the box has an image that
  passed its check; rolling back by hand is a single reboot, and a factory reset deploys a
  fresh installation instead of scrubbing a live filesystem.
- **Tight pfBlockerNG integration.** pfBlockerNG ships inside the appliance image under
  dedicated sandboxed users, managed through Andaru's own UI, API, configuration history,
  and backups — not as a bolt-on package.
- **Configuration management.** Every setting lives in one versioned store. Edits are
  validated and saved without touching live networking, previewed before activation, and
  applied atomically behind a confirmation rollback timer, with portable encrypted
  backups and Git-backed active/standby settings sync.
- **Containerized add-ons and event bus.** Curated, digest-pinned Podman containers with
  manifest-rendered settings (zero third-party JavaScript in the web UI), one-boot safe
  mode, and an authenticated event bus with explicit per-topic permissions.
- **Complete Linux firewall stack.** `nftables`, `systemd-networkd`, Kea DHCPv4/v6,
  DNS with pfB-DNS and Unbound, WireGuard, strongSwan IPsec, OpenVPN, SELinux enforcing, RBAC with OpenID
  Connect SSO, and built-in Netplane network topology.

## Event bus & add-on permissions

Andaru's internal components, system services, web UI, and containerized add-ons
communicate through an embedded event bus with separate trust boundaries and explicit
publish/subscribe permissions:

```mermaid
flowchart LR
    R["Core Helpers<br>(root socket)"]:::sys
    S["System Services<br>(peer-verified socket)"]:::sys
    A["Sandboxed Add-ons<br>(per-addon token + queue)"]:::addon

    subgraph E["Andaru Engine"]
        G["Publish / Subscribe<br>Topic Grants"]:::gate
        B[("Event Bus<br>durable log + live pub/sub")]:::bus
        N["Notifications"]:::sys
        W["Web UI<br>(SSE + RBAC)"]:::ui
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

- **Isolated trust boundaries.** Core helpers, unprivileged services, and add-on
  containers each connect on their own Unix socket. Browsers never touch the bus; the
  engine streams authorized events over Server-Sent Events.
- **Permissions at both ends.** Every publish and subscribe topic is checked against
  explicit grants. Only the notification subsystem can subscribe to notifications.
- **Android-style add-on grants.** Add-on manifests declare the topics they want; you
  grant or deny each explicitly at install or when an update requests a new one. Grants
  are never added automatically, revoking one restarts the add-on, and add-ons must work
  with any grant denied.

## What's included

| Area | Highlights |
| --- | --- |
| **Networking & routing** | Physical links (matched by MAC), VLANs, bonds, bridges, PPPoE, IPv4/IPv6, DHCPv6-PD, static routes, virtual IPs (Proxy ARP/NDP), Kea DHCPv4/v6, DNS (pfBlockerNG's pfB-DNS, Unbound), DDNS, UPnP/NAT-PMP |
| **Firewall & NAT** | Zone-based `nftables` rules with live counters, port forwarding (with reflection), outbound & 1:1 NAT, static & dynamic aliases, traffic simulator, live connections |
| **Built-in pfBlockerNG** | IPv4/IPv6 groups, curated feeds catalog, Custom Lists, GeoIP, Reputation, Kill States, Temporary Unlocks, sandboxed Starlark scripts & hooks |
| **VPNs & PKI** | WireGuard, IPsec (strongSwan), OpenVPN, internal CA/certificates, ACME (Let's Encrypt) |
| **Operations & identity** | Web UI & CLI with man pages, RBAC, API tokens, OpenID Connect SSO, audit log, encrypted backups, Git active/standby sync, Prometheus metrics, journald/rsyslog, notifications |
| **Topology & Netplane** | Built-in topology map, VLAN flow, devices, and clients, covering Andaru and other vendors' devices (OpenWrt, OPNsense, pfSense, UniFi, SNMP, and more) — also shipped standalone as `ghcr.io/andaru-project/netplane` for networks without an Andaru firewall |

## Quick start

1. **Download** `andaru-<version>-x86_64.iso` (or `aarch64`), `SHA256SUMS`, and
   `SHA256SUMS.cosign.bundle` from
   [GitHub Releases](https://github.com/andaru-project/andaru/releases), along with
   [`image/cosign.pub`](image/cosign.pub):
   ```sh
   curl -fsSLO https://raw.githubusercontent.com/andaru-project/andaru/main/image/cosign.pub
   ```
2. **Verify** the signed checksum manifest and the ISO you are installing, with a
   current cosign, at least 3.1.3, or 2.6.5 of version 2 (older ones can accept a wrong key):
   ```sh
   cosign verify-blob \
     --key cosign.pub \
     --bundle SHA256SUMS.cosign.bundle \
     SHA256SUMS

   grep '  andaru-<version>-x86_64\.iso$' SHA256SUMS | sha256sum -c -
   ```
3. **Install offline:** Write the ISO to USB or attach it to a VM, boot, and follow the
   installer prompts. When it finishes, press Enter to power off, remove the install
   medium, and power back on.
4. **Sign in:** On first boot, Andaru deploys the image and prints the management URL and
   TLS certificate fingerprint on the console. Open `https://<management-ip>:8443` and
   sign in as `admin`.

See **[Getting Started](docs/getting-started.md)** for the full walkthrough.

## Security & isolation

- **Signed images only:** OS updates enforce cosign signature verification and refuse
  unsigned images.
- **SELinux enforcing & least privilege:** Core services, pfBlockerNG, and add-ons run
  under dedicated users and sandboxes.
- **Secret hygiene:** Stored secrets are typed values in Go and scrubbed as a backstop
  from logs, event-bus messages, API errors, and notifications.
- **Lockout & recovery safety:** Built-in anti-lockout rules, rollback timers, optional
  recovery LAN segments, one-boot safe mode, and clean factory resets.

Found a vulnerability? Report it in private, as the [Security Policy](SECURITY.md) says.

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

[AGPL-3.0-or-later](LICENSE), except for one file: Netplane's API description,
[`internal/netplane/api/openapi.json`](internal/netplane/api/openapi.json), is licensed under the
[Apache License 2.0](internal/netplane/api/LICENSE-Apache-2.0). The QR code encoder,
[`web/src/qr.ts`](web/src/qr.ts), is adapted from a library whose
[MIT License](web/licenses/qr-code-generator/LICENSE) notice stays with it, and the search of
the feeds catalog, [`web/src/pfblockerng/feedSearch.ts`](web/src/pfblockerng/feedSearch.ts), from
pfBlockerNG, whose Apache License 2.0 notice stays with it.

The appliance image's license label covers Andaru's own software only. Third-party components in
the image, Fedora CoreOS's packages among them, retain their own licenses; pfBlockerNG
components are licensed under the Apache License 2.0
(`/usr/share/licenses/pfblockerng/LICENSE` in the image). The licenses of the Go modules and
npm packages built into Andaru and pfBlockerNG are in the image too, under
`/usr/share/licenses/andaru/` and `/usr/share/licenses/pfblockerng/`.

Every image and install ISO carries a notice that says where the source code of each package in
it is: see [Source Code](docs/source-code.md).

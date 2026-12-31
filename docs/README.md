# Andaru Documentation

Start with **Getting Started** to install and sign in on a new appliance, then use the
feature and operations guides to configure networking, firewall policy, pfBlockerNG,
backups, and identity.

## Getting started

- **[Getting Started](getting-started.md)** — Hardware requirements, verifying the
  cosign-signed installer ISO, offline installation, first boot, and how Andaru's
  save/preview/apply/confirm rollback lifecycle works.

## Configuration & features

- **[Networking, Firewall & VPNs](networking-and-firewall.md)** — Links, segments, zones,
  `nftables` rules, NAT, aliases, DHCP/DNS, WireGuard, IPsec, OpenVPN, certificates/ACME,
  and built-in Netplane topology.
- **[pfBlockerNG in Andaru](pfblockerng.md)** — How pfBlockerNG integrates as a core part
  of Andaru: rule placement, apply vs. Update timing, Starlark scripts and hooks, local
  feeds, memory sizing, and roadmap.
- **[Settings Sync](settings-sync.md)** — Git-backed configuration backup over SSH with
  `age`-encrypted secrets and active/standby node synchronization.
- **[Single Sign-On](single-sign-on.md)** — OpenID Connect sign-in (Authentik, Authelia,
  VoidAuth, and others) with group-to-role mapping and local admin fallback.

## Operations & recovery

- **[Operations & Recovery](operations.md)** — Immutable OS updates and release channels,
  portable backups, SSH and console access, management recovery segments, safe mode,
  factory reset, password recovery, sandboxed add-ons, and CLI man pages.
- **[Source Code](source-code.md)** — Where the source of every package in the image and on
  the install ISO is.

## Development & architecture

- **[Core Engine, Build & Release Guide](dev/core-api.md)** — Building Go binaries and
  appliance images from source, running the automated VM install gate, Quay/GHCR release
  signing, and developer CLI/API notes.
- **[Translating Andaru](dev/translating.md)** — The words to use in French and Brazilian
  Portuguese.
- **[Install Seed Architecture](dev/install-seed.md)** — How the offline ISO installer
  hands initial management settings and password hashes to first boot.
- **[Standalone Netplane](../packaging/netplane/README.md)** — Running Andaru's network
  topology and fleet interface as a standalone container or binary.
- **[Design Specifications](superpowers/specs/)** — Architecture and design documents for
  Andaru's subsystems.
- **[Design Research](research/)** — Spikes, lab qualifications, and technology notes.

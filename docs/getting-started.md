# Getting started with Andaru

This guide walks through downloading and verifying an Andaru installer ISO, installing offline onto bare metal or a VM, signing in for the first time, and applying configuration changes safely.

## Requirements

- **Architecture:** `x86_64` (amd64) or `aarch64` (arm64).
- **Boot firmware:** UEFI or BIOS.
- **Storage:** **32 GB** or more is recommended. **24 GB** is the minimum, and enough for a test VM. 12 GiB become the XFS root partition for the OS images, and the rest of the disk the data partition for `/var`.
- **Network:** At least one Ethernet interface for management (typically two or more for WAN + LAN, or a VLAN-capable trunk).
- **Console:** Local display (`tty0`) and/or serial console (`ttyS0` on `x86_64`, `ttyAMA0` on `aarch64`, 115200 8N1). Both are configured automatically by the installer.

## 1. Download and verify the ISO

Download the installer ISO for your architecture along with `SHA256SUMS` and `SHA256SUMS.cosign.bundle` from the [GitHub Releases](https://github.com/andaru-project/andaru/releases) page:

- `andaru-<version>-x86_64.iso` or `andaru-<version>-aarch64.iso`
- `SHA256SUMS`
- `SHA256SUMS.cosign.bundle`

Every release is signed with Andaru's cosign release key ([`image/cosign.pub`](../image/cosign.pub), SHA-256 `91be11def530307f6afc91290006b25ea5ddfb4c3ce0e98f4bf9e8bb1899b3b7`). Download the public key into the same directory, verify its fingerprint, verify the signature on `SHA256SUMS`, and then verify the exact ISO you are installing. Use a current cosign, at least 3.1.3, or 2.6.5 of version 2: older ones can accept a `SHA256SUMS` signed with another key.

```sh
curl -fsSLO https://raw.githubusercontent.com/andaru-project/andaru/main/image/cosign.pub
echo "91be11def530307f6afc91290006b25ea5ddfb4c3ce0e98f4bf9e8bb1899b3b7  cosign.pub" | sha256sum -c -

cosign verify-blob \
  --key cosign.pub \
  --bundle SHA256SUMS.cosign.bundle \
  SHA256SUMS

grep '  andaru-<version>-x86_64\.iso$' SHA256SUMS | sha256sum -c -
```

## 2. Install offline

The installer ISO embeds the full Andaru appliance image (`andaru.oci`), so installation requires no network connection.

1. Write the ISO directly to a USB flash drive (for example with `dd` or a standard image writer) or attach it as a virtual CD/DVD in your hypervisor.
   > **Note:** Booting the ISO from RAM or over PXE is not supported, because the installer reads the embedded image from the mounted ISO media.
2. Boot the target machine from the ISO.
3. Follow the interactive installer prompts:
   - **Target disk:** Select the disk to wipe and install onto.
   - **Data partition filesystem:** Choose the filesystem for the dedicated `andaru-var` data partition — **XFS** (default) or **btrfs** (unattended installs can set `andaru.fs=xfs` or `andaru.fs=btrfs`). The filesystem cannot be changed later without reinstalling:
     - **XFS (default):** Much lower write amplification for SQLite and small synced writes, making it the recommended choice for most appliances, SSD longevity, and VMs on copy-on-write storage.
     - **btrfs:** Instant copy-on-write snapshots and data checksums, at the cost of higher write amplification. The installer then asks for compression (zstd by default, lzo or off), access times and automatic defragmentation (both off by default).
   - **Management interface:** Choose the Ethernet interface you will use to manage the firewall. Interfaces are recorded by permanent MAC address so later kernel renames do not break your configuration.
   - **Management IPv4 address:** Assign a static IPv4 address and prefix (for example `192.168.1.1/24`). Andaru always requires a static IPv4 address on the management segment.
   - **Management DHCP server (optional):** Choose whether to serve DHCPv4 on the management LAN and, if so, its address range.
   - **Administrator password:** Set the password for `admin` (entered twice). There is no default password; only the password hashes are written to the installed system.
4. Confirm and let the installer write the system. When it finishes, press Enter to power off, remove the installation medium, and power the machine back on.

## 3. First boot and signing in

On first boot, the system automatically deploys the embedded Andaru image into Fedora CoreOS, reboots into Andaru, and applies and confirms your initial management configuration from the install seed.

Once Andaru is up:

1. Check the local or serial console. It displays:
   - The management IP address and web interface URL (`https://<management-ip>:8443`).
   - The self-signed TLS certificate fingerprint so you can verify it in your browser.
2. Connect a workstation to the management interface (either using the DHCP server you enabled or with a static IP in the same subnet).
3. Open `https://<management-ip>:8443` in a browser, verify the certificate fingerprint, and sign in as `admin` with the password you set during installation.

> **Console account:** The same `admin` password also signs in on the local and serial consoles, where `admin` administers the host via `sudo` (`root` login is locked). Changing `admin`'s password in the web UI or CLI updates the console password automatically.

> **Verify the ISO before installing:** The offline ISO carries a local archive without a registry signature, and Andaru does not compare the booted image digest against the release signature, so verify the ISO against the signed `SHA256SUMS` before installing. Later OS updates are verified against the cosign release key automatically.

## 4. How configuration changes work

Andaru separates **saving** configuration from **activating** it:

1. **Edit and save:** Changes you make in the web UI (or via `andaru ctl`) are validated and written to the versioned configuration store. Saving never alters live networking or firewall rules.
2. **Review and preview:** Open **Changes › Review and apply** to inspect what changed and preview the rendered configuration before touching the live system.
3. **Apply with a rollback timer:** Applying writes a new immutable generation and activates it behind a confirmation timer (configurable from 30 to 600 seconds).
4. **Confirm:** Once you verify you still have access, click **Confirm** (or confirm via CLI). If you lose connectivity or do not confirm before the timer expires, Andaru automatically rolls back to the previous confirmed generation.

This workflow applies to networking, firewall rules, NAT, VPNs, add-ons, and pfBlockerNG settings alike.

## 5. Recommended next steps

After signing in on a fresh appliance:

1. **Configure your uplink (WAN)** under **Network › Interfaces** (DHCP, static IP, PPPoE, or VLAN) and assign interfaces to zones under **Firewall › Zones** (see [Networking, Firewall & VPNs](networking-and-firewall.md)).
2. **Configure DHCP and DNS** for your internal segments under **Network › DHCP** and **Network › DNS**.
3. **Set up firewall rules and NAT** under **Firewall › Rules** and **Firewall › NAT**.
4. **Enable SSH (optional)** under **Management access** on **Network › Interfaces**, signed in as `admin`, by adding your SSH public key and choosing which segments may connect (SSH is disabled by default).
5. **Configure a recovery segment (recommended)** on the **Network › Interfaces** management card if you have more than one trusted LAN, so you retain management access if the management NIC fails (see [Operations & Recovery](operations.md#management-recovery)).
6. **Set up backups or Git settings sync** under **System › Backups** (see [Settings Sync](settings-sync.md)).
7. **Enable pfBlockerNG groups (optional)** under **pfBlockerNG** (see [pfBlockerNG in Andaru](pfblockerng.md)).

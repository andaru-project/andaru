# Netplane container image

Standalone Netplane, the network view of Andaru without its firewall, as a container image:
`ghcr.io/andaru-project/netplane`. Each Andaru release publishes it for amd64 and arm64, tagged with the version and,
for a release that is not a prerelease, `latest`. The release also carries a static `netplane` binary per
architecture (`netplane-<version>-linux-amd64` and `-linux-arm64`), listed in its signed `SHA256SUMS`. The licenses of
Netplane and of the third-party code in it are in the image, under `/usr/share/licenses/netplane/`, and beside each
binary in the release, in `netplane-<version>-linux-<architecture>-licenses.tar.gz`.

## Run

In a directory of its own, outside any repository: it holds the token. For `<version>`, take the newest of the
[releases](https://github.com/andaru-project/andaru/releases), without its `v`; a prerelease only while there is no other.

This page is about versions after 0.5.0-a.6. That one and earlier ones keep a database in `/data`, read the devices all
the time, and have no `backup` and `restore`: follow the page of their tag, such as
[v0.5.0-a.6](https://github.com/andaru-project/andaru/blob/v0.5.0-a.6/packaging/netplane/README.md), with the version in
place of `latest`.

```sh
mkdir -p ~/netplane && cd ~/netplane
# The example, without trust in Home Assistant's ingress proxy (see below); then edit its targets.
sed 's/trust_ingress_proxy: true/trust_ingress_proxy: false/' \
  <path-to-andaru>/cmd/netplane/netplane.example.yaml >netplane.yaml
# The API token, and every secret the targets name, one NAME=value a line.
umask 077
printf 'NETPLANE_API_TOKEN=%s\n' "$(openssl rand -hex 32)" >secrets.env
echo 'PFSENSE_API_KEY=...' >>secrets.env   # one line per ${NAME} in netplane.yaml
docker run -d --name netplane -p 8099:8099 \
  -v "$PWD/netplane.yaml:/config/netplane.yaml:ro" \
  --env-file secrets.env \
  ghcr.io/andaru-project/netplane:<version>
```

Then open `http://<host>:8099/` and sign in with the token from `secrets.env`. `podman` takes the same arguments; on a
host with SELinux enforcing (Fedora, RHEL, CoreOS), mount the config with `:ro,Z` so the container may read it.

- **`/config`** holds `netplane.yaml`, read once at start; mount it read-only. The image runs
  `netplane serve --config /config/netplane.yaml --db /data/netplane.db --listen :8099`, so `--listen` overrides the
  file's `server.listen`. Arguments after the image name replace all three flags.
- **Removing it:** `docker rm -fv netplane`. The image declares `/config` a volume too, and `-v` removes the empty
  one each run leaves.
- **Nothing is written to disk.** What Netplane reads from the devices is kept in memory. After a restart it shows
  nothing until the first read of the page or of the API, which polls the devices. Bit rates come with a later poll,
  once two readings of a port can be compared.
- **`/data`** is where earlier versions kept a database, `netplane.db`, of what they had read from the devices: names,
  addresses, clients, traffic, and results of diagnostics. It held no credentials. Your devices stay in the
  configuration file and their credentials in the environment, so an upgrade needs nothing from you. Netplane does not
  use or delete that database any more: with the volume still mounted, the log says at each start that it can go, and
  you can remove the volume. The Home Assistant add-on deletes it by itself. In the configuration file,
  `server.db_path` and `server.retention` are still accepted: the first only says where to look for the old database,
  if `--db` does not, and the second has no effect.
- **The token** is required: the server listens on all addresses, and without a token it refuses to start. Pass it
  as `NETPLANE_API_TOKEN`, in the env file rather than with `-e`, which shows it in the process list. The example config names it with `api_token_secret: "${NETPLANE_API_TOKEN}"`; point that
  at another variable to read the token from there. Clients send it as `Authorization: Bearer <token>`.
- **Target secrets** are environment variables too: each `secrets` entry of the config names one (`${PFSENSE_API_KEY}`).
  An enabled target whose variable is unset fails the start. An `--env-file` keeps them out of the shell history.
- **`trust_ingress_proxy`** lets requests from 172.30.32.2, Home Assistant's ingress proxy, in without the token.
  The example sets it for the add-on. Outside Home Assistant it must be `false`, as the steps above make it: any
  other host at that address, a Docker network in 172.30.0.0/16 or a LAN client, would skip the token.
- A reverse proxy that rewrites `Host` needs `trusted_origins`: see the comments in the example config.
  (`allowed_hosts` applies only to a server without a token, which this image never is.)

## Back up and move devices

`netplane backup` writes the targets of `netplane.yaml`, with their secrets, to a file encrypted with a passphrase of
at least 12 characters. `netplane restore` turns such a file back into a configuration file and an env file. Andaru
uses the same format, so a backup made here can be restored on an Andaru firewall (**System › Backups**), and `restore`
reads an Andaru backup that includes the Netplane devices.

```sh
# From the directory of the steps above. The passphrase is typed, and read from the environment.
read -rs NETPLANE_BACKUP_PASSPHRASE && export NETPLANE_BACKUP_PASSPHRASE
docker run --rm --user "$(id -u):$(id -g)" --env-file secrets.env -e NETPLANE_BACKUP_PASSPHRASE \
  -v "$PWD:/work" --entrypoint /usr/bin/netplane ghcr.io/andaru-project/netplane:<version> \
  backup --config /work/netplane.yaml --output /work/netplane.age

docker run --rm --user "$(id -u):$(id -g)" -e NETPLANE_BACKUP_PASSPHRASE \
  -v "$PWD:/work" --entrypoint /usr/bin/netplane ghcr.io/andaru-project/netplane:<version> \
  restore --input /work/netplane.age --config /work/restored.yaml --env-file /work/restored.env
```

- With rootless `podman`, add `--userns=keep-id` to both commands: without it, they can neither read nor write the files
  of your directory. On a host with SELinux enforcing, mount the directory with `-v "$PWD:/work:Z"`.
- Neither command overwrites a file. A backup that `restore` could not read back is not written: the message names the
  device.
- `restored.yaml` holds the targets alone: add your `server` section to it. `restored.env` holds their secrets: add
  `NETPLANE_API_TOKEN` to it. The backup has neither.
- Both files can be read by you alone. Before you run the image with `restored.yaml` as its configuration, let the
  image's user read it too: `chmod 644 restored.yaml`. Leave `restored.env` as it is: `docker` reads it, not the image.
- An Andaru firewall refuses a backup that has more than 256 targets, or a target with one of these, and says which target
  it is: a `unix://` or `local://` address, credentials in its address, a poll interval below 5 seconds or above
  10 minutes, a name longer than 128 characters, or an ID that is `local` or has characters other than letters, digits,
  `.`, `_` and `-`.

## When devices are read

Netplane reads a device only while someone looks at it: while one of its pages is open and visible, or when a program
asks the API for the devices. Home Assistant asks as long as its integration is set up, so with it the devices are read
all the time. When nobody asks, Netplane opens no connection to them, also not at its start.

- `poll_interval` is the shortest time between two reads of a device. The next one starts when someone asks after that
  time, so how often they ask matters too: Home Assistant asks at least every 15 seconds, and with it alone, a device
  set to `15s` that answers quickly is read every 15 to 30 seconds. A device that is slow or fails is read less often.
- An answer comes at once, with what was read last; devices whose next read is due are then read in the background.
  After a while without questions, the first answer is therefore old, also when an address is looked up: the
  `last_seen` of a device usually says when it was read (a UniFi controller gives its own times). A page updates by
  itself when the devices have answered, and a program can ask again a few seconds later.
- What changed while nobody asked, or while Netplane was not running, shows in the devices' state, but not as an event,
  and traffic rates return with the second read. A program that asks less often than every few intervals gets no
  traffic rates.
- Some switches count traffic over SNMP with 32 bits only. At full speed, such a counter of a 1 Gbit/s port starts again
  after 34 seconds. When a port could have done so between two reads, its rate is left out: set a shorter
  `poll_interval` to get one.
- Listening to the event stream (`/api/v1/events/stream`) or asking for `/api/v1/health` or `/api/v1/targets` is not
  asking for the devices: a program that only listens gets events only while a page is open or another program asks.
- `POST /api/v1/targets/{id}/poll` reads one device now and answers when that is done.

## Drivers

Targets are configured in `netplane.yaml`, `/config/netplane.yaml` in both images; the example is
[cmd/netplane/netplane.example.yaml](../../cmd/netplane/netplane.example.yaml). Secrets the configuration references as
`${NAME}` are resolved from environment variables; in the Home Assistant add-on, set them in its `secrets` option.

Drivers refuse to send credentials to a plain `http://` endpoint unless the target sets `allow_insecure_http: true`
under `settings`. Use `https://` (or a `unix://` socket) where the device supports it.

### Andaru

Inside an Andaru appliance, the built-in Netplane workspace already polls the local firewall (`local://engine`) with no
target configuration needed. Standalone Netplane (or another Andaru box) can also poll a remote Andaru firewall over
HTTPS (or a local `unix:///run/andaru/engine.sock` socket) by setting the `api_token` secret (sent as
`Authorization: Bearer <token>`):

- **Required capability:** `status.read` (`/api/v1/status/links`).
- **Optional:** `configuration.read` (`/api/v1/config`) adds saved segments, zones, policy, and NAT metadata.
- **Diagnostics:** `ping` and `traceroute` run through `POST /api/v1/fleet/diagnostics` on the remote firewall and
  require a token with `configuration.write`.

### pfSense

The `pfsense` driver polls pfSense through the `pfSense-pkg-RESTAPI` v2 package using a scoped API key in the `api_key`
secret:

- **Required endpoints:** `/api/v2/status/system` and `/api/v2/status/interfaces`.
- **Optional (best-effort; a failure keeps the section's last data):** `/api/v2/status/gateways`,
  `/api/v2/diagnostics/arp_table`, `/api/v2/status/dhcp_server/leases`, `/api/v2/status/services`, and
  `/api/v2/status/wireguard/peers` (404 means that the WireGuard package is not installed, so there are no VPNs).
- **Diagnostics:** `ping` uses `POST /api/v2/diagnostics/ping`, which requires REST API package v2.7.0 or later and the
  `api-v2-diagnostics-ping-post` privilege. Traceroute is not supported (the driver never calls the command-prompt
  endpoint).

### OpenWrt

The `openwrt` driver polls OpenWrt routers, access points, and DSA switches over `uhttpd-mod-ubus` HTTP JSON-RPC
(`/ubus`, appended automatically if omitted from `endpoint`). Set `username` and `password` secrets; the driver keeps
one `rpcd` session across polls and re-authenticates only when the session expires:

- **Required ubus call:** `network.device.status`.
- **Optional (best-effort):** `system.board`, `system.info`, `network.interface.dump` (segments),
  `network.wireless.status` (radios and APs), and `luci-rpc.getHostHints` (neighbors and clients; there
  are none when the package behind it is not installed).
- **Diagnostics:** `ping` and `traceroute` run via `file.exec` (`/bin/ping` or `/usr/bin/ping`, `/usr/bin/traceroute`
  or `/bin/traceroute`) on a separate session. Grant the account `luci-mod-network-diagnostics` (and optionally
  `session.destroy`; otherwise `rpcd` expires the diagnostic session after 300 seconds).

### OPNsense

The `opnsense` driver reads OPNsense 25.1 or later through its core REST API. Create an API key for a dedicated user and set the `api_key` and `api_secret` secrets. The user needs these privileges. OPNsense grants whole pages, so several also allow changes on that page, as noted:

- **Required:** `Lobby: Dashboard` (identity, uptime, memory, pf states) and `Status: Interfaces` (also allows reloading an interface).
- **Optional, each adding its section:**
  - `Diagnostics: ARP Table` and `Diagnostics: NDP Table`.
  - `System: Gateways` (also allows editing gateways).
  - One of these per DHCP server in use, each of which also allows editing that server: `Services: DHCP: Kea(v4)`, `Services: Dnsmasq DNS/DHCP: Settings`, or `Status: DHCP leases` for ISC dhcpd.
  - `VPN: WireGuard: Status` (25.7 or later; on 25.1 `VPN: WireGuard` grants it, together with WireGuard configuration).
  - `Diagnostics: Ping` for the ping diagnostic.
- **Missing privileges and services:** a section whose privilege is missing, or whose service is not installed, stays empty. When a privilege is taken away later and nothing else gives the section, Netplane shows its last data for a while and says that it can no longer read it, until the target is changed or Netplane starts again. Any other failure is handled the same way.
- **Ping:** it runs as an OPNsense ping job, which the driver removes afterwards. A user with `System: Deny config write` cannot create the job, and a DNS name is pinged over IPv4.

### RTLPlayground switches

The `rtlplayground` driver is built for the firmware's small 8051 MCU, which keeps one web connection (shared with its web UI), one exporter connection (shared with Prometheus) and four login sessions:

- Enable the exporter on the switch (`prometheus on`). Every poll reads ports, counters, SFP DOM, temperatures and identity from `http://<host>:9100/metrics`, one request, without logging in.
- Newer firmware also gives its hardware counters at `http://<host>:9100/mib`, without logging in. The driver reads them on every poll and shows pause frames, collisions, damaged frames and signal errors for each port. After a failed read it waits 2 minutes and keeps showing the last reading for up to 15 minutes, unless it sees that the switch restarted. Firmware without `/mib`, or a proxy that does not pass it, is asked again after 15 minutes.
- Newer firmware also gives its forwarding table at `http://<host>:9100/fdb`, in one request and without logging in. The driver reads it when the number of learned addresses in `/metrics` changes, and otherwise on the first poll at least 15 minutes after the last read; after a failed read it waits 2 minutes. With a custom `metrics_url` that ends in `/metrics`, it asks for `/mib` and `/fdb` in the same place with the same query; with any other it does not ask.
- Optionally set the `password` secret to add LLDP, LAG and the management IP, and the forwarding table where `/fdb` is not available (older firmware, or a proxy that passes only `/metrics`). The driver then keeps a single login session and refreshes that data every 5 to 15 minutes. The firmware has no TLS, so this also needs `allow_insecure_http: true`.
- Polls run about every 30 seconds at most (a manual poll from the API is not limited), one request at a time, and the driver never calls endpoints that change the switch's state. A wrong password costs one refused login every 2 minutes.
- Limits of the firmware: `/lldp.json` lists only as many neighbours as fit its 2.5 kB reply (about 4 to 5 with long names). The driver's session lives in memory, so each netplane restart takes a new login slot; the old one ages out after the switch's `session_timeout`.

### UniFi

The `unifi` driver polls a UniFi Network controller (UniFi OS console/server or legacy standalone controller) over its
local HTTPS REST API:

- **Settings:** `is_unifi_os` (default `true`, using `/api/auth/login` and `/proxy/network/api/s/<site>/...`, typically
  on port `443` or `11443`; set `false` for legacy standalone controllers using `/api/login` and `/api/s/<site>/...`,
  typically on port `8443`) and `site` (default `"default"`).
- **Credentials:** provide either `api_key` (sent as `X-API-KEY`) or a local read-only account via `username` and
  `password` secrets (kept as a single login cookie across polls).
- **Data collected:** `stat/device` (required) and `stat/sta` (best-effort active clients; a failure keeps the last
  client list).

### SNMP

The `snmp` driver polls managed switches and routers over SNMP `v2c` (default) or `v3`. `endpoint` is `host` or
`host:port` (default UDP port `161`):

- **SNMP v2c:** set `version: "2c"` (or omit) and provide the `community` secret.
- **SNMP v3:** set `version: "3"` and `username` (as a setting or secret). Optional authentication: `auth_protocol`
  (`MD5`, `SHA`/`SHA1`, `SHA224`, `SHA256`, `SHA384`, `SHA512`) with `auth_passphrase`. Optional privacy (requires
  `auth_protocol`): `priv_protocol` (`DES`, `AES`/`AES128`, `AES192`, `AES256`) with `priv_passphrase`.
- **MIBs walked:** `SNMPv2-MIB::system`, `IF-MIB::ifTable`, and `IF-MIB::ifXTable` are required (a failed `ifXTable`
  walk fails the poll so port names never shift). `BRIDGE-MIB` / `Q-BRIDGE-MIB` (FDB and VLANs), `LLDP-MIB`
  (neighbors), and `POWER-ETHERNET-MIB` (PoE) are optional.

## Home Assistant

The add-on in `andaru-project/netplane-ha` runs `ghcr.io/andaru-project/netplane-ha`, built from this Containerfile's
`ha` target (`podman build --target ha --build-arg HASS_ARCH=amd64|aarch64 …`): the same binary on the same base, run as
root as Supervisor runs add-ons. `netplane serve --ha-addon /data` reads the add-on's options from `/data/options.json`
(`api_token`, `secrets`, `config_file`; when that is empty, `/config/netplane.yaml`) and starts without targets until
the config file exists. With no `api_token`, the add-on's default, the API answers only Home Assistant's ingress proxy.
Each release publishes and signs it beside this image. Its package follows the repository's visibility, public, so
Supervisor pulls it anonymously.

The add-on's secrets are in its options, so `netplane backup` (above) needs `--ha-options /data/options.json` when it
runs in the add-on's container. The image has no shell: run `/usr/bin/netplane` itself there, with `docker exec -e
NETPLANE_BACKUP_PASSPHRASE`. After a `netplane restore`, enter each line of the env file as an entry of the `secrets`
option.

## Verify

The image is signed with Andaru's release key:

```sh
cosign verify --key image/cosign.pub ghcr.io/andaru-project/netplane:<version>
cosign verify --key image/cosign.pub ghcr.io/andaru-project/netplane-ha:<version>
```

Only `<version>` and `latest` are set after the signature is verified. The per-architecture tags the release pushes
on the way (`<version>-amd64`, `<version>-arm64`, `staging-<version>`) are unsigned until then: pull the version.

Both images also have an SBOM and a provenance statement:
[how to check them](../../docs/dev/core-api.md), under "SBOM and provenance", with the image's name in `image`.

## Build and check from source

From the repository root:

```sh
podman build -f packaging/netplane/Containerfile --build-arg VERSION=0.0.0-dev -t netplane:dev .
podman build -f packaging/netplane/Containerfile --target ha --build-arg VERSION=0.0.0-dev --build-arg HASS_ARCH=amd64 \
  -t netplane-ha:dev .   # HASS_ARCH=aarch64 on arm64
sh scripts/ci/netplane-smoke.sh netplane:dev 0.0.0-dev netplane-ha:dev   # ENGINE=docker to use docker
```

The smoke test runs the image with the example config, made as above, and a token. It fetches the app and
`/api/v1/state`, checks that it refuses to start with no token configured, and
that it runs on a read-only file system. Given the add-on's image, it checks its labels and runs it as Supervisor
does: with the default options and no config (the API refuses anything but the ingress proxy), then with a token and
the config. CI runs it on every pull request.

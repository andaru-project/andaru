# Netplane container image

Standalone Netplane, the network view of Andaru without its firewall, as a container image:
`ghcr.io/andaru-project/netplane`. Each Andaru release publishes it for amd64 and arm64, tagged with the version and,
for a release that is not a prerelease, `latest`. The release also carries a static `netplane` binary per
architecture (`netplane-<version>-linux-amd64` and `-linux-arm64`), listed in its signed `SHA256SUMS`.

## Run

In a directory of its own, outside any repository: it holds the token.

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
  -v netplane-data:/data \
  --env-file secrets.env \
  ghcr.io/andaru-project/netplane:latest
```

Then open `http://<host>:8099/` and sign in with the token from `secrets.env`. `podman` takes the same arguments; on a
host with SELinux enforcing (Fedora, RHEL, CoreOS), mount the config with `:ro,Z` so the container may read it.

- **`/config`** holds `netplane.yaml`, read once at start; mount it read-only. The image runs
  `netplane serve --config /config/netplane.yaml --db /data/netplane.db --listen :8099`, so these flags override the
  file's `server.listen` and `server.db_path`. Arguments after the image name replace all three flags.
- **Removing it:** `docker rm -fv netplane`. The image declares `/config` a volume too, and `-v` removes the empty
  one each run leaves; `netplane-data` stays.
- **`/data`** holds the SQLite database: keep it on a volume, or every restart starts from an empty history. A named
  volume is writable as created. A bind-mounted directory must be writable by the image's user, UID and GID 65532
  (`chown 65532:65532 <dir>`; under rootless podman, whose container UIDs map elsewhere on the host,
  `podman unshare chown 65532:65532 <dir>`).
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

## Drivers

Targets are configured in `netplane.yaml`, `/config/netplane.yaml` in both images; the example is
[cmd/netplane/netplane.example.yaml](../../cmd/netplane/netplane.example.yaml). Secrets the configuration references as
`${NAME}` are resolved from environment variables; in the Home Assistant add-on, set them in its `secrets` option.

Drivers refuse to send credentials to a plain `http://` endpoint unless the target sets `allow_insecure_http: true`
under `settings`. Use `https://` (or a `unix://` socket) where the device supports it.

### OPNsense

The `opnsense` driver reads OPNsense 25.1 or later through its core REST API. Create an API key for a dedicated user and set the `api_key` and `api_secret` secrets. The user needs these privileges. OPNsense grants whole pages, so several also allow changes on that page, as noted:

- **Required:** `Lobby: Dashboard` (identity, uptime, memory, pf states) and `Status: Interfaces` (also allows reloading an interface).
- **Optional, each adding its section:**
  - `Diagnostics: ARP Table` and `Diagnostics: NDP Table`.
  - `System: Gateways` (also allows editing gateways).
  - One of these per DHCP server in use, each of which also allows editing that server: `Services: DHCP: Kea(v4)`, `Services: Dnsmasq DNS/DHCP: Settings`, or `Status: DHCP leases` for ISC dhcpd.
  - `VPN: WireGuard: Status` (25.7 or later; on 25.1 `VPN: WireGuard` grants it, together with WireGuard configuration).
  - `Diagnostics: Ping` for the ping diagnostic.
- **Missing privileges and services:** a section whose privilege is missing, or whose service is not installed, stays empty. Any other failure keeps the section's last data.
- **Ping:** it runs as an OPNsense ping job, which the driver removes afterwards. A user with `System: Deny config write` cannot create the job, and a DNS name is pinged over IPv4.

### RTLPlayground switches

The `rtlplayground` driver is built for the firmware's small 8051 MCU, which keeps one web connection (shared with its web UI), one exporter connection (shared with Prometheus) and four login sessions:

- Enable the exporter on the switch (`prometheus on`). Every poll reads ports, counters, SFP DOM, temperatures and identity from `http://<host>:9100/metrics`, one request, without logging in.
- Optionally set the `password` secret to add LLDP, LAG, the management IP and the forwarding table. The driver then keeps a single login session and refreshes that data every 5 to 15 minutes. The firmware has no TLS, so this also needs `allow_insecure_http: true`.
- Scheduled polls run at most every 30 seconds (a manual poll from the API is not limited), one request at a time, and the driver never calls endpoints that change the switch's state. A wrong password costs one refused login every 2 minutes.
- Limits of the firmware: `/lldp.json` lists only as many neighbours as fit its 2.5 kB reply (about 4 to 5 with long names). The driver's session lives in memory, so each netplane restart takes a new login slot; the old one ages out after the switch's `session_timeout`.

## Home Assistant

The add-on in `andaru-project/netplane-ha` runs `ghcr.io/andaru-project/netplane-ha`, built from this Containerfile's
`ha` target (`podman build --target ha --build-arg HASS_ARCH=amd64|aarch64 …`): the same binary on Alpine, run as root as Supervisor runs add-ons, by
`ha-run.sh`. That script reads the add-on's options from `/data/options.json` (`api_token`, `secrets`, `config_file`)
and starts without targets until the config file exists. With no `api_token`, the add-on's default, the API answers
only Home Assistant's ingress proxy. Each release publishes and signs it beside this image. Its package follows the
repository's visibility, public, so Supervisor pulls it anonymously.

## Verify

The image is signed with Andaru's release key:

```sh
cosign verify --key image/cosign.pub ghcr.io/andaru-project/netplane:<version>
cosign verify --key image/cosign.pub ghcr.io/andaru-project/netplane-ha:<version>
```

Only `<version>` and `latest` are set after the signature is verified. The per-architecture tags the release pushes
on the way (`<version>-amd64`, `<version>-arm64`, `staging-<version>`) are unsigned until then: pull the version.

## Build and check from source

From the repository root:

```sh
podman build -f packaging/netplane/Containerfile --build-arg VERSION=0.0.0-dev -t netplane:dev .
podman build -f packaging/netplane/Containerfile --target ha --build-arg VERSION=0.0.0-dev --build-arg HASS_ARCH=amd64 \
  -t netplane-ha:dev .   # HASS_ARCH=aarch64 on arm64
sh scripts/ci/netplane-smoke.sh netplane:dev 0.0.0-dev netplane-ha:dev   # ENGINE=docker to use docker
```

The smoke test runs the image with the example config, made as above, and a token. It fetches the app and
`/api/v1/state`, checks that it refuses to start with no token configured, that its database is on the volume, and
that a new container starts on that volume. Given the add-on's image, it checks its labels and runs it as Supervisor
does: with the default options and no config (the API refuses anything but the ingress proxy), then with a token and
the config. CI runs it on every pull request.

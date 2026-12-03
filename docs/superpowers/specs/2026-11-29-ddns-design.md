# Dynamic DNS Design

Status: approved by the owner (2026-11-29).
Parent spec: [2026-11-18-appliance-image-design.md](2026-11-18-appliance-image-design.md).
Sibling slices: [2026-11-26-dynamic-aliases-design.md](2026-11-26-dynamic-aliases-design.md), whose engine scheduler and
outbound worker this follows, and [2026-11-28-vpn-pki-acme-design.md](2026-11-28-vpn-pki-acme-design.md), whose DNS
provider clients it shares.

---

## Objective

Keep DNS names pointing at the box, or at hosts behind it, while the ISP changes its addresses. It covers what pfSense
covers in *Services → Dynamic DNS* and *Services → RFC 2136*, and three things pfSense does not:

1. **One entry, both families.** An entry publishes an A record, an AAAA record, or both. pfSense has a separate
   "(v6)" provider for each family, and many providers have none: its DuckDNS, for one, updates only IPv4.
2. **A Custom provider that does IPv4 and IPv6 in one entry.** It can send one request per family, each over its own
   family, or one request carrying both addresses (below). pfSense needs two entries, Custom and Custom (v6).
3. **LAN hosts, not only the router.** An AAAA record can name a host behind the box: the LAN segment's prefix plus a
   fixed interface ID. When the ISP delegates a new prefix, the record follows it.

Key user outcomes:

1. **Entries (`ddns`):** a collection at **Services → Dynamic DNS** (`/services/ddns`). Each entry has a provider, a
   host name, the provider's credentials as named secrets, and for each family whether it is published and where its
   address comes from.
2. **Status:** the same screen shows, per entry and family, the address the entry should publish, the address last
   published, when, and the provider's last answer, with **Update now**.
3. **Notifications:** an entry that keeps failing raises a warning that links to it, and the warning clears once an
   update succeeds.

## Configuration

`ddns` is a collection of entries with IDs, like `acme.orders`.

| Field | Meaning |
| --- | --- |
| `id`, `name`, `enabled` | As in every collection. |
| `provider` | One of the providers below. |
| `hostname` | The fully qualified name to update. One per entry. A provider that updates several names in one call gets several entries. |
| `ipv4`, `ipv6` | Each `{publish, source, …}` (below). An entry publishes at least one family. |
| `settings` | The provider's own fields (zone, TTL, proxied, server, method and so on), by provider. |
| `secrets` | The provider's credentials, each a `secretRef` or `secretWrite`, as ACME's DNS-01 credentials are. |
| `forceAfter` | Days after which an unchanged address is sent again, so providers that expire idle names keep them. 1 to 90. Slice 1 has no per-provider default: an entry without it never sends an unchanged address again. A later slice may default the dyndns2 protocol family to 25 days (pfSense's value). |

### Address sources

**IPv4**, per entry:

- `{"source": "interface", "segment": "<uplink>"}`: the uplink's own global IPv4 address, from the kernel.
- `{"source": "check", "segment": "<uplink>", "service": …}`: the public address a check-IP service sees, asked
  over that uplink (below). The answer must be a public unicast address. The screen suggests this source when the
  interface address is private (RFC 1918, or CGNAT's 100.64.0.0/10).

  A published address is not always a reachable one. Behind a modem that does NAT, the name reaches the modem, which
  needs its own port forwards. Behind CGNAT, the check service reports an address the ISP shares among many customers,
  and nothing inbound reaches the box at all. So when the interface address is private, the screen also says that
  inbound IPv4 may not work. It points to a tunnel, such as the Cloudflare Tunnel add-on, which needs no inbound
  connection, and to IPv6, which usually has no NAT.

**IPv6**, per entry:

- `{"source": "interface", "segment": "<uplink>"}`: the uplink's global address, a stable one: not temporary,
  deprecated, tentative or failed duplicate address detection, and with a valid lifetime. A DHCPv6 address (IA_NA)
  comes first; a SLAAC address is published only when the uplink has no DHCPv6 one. The published address stays while
  it is still such an address and no DHCPv6 address outranks it, so addresses do not swap at each router
  advertisement: a published SLAAC address gives way once a DHCPv6 one appears, and nothing else replaces it. Among
  addresses of one kind, the oldest wins. `ip -j` shows no address's age, but the kernel lists a scope's addresses
  newest first, so the oldest is the last listed.

  systemd-networkd, which configures the uplinks, adds a DHCPv6 address as a /128 with `noprefixroute`
  (`networkd-dhcp6.c`) and a SLAAC one with the advertised prefix's length, `noprefixroute` and `mngtmpaddr`
  (`networkd-ndisc.c`), in systemd 257 and 258. So a /128 without `mngtmpaddr` is a DHCPv6 address. networkd sets no
  address protocol (`IFA_PROTO`), so `ip`'s `protocol` field, `kernel_ra` for the kernel's own SLAAC, is absent on
  both and tells them apart on no Andaru uplink.
- `{"source": "check", "segment": "<uplink>", "service": …}`: as IPv4's, asked over IPv6 from the uplink's IPv6
  address (the one `interface` would publish). The answer must be one global unicast IPv6 address: not link-local,
  not unique local (fc00::/7), not IPv4-mapped, and with no zone.
- `{"source": "host", "segment": "<lan>", "interfaceId": "::10"}`: the LAN segment's current prefix, static or
  `delegated`, with the 64-bit interface ID ORed in. The prefix comes from the same state `andaru ctl prefixes` shows.
  The segment's prefix length must be 64. The entry does not check that the host is up. A global /64 goes before a
  unique local one; `"ula": true` publishes the segment's static unique local /64 instead, for a split-horizon zone.

Unique local addresses in `fd00::/8` are published to a zone the site keeps: an RFC 2136 server, or a Custom one
with `allowPrivateAddress`. There `interface` and `host` take one when no global address or /64 is there. A public
provider waits for a global one instead, so a renumbering gap does not publish a ULA to the world, unless the entry
asks with `ula`. A check source's request never leaves from a ULA. `fc00::/8` was never assigned, so it is never
published.

**Check services.** Each family's `check` source names its own `service`; no URL is shared between the families.
The request is always made over the source's family, from the uplink's address of that family, so a dual-stack URL
such as `https://api64.ipify.org` works in either. `service` is one of:

- **A named preset over https**, each answering with the address alone:
  - `ipify`, the default when `service` is left out: IPv4 `https://api.ipify.org`, IPv6 `https://api6.ipify.org`;
  - `icanhazip`: IPv4 `https://ipv4.icanhazip.com`, IPv6 `https://ipv6.icanhazip.com`.
- **A named preset over plain http only:**
  - `dyndns`: IPv4 `http://checkip.dyndns.org`, IPv6 `http://checkipv6.dyndns.org`. It answers with HTML holding
    `Current IP Address: <address>`.
  - `noip`: IPv4 `http://ip1.dynupdate.no-ip.com`, IPv6 `http://ip1.dynupdate6.no-ip.com`. It answers with the
    address alone.

  Naming a preset is the administrator's choice of plain http, so it takes no other flag. Over plain http an on-path
  attacker can answer with another address, which the entry then publishes.
- **A custom `https` URL**, answering with the address alone, with JSON carrying it as `ip`, or with dyndns's
  `Current IP Address:` form.

A family with no address, such as a WAN still waiting for its lease or a segment whose prefix has not been delegated
yet, publishes nothing and keeps its record as it is. Its status says why. So does a Custom request that names a
family with no address: it waits, sends nothing, and is no failure.

## Providers

Every provider takes `ipv4` and `ipv6` as above, and reports which families its API supports. The schema refuses
`publish` for a family a provider cannot update. Where pfSense supports a provider for IPv4 only but its API takes
AAAA, Andaru supports both.

**Slice 1:**

- **Custom** (below).
- **RFC 2136** (DNS UPDATE with TSIG): `server`, `port` (53), `zone`, `keyName`, `algorithm` (`hmac-sha256` by
  default; also `hmac-sha512`, `hmac-sha384`, `hmac-sha224` and `hmac-sha1`), the TSIG secret, and `ttl`. Each update
  replaces the name's records of that family. The plan picks between `github.com/miekg/dns` and a small TSIG encoder
  of Andaru's own; nothing in the image speaks DNS UPDATE today.
- **The DNS APIs ACME already speaks: Cloudflare, Hetzner, DigitalOcean and Porkbun.** Their zone lookup and
  authentication move from `internal/acme` into a package both features use. DDNS adds the A/AAAA half: find the
  record, then create or update it in place, keeping any other settings it has, such as Cloudflare's proxied flag.
- **DuckDNS**, with both families in one call (`ip` and `ipv6`), which pfSense's does not do.

**Later slices**, in batches: the rest of pfSense's list, without services that have shut down. Google Domains has: it
moved to Squarespace in 2023, which ended its dynamic DNS API; the others are checked as each batch is built. pfSense's
families of one protocol share code: the dyndns2 protocol covers DynDNS, DNS-O-Matic, No-IP, SelfHost, SPDYN,
OVH DynHOST, Loopia, Strato and others, with per-provider endpoints and answer codes.

### Custom

| Field | Meaning |
| --- | --- |
| `method` | `GET` (default), `POST`, `PUT` or `PATCH`. |
| `url` | An `https://` URL template. `http://` needs `allowInsecureHttp`, as Netplane's drivers do, because the request carries credentials. |
| `headers`, `body` | Optional templates. |
| `auth` | `none`, `basic` (a user name and a password secret) or `bearer` (a token secret). |
| `requests` | `perFamily` (default): one request for each published family, sent over that family, so a server that takes the address from the request's source sees the right one. `combined`: one request carrying both addresses, over either family. |
| `success` | Any 2xx status, and, when set, a match on the trimmed body: `contains` or `regex`, not both. pfSense's `\|`-separated alternatives are a regex. |
| `allowPrivateAddress` | Lets the server be on a private address, as ACME's webhook allows. |

Placeholders, in `url`, `headers`, `body` and `success`:

- `{ip}`: the address of the family this request is for (`perFamily` only).
- `{ipv4}`, `{ipv6}`: each family's address. In `perFamily` mode, a request for one family may name the other only
  when the entry publishes both.
- `{hostname}`, and `{secret.<name>}` for the entry's own secrets.

Each is escaped for where it appears: path-escaped in the URL's path, query-escaped in its query, raw in a header,
JSON-escaped in a body whose `Content-Type` is JSON, and form-escaped in one whose `Content-Type` is
`application/x-www-form-urlencoded`. A `combined` request names the address of every family the entry publishes, or
of none, for a server that reads the request's source; it reports only the families it carried. pfSense's `%IP%` is accepted as `{ip}`, so its URLs can be copied over as they are.

## Updates

The engine decides when to update. andaru-outbound sends the requests, as it does for alias feeds and ACME:

1. **Watching addresses.** Nothing on the box announces an address change today, so the engine reads the uplinks'
   addresses and the prefix state every 60 seconds. It reads links with `ip -j address` (`host.ReadLinks`),
   as `/api/v1/status/links` does, and prefixes through `generation.ReadPrefixView`. It also reads them after an apply
   and on `andaru-prefixes.path`'s change. A `check` source asks its service every 5 minutes, and whenever its uplink's
   interface address changes.
2. **Deciding.** An entry is due when an address it publishes differs from the last one the provider accepted, when
   its `forceAfter` has passed, or on **Update now**. The last accepted address and time per family live in the
   engine's state, so a restart sends nothing that is already up to date.
3. **Sending.** The engine publishes a job, `ddns-update/<id>`, that names the entry's secrets and holds none of
   their values. andaru-outbound reads the values from `/run/andaru-outbound/secrets.json`, as for notification
   deliveries: the engine writes there the values of the secrets entries and channels reference, each with its
   entry's destination (provider, hostname, settings and which secret fills each credential), before it publishes a
   job and after each save. A job whose destination is not the one saved with its secrets is answered as a failure,
   which the engine retries. The job is not durable: one lost is asked again once it expires. andaru-outbound runs it
   through the provider and answers on `ddns-result/<id>`, not durable either: a restarted engine rereads the links
   and its state. The bus grants gain both topics, and add-ons may use neither.
4. **Retrying.** The engine retries, not andaru-outbound. A job expires after 3 minutes; one that expires unanswered
   counts as a failure and sends its families again. A failed update is retried with outbound's backoff, doubling
   from 5 seconds to 5 minutes. After 3 failures in a row, or at once on a stop answer, the engine raises
   `ddns/<id>`, which links to the entry and needs `configuration.read`. Its text holds no count, so the channels
   send it once, not at each failure.
5. **Stopping.** Answers that mean "stop" are not retried until the entry changes: bad credentials, an unknown host,
   and dyndns2's `abuse`, `badagent` and `!donator`. Hammering those gets accounts blocked.
6. **Update now** is limited to once per 10 seconds per entry, as alias feeds' refresh is.

When a name has several records of a family, the first is updated and the others stay as they are; the status says
how many. Disabling or deleting an entry, or turning a family off, leaves the provider's records as they are: Andaru never
deletes DNS records it did not create in the same operation.

## API and UI

- **Configuration:** `/api/v1/config/ddns`, like every collection, with secrets written as elsewhere.
- **Status:** `GET /api/v1/status/ddns`. For each entry and family it gives the current address, the published
  address, when it was published, the last result and error, and the next try.
- **Update now:** `POST /api/v1/ddns/<id>/update`. It needs `configuration.write` and is audited.
- **CLI:** `andaru ctl ddns`, with `andaru-ctl(8)` and the help text updated.
- **Web:** **Services → Dynamic DNS**. The list shows each entry with an IPv4 and an IPv6 badge: published,
  updating, failed or waiting, with the address. The editor shows only the chosen provider's fields, and offers the
  address sources the box can use, uplinks for `interface` and `check`, and LAN segments with a /64 for `host`. It
  follows the web UI direction: figures, not sentences.

## Security

- Credentials are named secrets in the core scope. They reach andaru-outbound only inside a job, never in its
  configuration or logs, and they are redacted from status errors.
- Requests go through outbound's public-only dial guard. Only Custom with `allowPrivateAddress`, and RFC 2136 (which
  usually targets a server on the LAN), may reach a private address.
- A check service's answer is checked like any input: one address, of the right family, public unicast. A preset's
  answer comes over plain http, so an on-path attacker can choose it; ipify, icanhazip and custom URLs use https.
- TLS verification is always on; there is no option to turn it off.

## Out of scope

- Registering LAN hosts' DHCP leases in DNS (Kea's DDNS). Unbound takes no updates, as the DHCP and DNS design
  decided.
- Deleting records, or managing records other than one name's A and AAAA.
- Several host names per entry.
- A proxy for outbound requests.

## Testing

- **Provider tests:** each provider is tested against an `httptest` server that checks the request byte for byte (path,
  query, headers and body) and answers with the provider's real success and error bodies, taken from its
  documentation. Custom's placeholders are tested for each escaping context.
- **RFC 2136:** tested against a local `named` in the integration suite, or against the DNS library's own test
  server if the plan picks one.
- **Engine:** the scheduler is tested with a fake clock and fake address readings: a change, a restart with nothing
  to send, `forceAfter`, a stop answer, backoff, and the notice.
- **Lab:** a DuckDNS name and a Cloudflare zone, on a box with a PPPoE WAN (see the PPPoE lab qualification) and a
  delegated /56, with a LAN host's AAAA following a forced prefix change.

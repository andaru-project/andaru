# pfBlockerNG as a part of Andaru

Status: proposed on 2026-12-20.
Issue: [#112](https://github.com/andaru-project/andaru/issues/112). pfBlockerNG's side:
[pfBlockerNG/pfBlockerNG#4739](https://github.com/pfBlockerNG/pfBlockerNG/issues/4739), done but for the gaps below.

Read at `1cda9ad0` (Andaru) and `e4cf1f136` (pfBlockerNG's `devel`). Nothing here was run, except where it says so.
Slices 1 to 3, 4a to 4b-2 of [slice 4](#slices), the hooks, and slices 5 to 8 are built.

## Decision

1. Two programs of pfBlockerNG's join the image: **Core**, which decides, downloads and answers DNS, and its small
   **Outpost**, which changes the firewall's sets. Each has its own unit, user and sandbox.
2. **Andaru's saved configuration holds every setting.** Each generation carries the settings file Core reads. The
   content of the lists is pfBlockerNG's state: it is in no generation and no backup.
3. **Andaru writes every firewall rule.** pfBlockerNG only fills the sets that those rules name.
4. **pfB-DNS answers on port 53** wherever Unbound does today. In recursive mode it asks Unbound, which moves to the
   loopback address. In forward mode Unbound does not run.
5. **pfBlockerNG has its own item at the top level of the menu** (owner, 2026-12-20), with the pages it has on pfSense
   ([The pages](#the-pages)). The DNS server's settings stay in Network > DNS.
6. IP lists come first and DNS second. The IP slices leave the DNS of a box as it is.

Decided earlier by the owner and not reopened here: the `pfB_` names and their 31 characters, full replacement of sets,
no switch to turn pfBlockerNG off, two log spaces, and settings that take effect with the next Update.

## The parts

| | Core (`pfblockerng-core.service`) | Outpost (`pfblockerng-outpost.service`) |
| --- | --- | --- |
| User | `pfb-core` | `pfb-outpost` |
| Capability | `CAP_NET_BIND_SERVICE`, from the DNS slice on | `CAP_NET_ADMIN` |
| Reads | `/run/pfblockerng/settings.json` and `dns_platform.json` beside it | Core's API |
| Writes | `/var/lib/andaru/pfblockerng/core` | `/var/lib/andaru/pfblockerng/sets` |
| Reached by | the engine and the Outpost, over a Unix socket | Core, over a Unix socket |

- **Build.** A stage of `image/Containerfile` builds Core and Outpost from `ARG PFBLOCKERNG_COMMIT`, and Andaru's Go
  stage links pfBlockerNG's shared Go packages from that same checkout via a Go workspace (`GOWORK`), copying the data
  Core ships (`share`, with the feeds bundle) to `/usr/lib/pfblockerng`: Core in `bin`, its data in `share`, where Core
  looks for it. On `main` and in nightlies `PFBLOCKERNG_COMMIT` is `refs/heads/devel`; **a release has to pin a 40-hex
  commit there** (on its release branch, `#1101`). `image/Containerfile` is the single source: `ci.yml` and
  `vulnerabilities.yml` read it through `scripts/ci/pfblockerng-work.sh`, and `go.mod` holds only
  a fallback for plain local builds. The build prints the commit, and the image names it in `/usr/lib/pfblockerng/COMMIT`
  and in Core's version. A build fetches again when any ref of pfBlockerNG has moved, a branch or a pull request's,
  whatever its cache holds; `--build-arg PFBLOCKERNG_COMMIT` names another commit. Apache-2.0 code may be part of an
  AGPL-3.0-or-later image; the image carries its licence file.
- **The engine is the only client for people.** The browser never reaches Core. The engine checks the user's rights,
  asks, and translates.
- **The two users have fixed numbers** in `packaging/sysusers.d`, because `--allow-uid` and `--core-uid` take numbers.
- **Both units start only when the settings file exists** (`ConditionPathExists`), since Core ends at once without one.
  `andaru realize` starts them in each apply, after it has placed the file, and waits until each answers: Core to a call
  of its API, and of the Outpost the kernel's list of sockets says that it listens, as it talks to Core's user only and
  logs any other that connects. A start that fails fails the apply, but not a rollback or the undoing of a failed apply:
  what ran before comes back after at most five seconds of waiting for pfBlockerNG to start or to stop. systemd starts a
  unit again that ended, the engine tells Core of its settings until it takes them, and the notifications tell of a unit
  that does not run and of a Core that keeps refusing. While both run, they are left running, also when the
  settings change; when one of them does not, both are started anew. Their programs change with the image alone, which
  is another boot. It stops both when the target generation has no such file, before it removes the file: systemd does
  not check the condition again when it restarts a program that ended. At boot it waits for neither, as with strongSwan:
  both are ordered after `andaru-network-boot`, so systemd starts them once that has ended.
- The engine is root without capabilities, so file permissions do apply to it: it joins the group of Core's socket.
- **A factory reset** leaves all of it behind with the old installation, whose `/var` is deleted after the new one is
  confirmed. **A backup** holds the settings, and the lists are downloaded again after a restore. The file behind a local
  feed is in no backup: the page says so, and after a restore on another box the feed fails until it is put back.

## Settings

A typed section of the configuration, in Andaru's terms, is rendered to Core's document. Core's own form stays out of
the API, so Core can change it without a change of saved configurations.

1. **On a save and in the preflight**, `pfb-core --check-settings --current-settings` judges the rendered document, also while no list is on. Its
   `sets` list is what the renderer declares. Andaru never works out a set's name itself. The current settings are always
   passed, as `{}` when none are in force, or when a newer Core no longer reads those that are. A restored backup and a
   configuration from another box are judged by the preflight alone. Their shape is not that of the settings file, which wraps the values and
   carries `format` and a revision above 0: the render makes both.
2. **The result of that check** goes into the render's input beside the facts of the host, so that the renderer does not
   run the program itself.
3. **Secrets** (feed keys, the access to the sources of country and AS number data) stay in Andaru's secret store and are references in the configuration. Only
   the rendered file has the values. It is readable by Core alone and treated as the add-ons' secret files are.
4. **`andaru realize` sends `SettingsChanged`** once the file is placed, in an apply and in a rollback. The engine cannot
   be the one: the timer that rolls back an unconfirmed apply runs without it.
5. **Then an Update has to run.** Core keeps track of that: the settings file carries a `pendingToken`, and a change waits
   while the file holds another token than the one Core last applied. Core starts an Update for it at the next
   quarter hour, whether or not a scheduled download is due. The page shows the wait (`GetUpdate`'s `pendingApply`), with an "Update now" button.
6. **The token is written only when the apply is confirmed** (owner, 2026-12-25), and the button waits too. The sets' files
   are in no generation, so an Update before that would leave the new content under the old rules after a rollback. The
   generation's own file has no token: a rollback, a boot and an apply that changes the settings place it without one (an
   apply that does not leaves the file, and so Core, alone), and once nothing awaits a
   confirmation, `andaru realize lists-follow N` writes it. After a rollback that is the token Core already applied, so
   nothing waits. An Update that Core's own schedule starts before the confirmation can still use the new settings. If it
   builds anything, Core forgets the applied token: after a rollback the earlier settings then wait again, and the next
   Update puts the lists right by itself.

A new list therefore matches nothing until its first Update. The page says so on the list itself. Rules change at the
apply and contents at the Update, so a new list with the name of a deleted one starts with the old one's content.

**List scripts.** Each feed can name a script that changes its download before it is read, as on pfSense
([pfBlockerNG#5976](https://github.com/pfBlockerNG/pfBlockerNG/issues/5976)). pfBlockerNG's own come with the image. An
administrator's own are Starlark only: shell and Python scripts would run as programs on the firewall. Andaru's
configuration holds them, so a backup has them too. The engine refuses any name but `*.star` and hands them to Core.

**Hooks** (owner, 2026-12-20) are Starlark only. They run around an Update in Core, as its user. They may make web
requests with `http` and cannot start programs. No other kind is accepted. Andaru's configuration holds them, and
`andaru realize` writes them to `/run/pfblockerng/hooks`, which Core can read and not change ([Hooks](#hooks)).

### Hooks

**A hook** (`pfblockerng.hooks`, `/api/v1/config/pfblockerng/hooks`) has a `name`, its file name, which says when it runs:
`hook_pre_….star` before an Update builds the lists, `hook_post_….star` after it applied them; a `description`, its
`content`, a `timeout` of 1 to 3,600 seconds, and `enabled`. Up to 32 of at most 65,536 characters each. The name is the
only place that says when, as it is in Core's own check. The hooks are a list with an order, as the IP lists are, and
those of a point in time run one after another in it.

- **They run only while a list, or a DNS setting or policy that blocks by itself, is on.** Without one the settings file, if there is one for DNS, names no hook and has no Update.
  `pre` hooks run only when an Update builds something, `post` hooks only after an apply that succeeded: a `post` hook is
  no alarm for a failed Update, and an Update can still fail after it.
- **A save and the preflight load each hook** with Core's own interpreter, as they load list scripts, and look for its
  `hook(ctx)`, from a folder of the hooks alone: Core resolves a hook's `load()` in the hooks' folder. The check runs as the
  engine, which is root, so it gives a hook no `http`: a hook that uses it at its top level, which Core would run, does
  not load. One that names its own `http` does not load either. The
  check sees that `hook` is defined, not its parameters, as that needs a call: `def hook():` is saved and fails at each
  run.
- **The document's `hooks.rows`** has a row for each, in the list's order, with `when` from its name. Its description stays
  out, as it does for the lists.
- **The revision, which is the token too, follows only what the lists are made from:** the lists and entries that are on,
  the feeds these refer to with their credentials and scripts, and the settings. A feed that no list has, with the
  credentials that only it uses, and a list that is off are in the document, and start no Update. Credentials that no feed
  names are not in the document.
- **The revision does not follow the hooks either.** A hook changes nothing of the
  lists: Core reads the rows and the files at each Update, and a changed file
  of the same name needs not even a `SettingsChanged`. Core takes a document whose values changed at the same revision.
  An apply that changes only a hook therefore starts no Update, unless one that Core's schedule starts before the token is
  back builds something: the token then waits again, and the next Update applies it.
- **An Update around an apply:** Core reads the rows at an Update's start and each file when it runs it, so an Update that
  runs during an apply or a rollback can run a new text by the old rows. One that Core's schedule starts while an apply
  waits for its confirmation runs the new hooks, and a rollback does not take back what they did.
- **`andaru realize` writes each hook** to `/run/pfblockerng/hooks/<name>`, root's, mode 0640 and of Core's group, in an
  apply and in a rollback, and removes those that are gone. Core reads the folder from `--hook-dir`.
- **Core judges each file** as pfBlockerNG's `hookfile` does, and runs `pfb-core --star-script --hook` as its own child,
  as its user and in its sandbox. Tried with Core, in an Update with four hooks: the two `pre` hooks and
  the first `post` hook ran in order; one that calls `fail()` and one past its timeout, whose program was ended with it,
  were logged, and the next one ran.
- **A hook that fails is in the log alone.** The Update's `result` stays `success`, and `GetUpdateFailures` has nothing of
  it (tried): the status and the notification cannot show it. Only the Update's log (`GetUpdate`'s `log`) and the journal
  say `exited non-zero` or `TIMED OUT`, and Andaru reads no log text. See [the gaps](#gaps-in-pfblockerng-to-close-there).
- **A hook's text is no place for secrets:** whoever may read the configuration reads it, and history and backups keep it.
  A secret written into a hook is the administrator's own responsibility. A hook cannot use the stored credentials yet
  ([the gaps](#gaps-in-pfblockerng-to-close-there)).

- **A hook starts no program** (owner, 2026-12-22): Core's Starlark has no way to
  ([pfBlockerNG#5715](https://github.com/pfBlockerNG/pfBlockerNG/issues/5715)).
- **`http` reads no local file and no socket of the box's own** (tried with Core): `file://` and `unix://` fail with
  `unsupported protocol scheme`, and so does a redirect to `file://`. It follows a redirect only when the hook asks for it
  (`follow_redirects = True`), and never from HTTPS to HTTP
  ([pfBlockerNG#5835](https://github.com/pfBlockerNG/pfBlockerNG/issues/5835)). It reaches every TCP service the box and its networks serve, its own loopback and the management web UI
  included, as any client there does; Core's API is a Unix socket, which it cannot reach.

**Local `file://` feeds** are supported, from a list of allowed folders (owner, 2026-12-20). Andaru has one:
`/var/lib/andaru/pfblockerng/feeds`, which is root's. The URL of a list is `file:///var/lib/andaru/pfblockerng/feeds/<name>`, and the
file has to be one that everybody may read.

### The configuration of the IP lists

The section `pfblockerng` of the saved configuration holds ten collections and two objects. Those of the DNS lists are
[below](#the-configuration-of-the-dns-lists), and so are those of the [DNS policies](#the-configuration-of-the-dns-policies), the others here. Each has the API, the rights,
the history and the CLI of every other object: `/api/v1/config/pfblockerng/ipLists`, `…/ipFeeds`, `…/scripts`,
`…/hooks`, `…/credentials` and `…/ipSettings`.

**A list** (`pfblockerng.ipLists`) is one group of Core's, in `feeds/ipv4` or `feeds/ipv6`:

| Field | Core's | Notes |
| --- | --- | --- |
| `name` | `name` | 1 to 24 of `0-9A-Za-z_`, once for each family, as the set's name holds it. `DNSBLIP` and the names of the continents are Core's own |
| `description` | None | For the administrator |
| `enabled` | `action`: `Disabled` | A list that is on needs an entry that is on |
| `family` | The projection | `ipv4`, `ipv6` |
| `action` | `action`, `listClass` | `deny`, `permit`, `match`, `alias`, which has no rule, or `exempt`, which has neither a rule nor a set (below). A `deny` whose rule is narrowed is `Alias_Deny` for Core, see below |
| `contents` | `listClass` | Of an `alias` only: what Core prepares it as, `deny`, `permit`, `match` or `native`. Left out: `native`, the list as it is |
| `inbound`, `outbound` | The direction in `action` | Each is the rule of one direction; one of the two is needed, and none for an `alias` or `exempt` |
| `cidrLimit` | `cidrLimit` | Of an IPv4 list only, with any action but `exempt`: the widest network its feeds may bring, 1 to 32, in place of `cidrLimitV4` (below). Left out: that one |
| `killStates` | `statesRemoval` | Whether Kill States ends the connections of the list's addresses. Left out: yes. Core never does it for a list that is `Alias_Deny` for it (below). An `exempt` list takes no `false` |
| `log` | None: Andaru's own | Whether the list's rules log what they match. Left out: yes, as every group and GeoIP on pfSense (decided 2026-12-31). An `exempt` list takes no `false`, and an `alias` list has no rule that could log |
| `entries` | `entries` | In order, each with a `kind` (`feed`, `country`, `asn`), a `ref` (the ID of a feed of the list's family, a two-letter code, or a number such as `AS64496`) and `enabled` |

The rule of a direction (`inbound`, `outbound`) is Andaru's own, as Core does not know it. All of its parts can be left out:
`zones` (the interfaces; none means every uplink), `addresses` and `not` (the other side: address aliases and literals),
and `ports` (port aliases and literals, which hold the protocol, as in a firewall rule).

**A feed** (`pfblockerng.ipFeeds`) is there once, for any number of lists of its `family`
([pfBlockerNG#6119](https://github.com/pfBlockerNG/pfBlockerNG/issues/6119)). Its ID says what it is; nothing recognizes a
feed by its name or its address:

- **A feed of the catalog** has the catalog's UUID as its ID. Core takes its address, its mirrors, its credentials and its
  script from the catalog. Andaru stores them as they were when the feed was saved, and the editor shows them as the catalog
  has them now. Where the catalog's address holds `_API_KEY_` in the place of a key, the stored address, mirrors and
  credentials stay.
- **A version of one's own** of such a feed has an ID of its own, with the catalog's in `catalogFeed`. It follows the catalog
  no longer.
- **A feed of the administrator's own** has a random UUID. The page makes it, so that one save can hold the feed and the
  lists that take it.

| Field | Core's | Notes |
| --- | --- | --- |
| `name` | `name` | 1 to 128 of `0-9A-Za-z_`, once for each family |
| `kind` | `typed` | `download`, or `custom` for a Custom Source |
| `state` | `state` | `enabled`, `hold`. Whether a list uses a feed is said by the list's entry. Schema 4 also had `flex`, which the migration to schema 5 saves as `enabled` with the next two fields on, or with neither for a feed with a `credential`; one of them that is given stands ([#891](https://github.com/andaru-project/andaru/issues/891)) |
| `skipCertificateCheck`, `allowOldTls` | the same | For a server without a valid certificate, and for one without TLS 1.2. Each works alone. Refused with a `credential` |
| `update` | `updateFrequency`, `ownTime` and its slot | `every`: `never`, `1h`, `2h`, `3h`, `4h`, `6h`, `8h`, `12h`, `daily`, `weekly`; `at`: a weekday (1 is Monday), hour and quarter hour of its own |
| `downloadFrom` | `bindAddress` | An IP address of the box, IPv4 or IPv6. `0.0.0.0` and `::` are refused. Core uses it for every download, of `rsync` too. `bindAddressV6`, a second one for the other family, is left out |
| `source`, `format` | `url`, `format` | `auto`, `regex` or `rsync`. White space around an address (each mirror's too) or a header's value is removed when the feed is written, before any check |
| `mirrors` | `mirrors` | Up to 16 addresses that Core tries in order when `source` fails, each checked as `source` is, but for `_API_KEY_`, which Core does not refuse in one. None may be there twice, `source` included. `format` and `script` are those of the feed for every address, and a script that fails does not lead to the next one. Refused with a `credential` ([pfBlockerNG#6713](https://github.com/pfBlockerNG/pfBlockerNG/issues/6713)) |
| `script` | `preScript` | What changes the download before it is read: the ID of a script of the administrator's own, whose file name is refused, or the file name of one that pfBlockerNG ships |
| `credential`, `userField`, `passwordField`, `headers` | `credential`, `basicUser`, `basicPassword`, `headers` | How it uses a set of credentials. `{field}` in the source or in a header's value stands for one of the set's values. Core knows a set by its name, as the catalog's feeds ask for theirs by the name that the catalog has for it |
| `text` | `text` | Of a Custom Source only: its content |

**A Custom Source** is a feed whose content is typed
([pfBlockerNG#6130](https://github.com/pfBlockerNG/pfBlockerNG/issues/6130)): addresses, networks, ranges and domain names of its
family, mixed, one on each line, with comments after `#`. An AS number in it is refused, and the message points to the
entry of a list for it. It has an `update` only while it holds a domain name, which is then looked up that often; `never` is
refused.

**A script** (`pfblockerng.scripts`) is a list script of the administrator's own, in Starlark: a `name`, which is its file
name (`ip_pre_….star`, or `dnsbl_pre_….star` for a feed of names), a `description` and its `content`. Up to 32 of at
most 65,536 characters each. They are in the configuration, so backups and the history have them. One that a feed names cannot be
deleted. No script runs on a list's countries and AS numbers.

- **Andaru has no `postScript`.** Core reads the download into the list first and then runs such a script on a copy of
  the download, which it drops afterwards: a Starlark one cannot add to the list (tried in slice 4b-1). It can only empty
  it: when its copy holds no line but comments, and the list has no entry, Core publishes the list empty where it would
  have kept the last one. The document states each feed's `postScript` empty.
- **A name that starts with `ip_pre_pfB_` or `dnsbl_pre_pfB_`, in any letter case, is refused.** pfBlockerNG keeps those for the scripts it
  ships, now and later (`ip_pre_pfB_AWS_EU.star`, `ip_pre_pfB_ProjectHoneyPot.star`), and Core refuses to save such a
  script.
- **The script of a feed that is on has to exist.** `--check-settings` gets the names of the scripts there are (`--list-scripts`), pfBlockerNG's
  own and the administrator's, and refuses a feed that is on, in a list that is on, and names another one.
- **A save and the preflight run each script's top level** in `pfb-core --star-script`, Core's own interpreter, and look for
  its `transform`. Core's API has no check, and would find a mistake only in an Update, where the feed stays as it was: its
  failure says that the script failed, and only the log says why. What a script does with a download is not tried.
- **Every script is in the settings' revision** while a feed in use names one of the administrator's own, as a script may load another one: a changed script makes another token.

**Credentials** (`pfblockerng.credentials`) are Core's credential sets: a name, and `secrets`, the references to the
stored secrets by field, as a dynamic DNS entry has them. Core signs in with a set over http and https only, so the user
and password of an `ftp` feed go into the feed's own `credentials`. Core can sign in to an `rsync` server too
([pfBlockerNG#5865](https://github.com/pfBlockerNG/pfBlockerNG/issues/5865)), which Andaru does not offer yet: such a feed
takes no credentials.

**The settings of all IP lists** (`pfblockerng.ipSettings`):

| Field | Core's |
| --- | --- |
| `place`: `listsFirst`, `ownBeforeDeny`, `ownFirst` | None: [Their place](#the-firewall) |
| `combined`: `deny`, `permit`, `match`, `native` | `policy/ip.aggregates`: a set with all lists of that class. A rule names it as `combined:deny` |
| `scheduledUpdates`, `updateAt` | `schedule`: `scheduledUpdates`, `weekday`, `hour`, `minute` |
| `maxFailures`, `checkText` | `ingest`: `skipFeedLimit`, `feedSanity` |
| `blockPrivateHosts`, `allowedHosts` | `ingest`: `feedHostFilter`, `feedHostAllowlist` |
| `proxy`: `url`, `username`, `password` | `ingest`: `proxyUrl`, `proxyUser`, `proxyPassword` |
| `countrySource`: `maxmind`, `ipinfo`, `ip2location` | `extras.countryProvider`. Left out: `maxmind` |
| `asnSource`: `ipinfo`, `ip2location` | `extras.asnProvider`. Left out: `ipinfo` |
| `ipinfoToken`, `ip2locationToken` | `extras`: the same names, for country data and AS number data. Both are stored secrets |
| `maxmind`: `account`, `licenseKey` | `extras`: `maxmindAccount`, `maxmindKey`. Both or neither; the key is a stored secret |
| `reservedFilter`, `cidrLimitV4`, `cidrLimitV6` | `ingest`: the same names, limits 1 to 17 and 1 to 64. Left out: no limit |
| `reputation`: `max`, `maxLimit`, `dMax`, `dMaxLimit`, `pMax`, `pMaxLimit`, `excludedCountries` | `policy/ip`: the same names, limits 1 to 50; `countryWhitelist`. Left out: all off, no country excluded |
| `killStates` | `policy/ip.killStates` |

Without this object each of these fields has Core's own default, and the lists come first. Only the limits differ: they are
/8 and /32, as on a fresh install of pfSense.

- **An alias list, and a combined set, can be an address** of the administrator's own rules, by its ID or as `combined:…`.
  The search for aliases offers the lists that are on, and the combined sets of those, when asked with `lists=true`.
  Such a list has to be on. Neither can be left out (`not`), as with a URL alias: before its first Update it is empty.
- **The document states every field that Core reads for IP lists,** also where the value is Core's default. Two are no
  settings: `countryBlacklistAction` is `block`, as `none` makes Max and dMax block nothing and `match` blocks nothing on
  Andaru either (tried with Core), and `countryWhitelistAction` is `ignore`, which leaves the excluded countries alone.
- **Not offered yet:** ET IQRisk, which needs an ET feed with its `iprepdata` and the categories to block or match
  (`etBlock`, `etMatch`).
- **The filter for private and reserved addresses** (`reservedFilter`) works on what feeds bring, and leaves an address or a network typed in a Custom Source as it is. While it is on,
  Core takes entries that are private or reserved addresses out of the feeds of every list, also Permit, Match and Alias
  ones (a wider public network that holds some stays whole), and a
  feed's network wider than the limit becomes a single address, the one it was written with (`2a03:1234:5678::/20` becomes
  `2a03:1234:5678::`). The domain names of a Custom Source lose their private and reserved addresses, as a feed does.
  No limit narrows a country, an AS number or a Custom Source. A limit set while the filter is off does nothing. A
  list's own limit (`cidrLimit`) acts on any IPv4 list but an Exempt one.
- **An Exempt list keeps addresses out of the lists that block** (`Exempt` for Core, `listClass` `none`,
  [pfBlockerNG#6162](https://github.com/pfBlockerNG/pfBlockerNG/issues/6162)). It replaces the suppressed addresses. Its
  entries are of any kind, and its feeds are downloaded, scheduled and reported as those of any list.
  - It takes its addresses out of the Deny lists of its family, also an `Alias_Deny` one, out of the Alias lists whose
    combined list is Deny, and out of the combined Deny list, a /24 that Reputation made included. The lists of the other kinds
    keep them. It does so also while the filter is off.
  - The addresses, networks and ranges typed in a Custom Source of such a list stay blocked, also in a /24 that Reputation
    made. A Custom Source with a domain name is opened whole, what is typed beside the name included, as Core takes all of it for looked up
    (tried with Core). Countries are opened: Andaru sends
    them as entries of a list, and Core keeps only its own GeoIP lists (`feeds/geoip`) closed, which Andaru does not use
    (tried with Core, `TestRealCoreExempt`).
  - It has no set, so there is no rule, no alias, no entries and no hits of it, and nothing waits for one. A list that a
    rule names cannot be made Exempt, just as it cannot be turned off.
  - No CIDR limit applies. Core skips a network wider than /8 (IPv4) or /32 (IPv6), and refuses a typed one (`typed_exempt_size`).
    The filter takes private and reserved addresses out of its downloaded feeds and of what its domain names resolve to.
  - What it takes out changes with the next Update, as the contents of any list do. A Deny list made Exempt loses its rule
    at the apply itself, as one that is turned off does: what it alone blocked passes from the apply on, and another Deny list gets
    the addresses it shared with it at the next Update.
- **Reputation** works on IPv4 lists that block. Max counts the entries of each feed in a /24 after Core merged
  neighboring ones: 81.2.69.1 to 81.2.69.7 are three. A Custom Source is a feed for it. They count for
  the /24 of dMax and pMax as well; typed ones keep their rows when a feed gets that /24. pMax counts
  across lists and blocks the /24; deduplication may leave it in one of them. dMax counts across lists too, but leaves a
  /24 of an excluded country alone, as Max does; pMax does not look at countries. Max acts first, then dMax, then pMax.
  dMax blocks nothing without country data, and Max then blocks no whole /24 while a country is excluded
  ([pfBlockerNG#5864](https://github.com/pfBlockerNG/pfBlockerNG/issues/5864)); IP › Reputation says so while
  no access is saved and after the data failed.
- **Kill States:** after each Update that applied the lists, also when no list's content changed, the Outpost ends every
  connection, in either direction, of the addresses of the Deny lists whose `killStates` is on. It never ends one of an
  address of the box's own networks, a private or reserved address, one of an Exempt list, or one typed in a Custom Source of
  a Permit list, even when a Deny list holds it. The countries and feeds of a Permit list exempt nothing. It never
  includes an `Alias_Deny`, an Alias, a Permit, a Match or a combined list (tried with Core).
- **The document is there only while a list or CrowdSec is on, or pfB-DNS answers DNS.** Without a list on it holds no list that is on and
  starts no Update. Lists that are off beside one that is on are in it too, as `Disabled`.
- **The revision is made from the document without its secrets, and their names and versions,** so the same
  configuration gives the same file, and another value of a secret another revision. The values themselves are not in
  it: Core logs the revision and a preview shows it, and a weak password could be guessed from it.
- **Deduplication and CIDR aggregation are always on** and no setting (owner, 2026-12-20): `dedup` and `aggregate` are
  written as true. nftables keeps a set as ranges anyway. A Custom Source stays in its list, also when an earlier list holds
  its addresses (pfBlockerNG#5828).
- **The lists have an order,** which the administrator sets: Core keeps an address that several Deny lists hold in the
  first of them.
- **A Deny list with a narrowed rule goes to Core as `Alias_Deny`** with the class `deny`: one with zones, addresses, `not`
  or ports on either of its directions. From pfBlockerNG#5119 on, Core takes an address out of a list only when an earlier
  one blocks it in at least the same directions, and it cannot know what Andaru's rule leaves out. As an alias list, it
  stands in for no other list and no other list for it. The set's name, its class and Andaru's rules stay the same.
- **Refused before Core sees it:** what the tables above exclude, references to what is not there, and a credential field
  that its set does not have, which Core would find only at the download. Everything else is Core's to judge.
- **Refused on Core's answer:** what it refuses, and a list, but an Exempt one, that it names no set for, as its name is that of a combined one
  (`Deny_Aggregated`). Each code of Core's check that a saved configuration can still end with has a text of Andaru's, in
  Andaru's words for the fields (`checks` in `internal/pfblockerng/check.go`); another code keeps Core's English as the
  detail of a text that says Core refused the setting.
- **A web page, XML or JSON is no list** (`requireConverterScripts`, always on and no setting, owner 2026-12-21): the feed
  fails with a reason that says to choose a script for it, or an address that has the list as plain text. Without it,
  Core would read the text of a page for addresses. A JSON value that is flat and on one line is not taken for JSON, on
  purpose: some lists are made of such lines. The parser reads it as a line, and the `regex` format may find an address
  in it.
- **Inverting a list** (pfSense's "Invert Source/Destination") is left out: the negation of a list that no Update has filled
  yet is every address.

### The configuration of the DNS lists

What pfB-DNS blocks is in two collections beside those of the IP lists: `/api/v1/config/pfblockerng/dnsLists` and
`…/dnsFeeds`. Core has both in its projection `feeds/dnsbl`. Their page is **pfBlockerNG › DNS**.

**A DNS list** (`pfblockerng.dnsLists`, IDs `dnl_…`) is one group of Core's. The lists have an order, as Core names the first
one that blocks a name:

| Field | Core's | Notes |
| --- | --- | --- |
| `name` | `name` | 1 to 64 of `0-9A-Za-z_`, once |
| `description` | None | For the administrator |
| `enabled` | `action`: `unbound` or `Disabled` | A list that is on needs an entry that is on |
| `response`, `top1m` | `blockResponse`, `top1mFilter` in `policy/dnsbl` | Its own answer to a blocked name, left out for that of the settings, and whether TOP1M holds for it |
| `entries` | `entries` | In order, but Core puts the Custom Lists after the feeds it downloads. Each with a `kind` (`feed` or `category`), a `ref` (the ID of a DNS feed, or a category such as `ut1/adult`), `enabled` and an `action` |

The `action` of an entry is `deny`, `permit`, which wins over `deny`, or `noAaaa`, which hides the IPv6 addresses of the
names. Core takes `noAaaa` only for a Custom List of domains or TLDs, and only with whole names in it.

**A DNS feed** (`pfblockerng.dnsFeeds`) is as a feed of the IP lists, with the catalog's ID or a random one, but has no
`family`, and its `format` is `auto` or `rsync`. Its `name` has at most 117 characters and is not `0`, which Core cannot
publish. A Custom List says in `content` what its `text` is: `domains`, `regex` or `tlds`. It has no `update`, as nothing in it is looked up.

- **The credentials, the scripts and the hooks are the same** for both kinds of list, and so are the settings of the downloads
  in `ipSettings`: the schedule, the proxy, the allowed hosts and what happens to a feed that fails.
- **Core runs while a list of either kind is on.** It makes the combined sets then too: with DNS lists alone they are empty.
- **The DNS lists work only while the DNS service is on.** Without it Core does not make them, and a preview and an apply
  warn (`DNS_LISTS_WITHOUT_DNS`). Turning the service on or off while a DNS list is on therefore changes the
  revision, so that an Update follows. How pfB-DNS asks changes nothing of the lists, nor the revision.
- **Each block is logged,** as each answer is, in the DNS log: `logBlocks`, for all lists, for each and for each policy, and `replyLogging`
  follow `logs.dns.enabled`, which is on unless it says otherwise ([#841](https://github.com/andaru-project/andaru/issues/841)).
  Whether blocks are logged is part of the lists that Core makes, so an Update follows when it changes while a DNS list is on.
- **What fails of them is beside what fails of the IP lists,** in the status and the notification, with the family `dns`: their
  feeds, and what they share, such as TOP1M and the new lists that could not be put in use.

**The DNS settings** (`pfblockerng.dnsSettings`, one object, on **pfBlockerNG › DNS › Settings**) are those of pfSense's tabs DNSBL and DNSBL
SafeSearch, in Core's projections `dns`, `policy/dnsbl`, `ingest`, `schedule` and `extras`. Left out, they are those of a fresh install there:

| Field | What it does |
| --- | --- |
| `response` | The answer to a blocked name: `null` (the address `0.0.0.0` or `::`), `nxdomain` or `nodata` |
| `wildcard`, `wildcardExclusions` | Blocks the domains of feeds with all below them, but for these |
| `tldAllow`, `tlds` | Only names of these TLDs or public suffixes work, such as `com` or `co.uk`. Another domain in the list does nothing |
| `top1m`, `top1mSource`, `top1mCount`, `top1mTlds` | The most visited domains of these TLDs are not blocked by the lists that say so. In a policy, its own `top1m` counts and not that of its lists |
| `cloudflareToken` | `extras.top1mToken`, the API token that Cloudflare Radar asks for, with the permission Account › Radar › Read. Its list is in no order, so a smaller `top1mCount` takes any of its domains. Part of the source `cloudflare`, and gone with it |
| `idn`, `idnMalicious`, `idnSuspicious` | Blocks names with letters of other alphabets: all, or those that can be confused |
| `cnameValidation` | Checks the names that an answer leads to as well |
| `safeSearch`, `youtube` | Search sites and YouTube give restricted results |
| `blockDoh`, `dohServers` | Blocks the DNS over HTTPS servers that pfBlockerNG knows: all, or only those of them that are named |
| `categories` | How often the category blacklists update, as the `every` of a feed |
| `parsing`, `shortRegex`, `sharedSuffixes`, `allowSharedSuffixes`, `feedsAtPublicSuffixes`, `feedsAtSharedSuffixes` | How the lines of feeds are read, and what counts as a public suffix. With `shortRegex`, a longer expression in a Custom List is refused |

- **A category is a source of a list, as a country is,** and no feed: it has no state, script or update of its own. Its names come
  from one archive of the university Toulouse Capitole (UT1), which pfSense offers under "DNSBL Category", and which is the only provider
  left there, as Shallalist has closed. So Andaru has no setting for providers: Core downloads the archive once a list that is
  on uses a category. A category is written with `_`, also where UT1 has a hyphen, as Core reads both alike. A save does not
  check that UT1 has it, and a failure says so.
- **TLD Allow, IDN Blocking, SafeSearch, YouTube and DNS over HTTPS block by themselves:** with one of them on, Core runs without
  any list, and the warning about the DNS service holds as for a list. pfSense has a switch for all of DNSBL instead.
- **TLD Allow always lets `arpa` and the last part of the local domain through,** as on pfSense: an unknown name of the box's own
  network would be answered as a blocked one. TLD Allow and TOP1M need at least one TLD, without which Core does nothing.
- **No `dohServers` means all of Core's list,** also a server that a later version adds. On pfSense each is chosen. The engine
  serves the list (`GET /api/v1/pfblockerng/doh-servers`) from the image, and a save that adds another name is refused, as Core
  would block nothing for it, unless the list does not read. A name that a later list lacks stays, and stops no apply.
- **Left out:** the Global Application Mode, as a list without an answer of its own follows the settings; the group order
  Primary, as the lists have an order; the size of the
  decision cache; DNSBL Control, which is a command line of pfSense's; and DNSBL IPs, which need a set and a rule.

### The configuration of the DNS policies

What pfB-DNS does otherwise for some clients is in three collections, `/api/v1/config/pfblockerng/users`, `…/userGroups` and
`…/policies`. Core has them in its projection `policy/clients`. Their pages are **pfBlockerNG › Users** and **pfBlockerNG › Policies**.

**A user** (`pfblockerng.users`, IDs `pus_…`) is a person or a device, by its `identifiers`: IP addresses, networks and MAC
addresses, each of one user only. **A user group** (`pfblockerng.userGroups`, IDs `pug_…`) has `users`, `networks` and address
`aliases` as members. **A policy** (`pfblockerng.policies`, IDs `pol_…`) is for the members of its `userGroups`:

| Field | What it does |
| --- | --- |
| `enabled`, `schedule` | It applies always, or while one of Andaru's Schedules is active |
| `bypass` | No list and no setting blocks anything for these clients, nor does a later policy. It then says nothing else |
| `dnsLists` | The DNS lists that block for these clients beside those that do so for everyone. Each keeps its own answer to a blocked name |
| `response` | The answer to a name that the policy's own settings block, such as TLD Allow, left out for that of the DNS settings |
| `tldAllow`, `top1m`, `idn`, `cnameValidation`, `safeSearch`, `youtube`, `blockDoh`, and what belongs to each | As in the DNS settings, for these clients |
| `wildcard`, `wildcardExclusions` | As in the DNS settings, for the DNS lists of this policy |
| `noAaaa` | `false`: the lists that hide IPv6 addresses do not do so for these clients |

- **The policies have an order, and what one leaves out falls through** to the next that applies to the client, and at last to
  the DNS settings. `false` and `off` do not fall through: the setting is off for these clients. So each setting has three
  states, as in pfBlockerNG. Without `top1mCount`, a policy allows 1,000 domains.
- **The strongest rule blocks or permits a name, whichever policy it is in:** a list of the user's own text, then TLD Allow and IDN
  Blocking, then feeds. Between equals, and for the other settings, the first policy decides. Nothing after a `bypass` counts.
- **`policyOnly` of a DNS list** has it block for the clients of the policies that name it, and for nobody else. Core has these lists in
  `policyOnlyGroups`.
- **What an enabled policy uses stays:** its user groups keep a member, and its DNS lists stay on. A policy that is off keeps only
  what it names from being deleted, but for its DNS lists.
- **Core gets the policies that are on,** with their user groups, and no descriptions. With a policy it gets all users: it takes a
  client for the user whose address fits it best, and that user may be in no group of a policy. It checks them in an apply as it
  checks the lists, and follows a change in the next Update.
- **TLD Allow, IDN Blocking, SafeSearch, YouTube and DNS over HTTPS in a policy block by themselves,** as in the DNS settings: with one
  on, Core runs without any list.
- **An alias and a Schedule go to Core by their IDs, in the platform document.** With a policy, all address aliases and Schedules are
  there. Until the next Update is done, Core goes by the policies it has, and leaves one out whose alias or Schedule is missing. So a
  policy that used one which the same apply deletes does nothing until then.
  The members of an alias that is fetched or resolved are known to no generation. The document of a generation holds the hash of
  their source, and `andaru realize` puts the members in when it places the file, and again when they change.
- **The time zone** of the Schedules is a file for Core too, `/run/pfblockerng/zoneinfo`, whose place in a generation holds the
  zone's name. Core reads the times of its Updates in it as well. A zone that does not read is given as UTC.
- **A MAC address** is found through the Outpost, which asks the kernel's table of neighbours. It identifies a device only on
  a network that the box itself is in.
- **Left out:** the log switch of a policy, as the one of the DNS log covers all blocks; Zero Trust, which Andaru does not use yet.

### Countries

A country is an entry of a list, beside its feeds and AS numbers, and never a feed or a list of its own: Andaru does not use
pfSense's nine lists of continents (Core's `feeds/geoip` stays off). A list may hold countries of several continents, and a
country may be in several lists.

- **A country is its two-letter code** (`DE`, and `XK` for Kosovo), as the `ref` of an entry and in `reputation.excludedCountries`.
  Nothing of a source's is stored, so each source of country data works with the same lists. Continents are not stored either: the page only sorts by them.
- **The table of codes and continents** is Core's (`go/pfb_core/geoip/countries.json`), copied into the
  image and read by a test in the image's build. The engine serves it
  (`GET /api/v1/pfblockerng/countries`). The browser names the countries (`Intl.DisplayNames`); the continents have texts,
  as Chromium has no names for them. A save refuses a code that the table lacks (`UK`), as Core takes any and finds no
  data for it in each Update; while the table does not read, none is refused. Notifications name a country by its code, as
  Go has no names: five countries at most that fail alike, and only the number of them when there are more.
- **Core gets an entry for each,** with the name `country_<code>` for its logs (and `_` after it while a feed has that name), and makes the addresses of a country once for
  all lists. A failure names the countries, and one line takes all countries of a family that fail alike.
- **The data** comes from MaxMind's GeoLite2, IPinfo Lite or IP2Location LITE, as chosen on IP › GeoIP, with the access saved there.
  Core downloads it in the first Update after the access is there, also when only Reputation needs it, and from then on looks for new data once a
  day, also while scheduled Updates are off. Every list then follows it: a country has no frequency, no Hold and no Never
  ([pfBlockerNG#6124](https://github.com/pfBlockerNG/pfBlockerNG/issues/6124)). AS numbers follow the data
  of IPinfo or IP2Location the same way, but while there is country data, their first download waits for the next daily check.
- **Another source** is a change of the settings, so an Update follows. It asks the new source for country data, and until that
  succeeds the lists made of the former source's data stay (tried with Core). AS number data of a new source comes in the same
  Update when country data is downloaded in it, else with the next daily check. The access of a source that is not chosen stays
  stored. IP2Location has nothing for Kosovo: a list whose countries have no addresses is a failure that names the source.
- **Without data a country is empty** and says so on its list; the rest of the list works, and nothing is blocked that
  should not be. A save is not refused for a missing access. A download that fails, or an access that is removed, leaves
  the data and the lists as they are. A failed daily check is tried again the next day; without any data, each Update tries.
- **A changed license key or token is not tried while there is data,** until the next daily check. **Run now** does not
  try it either. An Update of "All downloadable data" does, for country and AS number data, and IP › GeoIP says so.
  The tab shows when a daily check last worked, while an access is saved, and why the last one did not.
- **Old country data is a failure** once no check has worked for a week, or no country lists could be made from the data,
  as MaxMind requires current data. It says since when and, for a refused or missing access, to correct it. The data stays in use.
- **Like a feed** (tried with Core): the addresses of Exempt lists are taken out where the list blocks, an earlier Deny list keeps an
  address that a later one holds too. Max, dMax and pMax leave a country's networks out
  ([pfBlockerNG#5862](https://github.com/pfBlockerNG/pfBlockerNG/issues/5862)). No script runs on them. Kill States ends its connections too, which was read in Core and not tried. Neither the limit of all lists nor the
  list's own touches a country.
- **Size,** measured with made-up data of the United States' size, 175,000 IPv4 and 132,000 IPv6 networks: the first Update
  took 7 s with the download, later ones 1 to 5 s. Core used 219 MB at most, the Outpost 61 MB, and `nft` loaded both
  sets in 2 s with 198 MB. The two files hold 5 MB of the 64 MiB that a load of the filter reads,
  so about a dozen copies of such a country fit. Beyond them an apply is refused with a message that names the list, and
  the loaded filter stays with the lists it has; a boot or a rollback then loads the filter with empty lists
  ([below](#the-firewall)).

### Updates

Core reads its settings when `andaru realize` sends `SettingsChanged`, in an apply and in a rollback. It is not restarted for
them, so an Update that runs goes on. Only when Core or the Outpost does not run are both restarted, which ends one. Its
lists change in an Update only.

- **Core puts a confirmed change into effect itself.** Within a minute after the confirmation the engine
  (`internal/engine/pfblockerng.go`) sends it the list scripts, has the token written ([Settings](#settings)), and sends
  `SettingsChanged`, again until Core took it, and once after its own start. In that order, as the token has Core start an Update that may run the scripts. While an Update runs it
  waits for its end. Core then starts an Update at the next quarter hour, also while scheduled Updates are off,
  and again at each quarter hour while it fails. The same Update does the scheduled downloads that are due, of a feed or of the
  country data ([pfBlockerNG#6095](https://github.com/pfBlockerNG/pfBlockerNG/issues/6095)). The engine keeps no state of its own: a settings file without a token is
  one that is not followed yet.
- **What such an Update does:** it builds new lists, takes changed entries and actions, reads a feed again from its last
  download when its format, a limit or the filter changed, and downloads the feeds that have no download yet.
- **A changed source alone never causes a download** (owner, 2026-12-25). The feed keeps the entries it has until its next
  scheduled check, or until a forced download. When another parser would now read the earlier
  download, as when the format changed with the source, all changed settings of the feed wait.
- **A changed list script waits for the feed's next scheduled check too,** whether one was chosen, replaced,
  removed or edited. The feed is then processed with it, also when its source has nothing new. A forced parse or download
  uses it at once ([pfBlockerNG#6095](https://github.com/pfBlockerNG/pfBlockerNG/issues/6095)).
- **A feed on `hold`, and one that is never updated,** is downloaded once. After that only a forced download of all
  feeds gets it again, also when its source changed, and only that or a forced parse uses a changed script.
- **"Update now"** (`POST /api/v1/pfblockerng/update`, `andaru ctl pfblockerng update`) is a `manual` Update of the IP and DNS
  lists. It builds the lists at once, and downloads the feeds that are new or whose last download failed. Two options
  force more, in Core's own terms: `forceParse` reads every feed's last download again (alone, it does
  not try a feed that failed again if that has a download, and it leaves the changed domain names of a Custom Source to
  the next Update without it), and `forceDownload` downloads again
  whether due or not: `none` (the default), `scheduled` (all but those that have their list and are on hold or never
  updated), `feeds` (all) or `all` (the country data too). The Update page offers them under "More options".
- **A feed whose download failed** is tried again by Core at a quarter hour, up to `maxFailures` times a day and only while
  scheduled Updates are on. "Update now" tries it at once.
- **One feed that fails does not make the Update fail,** also not when it is the only one: Core's result is `success` (tried).
  The list keeps what it had.
- **The engine looks at Core once a minute,** and every 5 seconds while an Update runs, for the status and the notifications.
  When Core refuses, or does not answer, for half an hour, a notification says so. The engine tries again at each look.
- **An Update by Core's schedule** can start at any time, also while an apply awaits its confirmation. It uses the settings
  that are placed then.
- **A list's file that does not read** gets an Update at once, which writes it again: after an apply that it refused, and
  while the sets are empty because of it. Once for each such apply and for each time the sets are empty, and
  once more after a start of the engine, which keeps no record of it. A file that is too
  large, or whose lock is taken, gets none. Afterwards the sets are loaded without waiting for the next try, and the
  administrator applies again. It cannot help when pfBlockerNG is off and a damaged file of earlier is there when
  it is turned on: no Core runs then.
- **`GET /api/v1/pfblockerng/status`** (`andaru ctl pfblockerng`) shows whether both programs run, the last Update, whether a
  change waits and until when, each feed's last successful check and that of the country data, and the lists, feeds and
  countries that failed, with the reason and since when.

### Temporary unlocks

An unlock lets one address through that a list blocks, for 1, 5 or 15 minutes, 1 hour or 24 hours, 5 minutes unless another is
chosen, as on pfSense. Core and its Outpost do the work (`SetTemporaryIPUnlocks`, `GetTemporaryIPUnlocks`) and end it. The
engine keeps nothing of it, and no configuration, history or backup has it (`internal/engine/pfblockerng_unlocks.go`).

- **Core takes the whole set of unlocks.** The engine reads it and sends it back with one address changed, under a lock of
  its own. Nothing else on Andaru calls these methods.
- **Every list that blocks is opened,** also a narrowed one, an Alias list whose combined list is Deny, and the combined list. The
  engine asks Core for the members of each of these sets (`GetResources`, `GetResourceBody`), and sends one row for each
  that holds the address. So Core's rows say which lists an unlock covers, and the engine has to keep no list of them. It
  finds the list of a row by the name of its set (`IPList.Table`).
- **In a wide network, a country or a /24 of Reputation's** only the address is opened: Core splits the network.
- **A Custom Source is not opened,** typed or looked up. Core refuses a row for such a set. The
  engine then refuses the whole unlock and names the lists to look in: opening the other lists alone would show an address
  as unlocked that stays blocked. The Custom Source of an earlier list blocks an address too, whatever a feed of a later one holds.
- **While the lists change,** Core may refuse an unlock with no Custom Source to name, for example when a list was switched
  off or made Exempt and its Update is still to come. It may also refuse for the row of another address, whose unlock an Update ended
  since the engine's read, or after it made the change. So the engine reads the unlocks again, and tries once more unless
  they show what was asked for. After a second refusal the answer says that the lists have just changed and that this may
  not have worked for the address, and does not blame a Custom Source.
- **An address that becomes an own entry during its unlock** is blocked again by the next Update. Core ends the unlock
  once an own entry holds the address in every list that has it
  ([pfBlockerNG#5811](https://github.com/pfBlockerNG/pfBlockerNG/issues/5811)); while a feed of another list still does, the page
  goes on showing it, with that list.
- **The administrator's own rules stay as they are,** and so does an Alias list that is not for Deny. An address that only
  such a list holds is refused, and the message says where to look.
- **Rights and records:** `configuration.apply` to add or end one, as both change the live firewall at once, and
  `configuration.read` to see them. The audit log has the address and how long (`pfblockerng.unlocked`), and its early end
  (`pfblockerng.locked`). If Core took a change and no answer came, the record's result is `unavailable`, not `failure`.
- **Tried with Core and the Outpost at pfBlockerNG `6e8e6598c`:** an unlock outlasts an Update with and without a download, a load of the
  filter by Andaru and a restart of Core, and its neighbors stay blocked throughout. It ends by Core's clock, also after a
  load. If both programs do not run at its end, the address stays open until they start again, also over a load, as the
  Outpost's files leave it out. While an Update runs or the Outpost is away, Core keeps the change and carries it out by
  itself (`queued`). With a set of a million addresses it takes some 5 s for each set, and is `queued` meanwhile.
- **Kill States** leaves the connections of an unlocked address alone. One that was opened meanwhile goes on after the end,
  until the next Update where Kill States is on.

## The firewall

**Sets.** Each declared set gets `flags interval; auto-merge`, and a counter with its name. The load fills them from the
Outpost's files in the same transaction, as it fills URL aliases. The renderer takes no name but pfBlockerNG's own
(`pfB_`, 1 to 24 of `0-9A-Za-z_`, then `_v4` or `_v6`) and CrowdSec's two, and the loader knows the sets by those names in
the script.

- The load holds the lock `/var/lib/andaru/pfblockerng/sets/lock` from before it reads the files until `nft` returns. It takes the
  generations' lock first. It waits no longer than the load itself may take. If it has to make the lock's file, the
  Outpost's user can open it.
- **The folder is not trusted,** as it belongs to the Outpost's user and root loads what is in it. Only a plain file is
  read, never through a link. Each line has to be an address or a network of the set's family, in the one spelling the
  Outpost writes. All the files together may have 64 MiB, about 4 million IPv4 addresses. An error names the list and the
  line's number, and never quotes the line.
- **A file that does not read refuses an apply,** before anything changes: the preflight reads the files too. The loaded
  rules stay. Filling the set empty would open the firewall without a word. The message names the list. The
  engine also asks for an [Update](#updates), which writes the file again.
- **A boot and a rollback try again with pfBlockerNG's sets empty** when the load fails, because of an unreadable file,
  too little memory or too much time. A notification says so. The first try has 10 s at boot, or half of what is left if that is less, so that the second one
  fits in the unit's 30 s, and 30 s in a rollback. Once it failed, the next generation to be tried is loaded with empty
  sets at once, as it would fail on the same files. Without this, a list that is too large would leave the box behind the
  filter that refuses everything, reachable from the console only. If the second try fails too, what happens today happens.
- **The kernel may end `nft` for its memory** without ending what runs it: `andaru-network-boot` and the units of an apply
  and a rollback have `OOMPolicy=continue`.
- **The engine then loads the filter in full again,** without the boot's limit, until it succeeds. Nothing else would: the
  Outpost skips a set whose file has not changed, and CrowdSec counts the file's entries, so both take an empty set for a
  full one. `/run/andaru-boot/lists-empty` says that the sets are empty, and whether a file that does not read is why, and
  every later full load removes it. While it is
  there, the engine runs `andaru realize lists`, first at once, then after 30 s, and after twice as long each time, up to
  15 minutes. It also looks for the file every minute, as the word of a rollback may be lost. That command does nothing when another filter stands in for the live generation's.
- **A missing file** is a list that no Update has filled yet, and not an error.

**Rules.** Andaru renders them from each set's action and direction:

| List | Rule |
| --- | --- |
| Deny, inbound | Drop what arrives from an uplink with a source in the set |
| Deny, outbound | Drop what goes out by an uplink with a destination in the set, the firewall's own traffic included |
| Permit | Accept, in the same direction. Inbound only what goes on to a host behind the firewall, never the firewall's own services |
| Match | Count and log only |
| Alias | No rule: the set can be picked in the administrator's own rules |
| Exempt | No rule and no set: its addresses are not in the sets of the Deny lists, but for those typed in a Custom Source of such a list (above) |
| CrowdSec | As a Deny list in both directions, with the sets `crowdsec_v4` and `crowdsec_v6` |

- **An inbound Permit list does not open the firewall's own services,** unlike on pfSense (owner, 2026-12-20), whatever the
  place of the lists and the allowed sources of management are: an accept rule for a whole list would open every
  service of the firewall that can be reached from the uplink, on every port. SSH and metrics listen on the WAN address
  only if the administrator chose its segment ([#703](https://github.com/andaru-project/andaru/issues/703)), but choosing
  where a service listens does not choose who may reach it, and other services, such as an OpenVPN server, listen on
  every address. Its rules are in the forward chain only. Deny and Match lists are in both chains, so an address that a
  Permit and a Deny list hold reaches hosts behind the firewall and not the firewall. To open a service to a list, the administrator writes an own rule that names an alias list. The page says so.
- Outbound traffic is refused with a reset or an ICMP error, so that a program on the LAN fails at once.
- **For the firewall's own traffic the rules match new connections only.** The output chain accepts no established
  connections ahead of its rules, so the replies to a client that an input rule let in would be dropped otherwise.
- **What keeps the uplink working leaves the firewall whatever a list holds:** its DHCP client's requests, and IGMP.
  A list of reserved networks holds just these addresses. IPv6's neighbor discovery and multicast listener reports need no
  rule, as the kernel never counts them as new connections.
- **Traffic of a policy-based IPsec tunnel is not the uplink's,** as with zones: what arrives from a tunnel did not arrive
  from the uplink, and what leaves into one did not leave by it. Its other side is judged as any other traffic's.
- **Each Deny and Permit rule counts twice:** in the counter with the set's name, which pfBlockerNG reads, and in one of its own. The
  rule's ID is `list:` and the list's ID, so its totals are kept over a load as those of other rules are, a list renamed
  keeps them, and a new list given a deleted one's name starts from nothing. Its refusals
  count packets only: they are not among the connection attempts that the dashboard shows. Match rules have no
  ID and count in the set's counter alone.
- **Each list with a rule has the rule options it has on pfSense:** protocol, ports, the other side's addresses, the interfaces
  and whether it logs. They are in Andaru's configuration, as Core does not know them.
- **A rule's `addresses` and `ports` are compared with the packet after NAT,** as those of own rules are: an inbound rule
  for a forwarded port names the internal address and port. Source NAT comes later, so an outbound rule names the sender's own
  address.

**CrowdSec** uses the same files, lock, counters and kind of rule as the lists. Two things differ: Core changes its sets as
decisions arrive, without an Update, and `--check-settings` does not name them, so Andaru declares them when CrowdSec is on.
Its rules stand where the groups' rules stand, after the Match and Permit groups and ahead of the Deny groups, so a Permit
group wins over CrowdSec. An Exempt group does not: Core takes its addresses out of the Deny groups' files, and not out of
CrowdSec's sets. The rules and their counters are known by `list:crowdsec`, where a group's have its ID. The settings are
`ipSettings.crowdsec`: on or off, the server's address, the bouncer key and `log` (off unless set, as "Log Blocked
Packets" in pfBlockerNG; the firewall's part, which Core is not given). They are not part of the revision that starts
an Update, as Core follows them when an apply tells it of the file, and Core is given nothing of a CrowdSec that is saved
and off. Core runs with CrowdSec alone; that is not "a list is on": no Update builds a list then, and a rule cannot name a
combined list. CrowdSec's bouncer ends the open connections
of a single address it newly bans (not of a range), whatever a Permit group or Kill States says, as it does in pfBlockerNG.

**Their place** is a setting, as it is in pfBlockerNG today (owner, 2026-12-20). It always comes after established
connections, the fixed protocol rules and every line about management access, its allowed sources and recovery included.
The answer to an ACME HTTP-01 challenge is accepted ahead of the lists too: the port is open only while a challenge runs,
and its servers can be in any country. The listeners of WireGuard, IPsec and OpenVPN come where port forwards do:

| Setting | Order | Closest on pfSense |
| --- | --- | --- |
| Lists first (default) | Permit lists, Deny lists, port forwards and UPnP, own rules | `order_0`, `order_3`, `order_4` |
| Own rules before Deny lists | Permit lists, port forwards and UPnP, own rules, Deny lists | `order_2` |
| Own rules first | Port forwards and UPnP, own rules, Permit lists, Deny lists | `order_1` |

- Three settings stand for pfSense's five, which also sort the administrator's rules into accepting and refusing ones.
  Andaru keeps its list of rules in the order the administrator gave it. So `order_1` and `order_2` are not matched
  exactly: there, the administrator's refusing rules come after the lists, and here they stay among the own rules.
- With the default, published services are protected too. With the other two, the Deny rules come after the rules that
  accept port forwards, so **Deny lists do not filter forwarded ports**. The page (slice 5) says so beside the setting.
- With the other two, a Deny list after the own rules refuses nothing more for forwarded and inbound traffic: what no rule
  accepted is dropped by the default policy anyway. It still counts, and it still refuses the firewall's own
  outgoing traffic. The page says beside the setting what is filtered and what is not; it does not mention the counting.
- Match rules only count and log, so they stand first with every setting.
- The firewall's own outgoing traffic has no own rules, so there the place changes nothing.
- The Rules page shows the lists' rules as a block in the place they have.

**Management access is never blocked by a list**, also not by one that holds the administrator's own network. That
is the access that the management settings give. A rule of the administrator's own that opens it elsewhere is an own rule, and
the lists stand before or after it by their place.

**Listing the table gets expensive, and is fixed first.** `loadedTable` (`internal/generation/filter.go`) lists the whole
table to read one comment and two small sets, at each load, and at address changes when there are management zones.
Measured here with `nft -j list table` 1.1.3 and one set of 300,000 addresses: 3.2 s, and 363 MB at the peak of the `nft`
process alone. With `-t`, which leaves the elements out, it took under 0.01 s and 4 MB. `loadedTable` and `tableLoaded`
then ask what `liveCounters` asks already, so the three share that query. Only the caller that compares the two small sets
reads them, by name.

**Adding to a set reads the other sets.** `nft -f` with `add element` first reads every set of ranges in the ruleset that
the same input does not flush, whichever set it adds to. Measured here with `nft` 1.1.3 and one set of 300,000 addresses: 3 s
and 361 MB to add one address to another set. Written as `table inet andaru { set … { … elements = { … } } }`, the same
change takes 0.05 s and 5 MB if the set it fills holds plain addresses, as the management zones' do, and no less if it
holds ranges, as an alias's or a list's does. So the management zones' sets and the one that opens a port for an ACME
challenge are written that way.

**A load empties the loaded sets first.** A script that replaces the whole table reads the loaded sets of ranges too,
though it deletes them, and so does `nft -c` in the preflight. A `flush set` for each list's and alias's set at the head of
the script avoids that and changes nothing else, as all of it is one transaction. The load lists the sets with `-t` and takes
no other name from there, as the kernel allows any text as a set's name and the Outpost may make sets.

**Measured in slice 3** with `nft` 1.1.3 on a development machine with 6 cores, in a namespace, one run each, with one set
of single addresses, none next to another. The memory is the peak of the `nft` process:

| | 100,000 | 300,000 | 1,000,000 |
| --- | --- | --- | --- |
| Andaru's load, nothing loaded before | 0.7 s, 72 MB | 1.7 s, 210 MB | 6.3 s, 685 MB |
| Andaru's load over a table with the same set | 0.7 s, 73 MB | 2.0 s, 210 MB | 7.5 s, 685 MB |
| The same, without emptying the loaded sets first | 1.0 s, 153 MB | 4.5 s, 448 MB | 36 s, 1,475 MB |
| Andaru's load with the lists empty, over the filled table | 0.3 s | 0.8 s | 1.6 s |
| An alias's refresh beside the set | 0.5 s, 124 MB | 2.6 s, 362 MB | 32 s, 1,192 MB |

- Andaru's own process needed up to 96 MB for the largest, and 0.2 s of the time to read and check the file.
- **The boot's 10 s** hold a million addresses on that machine, with little to spare. A slower box starts with
  empty lists, and the engine loads them a moment later.
- **The Outpost fills a set over netlink,** and no longer reads the other sets. Measured in slice
  4b-2, in a namespace, one run each: an Update that changes a small list took 0.6 to 0.75 s beside a set of 300,000
  addresses and without it alike, and the Outpost needed 16 MB.
- **What is left:** an alias's refresh still reads every loaded set of ranges. It has a minute for `nft` instead of
  10 s.

**Memory.** `nft` needed about 706 MiB at its peak to replace a set of 1,000,000 addresses, none next to another (measured
for pfBlockerNG#4739). The page shows the
number of entries, and the documentation gives a limit by memory size.

## The pages

The pages, their names and their order are those of pfBlockerNG on pfSense (read at `be2dc9628`), so that its users find
everything where they know it, and its documentation fits both. The look is Andaru's. When pfBlockerNG rearranges its pages
([pfBlockerNG#45](https://github.com/pfBlockerNG/pfBlockerNG/issues/45)), Andaru follows.

| Page | Tabs |
| --- | --- |
| General | None. No switch to turn pfBlockerNG off |
| IP | General, IPv4, IPv6, GeoIP, Reputation, CrowdSec, HAProxy |
| DNS | General, Status, DNSBL, DNSBL Groups, DNSBL Category, DNSBL SafeSearch |
| Update | None |
| Reports | Unified, Alerts, IP Block Stats, IP Permit Stats, IP Match Stats, DNS Reply, DNS Reply Stats, DNSBL Block Stats |
| Feeds | IPv4, IPv6, DNSBL, Credentials |

- **Left out:** Logs, as the entries are in System > Logs, and Sync and Software, as Andaru does both itself.
- **Network > DNS stays** the place of the DNS server's own settings: upstream servers, local names, and encrypted DNS to
  clients. Every box needs them, also one that blocks nothing. From slice 7 on, a note at the foot of that page says
  "Powered by pfB-DNS" (owner, 2026-12-20; at the foot, owner, 2026-12-31), a credit in small muted text, translated as every other text is. pfBlockerNG > DNS holds the blocking and
  links there for the rest.
- **Firewall > Rules** shows the lists' rules in their place and links to pfBlockerNG. Schedules and aliases stay under
  Firewall, as the administrator's own rules use them too.
- **Feeds** shows pfBlockerNG's catalog of known feeds, which its feeds bundle holds. The engine asks Core for it
  (`GetFeedCatalog`), which may use a newer bundle than the image's; while Core does not run, or gives
  none that reads, it takes the bundle in the image (`share/feeds.bundle`), as pfSense's page does. It serves the
  IPv4, IPv6 and DNSBL feeds, each a flat list with the alternatives beside the feeds they are of, the categories, and the credentials
  they need (`GET /api/v1/pfblockerng/catalog`), reduced to what the page shows. Core looks for a newer bundle once a day, and keeps
  one until somebody accepts it (`maintenance.feedCatalogUpdates` stays at its default, `notify`; there is no setting for it). The answer
  names the version in use and the one that waits, and `POST` to the same path accepts that (`AcceptFeedCatalog`). It is no change of the
  configuration, so it needs no apply: predefined feeds follow it from their next download on. As that changes what the firewall does,
  it takes `configuration.apply`, as an unlock does, and the page offers the newer catalog, above the predefined feeds, only to such an account. Core's check of the settings knows the scripts of the image's bundle only, and the
  engine cannot read Core's own folder, so the check refuses no feed for a name of pfBlockerNG's own scripts (`ip_pre_pfB_`, `dnsbl_pre_pfB_`):
  one that Core lacks fails in the feed's Update. Without either catalog the answer is a
  503, and the rest of the page works without it; the image's build runs pfBlockerNG's own test of the
  bundle, which reads it as Core does, and reads the catalog with Andaru's code, so one that either cannot read fails
  there. Above the catalog, the page shows the feeds that are there: what each is (of the catalog, a version of one's own, one's
  own, or a Custom Source), how often it updates, its last check or why it failed, and the lists that have it, each of which
  it opens. A feed is edited once for all its lists, in an editor that chooses them too, or from the editor of a list, which
  names the other lists that the change acts on. Of a feed of the catalog, the address, the mirrors, the credentials and the script are
  shown and not changed; "Make my own version" makes a feed that takes its place in the lists chosen. While the catalog
  is not there, a feed that may be the catalog's keeps those fields as they are and says why, and takes them from the
  catalog once it reads. A feed that lists have is not deleted: the dialog names them. The catalog's
  feeds are shown by category, which is what a feed blocks, each in every category it is of, with what is known of it:
  how it is made, how often its provider updates it, since when it is published, its license and whether that allows commercial use.
  A search finds names with the words in any order, and similar names when none has them; filters and an order by first
  publication go with it. A button after the name tells the short name, which logs use, the address, the script and what else the
  catalog says of the feed. Everywhere else on the page a predefined feed has its long name, unless another feed of
  the catalog has that too, or its saved name is not the catalog's: the user named it, or the name was taken.
  "Choose a feed" in a group's editor shows both names, and either finds the feed.
  A person adds a known feed to a list that is there or to a new one named for the category: the editor of that list opens
  with the feed in it, not saved, and one all-or-nothing change saves the list and the feed when that is not there yet. The
  catalog suggests no lists: a new one is a Deny list, outbound for the categories that devices of the network ask for
  (malware, filter bypass, file sharing) and inbound for the others. For a feed of addresses to allow it is a Permit list that
  starts off, as its user has to decide first what may be reached there. The editor says when the list already has a feed that includes
  all of the new one's entries, and when its action is the opposite of what the feed is for, for as long as that is so, also
  for a feed chosen in the editor. A feed whose name is taken gets the first of `_2`, `_3` and so on that is free, and updates as often as the
  catalog says. A feed that its provider stopped is not offered; one whose credentials are not saved yet or lack a field it
  uses cannot be added, and says why. Credentials are
  found by the catalog's name of them, as pfSense keeps them, and the Credentials tab holds them all, with the providers
  of IP feeds that need an account and where one registers.
- **The catalog's texts** are pfBlockerNG's: what a category is, what there is to know of a feed, and the names of
  credentials and their fields. Each is `{"i18n": key}` with the texts beside the catalog, in the page's language where
  pfBlockerNG has it, and the page resolves them as an add-on's. Warnings stand out. The names of feeds are names, never translated. Andaru has no texts of its own about them.
- **Countries** are chosen in a list's editor: a search, and the continents with their countries, each continent as a whole or
  opened. A search shows the matches alone, below plain headings. IP › GeoIP holds only the sources of the data and the access to them. The table of lists says how many countries a list has. AS numbers are typed there one by one, and each feed, country and AS
  number can be switched off without leaving the list.
- **Entries and hits** show beside each list on IP › IPv4 and IPv6, and beside the combined lists. Both come with the
  rule counters (`GET /api/v1/status/rule-counters`, `sets`): the renderer writes each set's list, its ID or
  `combined:<class>`, as the set's comment, so the realizer names the list of a set without working out its name.
  - **Entries** are the lines of the Outpost's file of the set (`/var/lib/andaru/pfblockerng/sets`), as the Outpost counts them
    itself. Core's own number (`entries` in `GetResources`) is no substitute: it is of the lists Core published last,
    which the firewall may not have taken, and there is none while Core does not run, when the sets stay in force; nothing lists the set's elements. Each read of the counters streams each file once, counting its lines.
    While the lists are empty every set holds 0 and no file is read; a set without a file holds 0; a file
    that is a link, not a plain file, over 64 MiB or unreadable is unknown, shown as such and never as 0.
  - **Hits** of a Deny or Permit list are its rule's, kept across loads and boots as an own rule's are. A Match list
    counts in its set's counter only, which a load starts again: the page says "since the rules were last loaded". An
    Alias list has no rule, and an Exempt list has neither entries nor hits. There are no hits per feed: a set holds a list's feeds together.
- **Firewall › Rules** shows the lists' rules of the saved settings, read only, as one block before the own rules and
  one after, as their place sets: Match first, then Permit, then Deny, each in Core's order (the resource of the set,
  `ip-set/<name>/<family>`). Each row says the action, for each direction the zones, addresses and ports, what the firewall
  holds of the list (empty, or not loaded yet) and what it matched, and links to the list. An inbound Permit says that it only lets traffic through the firewall, and
  the block after the own rules says that the firewall's own connections meet the outbound lists first, as the
  renderer puts them. Lists that are off are not there, and the page is as before without lists. The traffic simulator says, while a list is on, that it does not know
  the lists' addresses.
- **Temporary unlocks** are the first section of IP › General, apart from the form of the settings, as they act at once. It
  shows each address with the lists that blocked it and the time left. A lasting exemption is an address
  in an Exempt list.
- **Users and User Groups** are one page, pfBlockerNG › Users. The DNS policies get a page of their own.

## DNS

| Mode | pfB-DNS | Unbound |
| --- | --- | --- |
| Recursive | On port 53, asks Unbound | On loopback, with a PROXYv2 port |
| Forward | On port 53, asks the upstream servers | Not started |

- **An upstream keeps its settings:** its protocol (plain DNS, or DNS over TLS, HTTPS or QUIC), its port and its TLS name are
  handed to Core, whose default is plain UDP. All upstreams have one protocol, as Core takes one for the system's servers.
- **DNS over HTTPS** asks at the path `/dns-query`, over HTTP/3 and else HTTP/2. Core keeps the version that answers. A
  server without HTTP/3 makes the first answers slow, by about five seconds: after a start, a change of the upstreams or a
  failed query.
- **Encrypted DNS to clients** is off by default, and set under Network > DNS: DNS over TLS, HTTPS and QUIC, on the
  addresses of plain DNS, with one certificate of Andaru's. DNS over HTTPS has port 4443 unless another is set, as 443
  often belongs to a reverse proxy; the page shows the whole address to enter on a device. A renewed certificate is served
  without a restart. An apply with one that has ended, or that is for another name, is refused.
- **An unknown name of the local domain stays on the box.** `domainLocal` in the platform document has pfB-DNS answer "no such
  name" itself ([pfBlockerNG#4357](https://github.com/pfBlockerNG/pfBlockerNG/issues/4357)).
- **pfB-DNS does not check DNSSEC itself**, relying on the upstream servers for that. A server's verdict reaches the client. After a
  `SERVFAIL` the next server is asked, so a name that fails the check stays refused only if every server checks it.
- **A name without a dot** gets no address from pfB-DNS, and is not sent to the upstream servers.
- **Recursive mode never asks a public server.** Core falls back to Quad9, Cloudflare and Google when Unbound does not
  answer. Andaru's recursive mode promises that no outside resolver is used, so this has to be off.

- **The platform document** tells Core the addresses to listen on, the local domain, the static leases, the DHCP
  clients' names, who may ask and, in forward mode, the upstream servers. `andaru realize` writes it by a rename and sends
  `PlatformChanged` (or `SettingsChanged`, with pfB-DNS on) to a Core that runs, in each apply and at each sync, changed or not: only Core knows what it has read and
  bound since its start, and a repeated notice costs it next to nothing. It is in `/run`, placed at boot and by each apply, as the other files of a generation are. In Core's
  state folder, where Core looks unless it is told a path, the document of an unconfirmed generation would outlive a reboot.
- **What changes outside an apply** is written by the jobs that write Unbound's files today: the lease sync, and the sync
  of delegated prefixes. The DHCP clients' names in it, and those of static leases in a delegated prefix, are read from the file
  that the lease sync writes for Unbound. A Core
  that does not take `PlatformChanged` fails neither sync, and gets it again from the next one.
- **An address that appears later** needs a `PlatformChanged`, for example once IPv6 has finished its check for
  duplicates. Unbound binds ahead of the address and Core does not. The address sync sends it for every DNS listener, also
  on a box with no DHCP and no delegated prefix, where it has nothing to do today.
- **Who may ask** is always written, as Core allows everyone when the section is missing. The networks are
  listed as for Unbound. On an address of a segment with a delegated prefix, and on a virtual address, every client that the
  filter lets through may ask. The section names those addresses (`openListeners`), and the networks decide on the others.
- **Unbound behind Core** listens on `127.0.0.1`, port 10053, for the PROXYv2 header alone. It judges the client that the
  header names, so it allows everyone on that address (`interface-action`), where Core alone asks. SELinux gives the port
  DNS's type, without which Unbound may not bind it over TCP.
- **An apply waits** for pfB-DNS, as it waits for Unbound today. Both files are placed first. Then `SettingsChanged`
  answers with a generation, which `PlatformChanged` does not, and `GetDNSStatus` says what became of that one. Where pfB-DNS
  answers DNS it has to be `serving`. Once networkd has set the addresses, each one in the document that the box has must be
  among those that Core says it listens on, for UDP and TCP: Core leaves an address that it does not serve on, as an IPv4
  link-local one, out without a word. Otherwise the apply fails and rolls back. Where it does not, the apply does not ask: a box without a DNS service has no platform document, and
  Core may never say that it stopped.
- **Port 53 has one owner at a time.** Core stops before Unbound takes the port back, and Unbound has left it before Core is
  told. Core is told right after Unbound, before the other services, as nothing answers DNS in between.
- **A restore goes on without a Core that does not take its settings** in 5 s. The address sync, about a minute apart, has
  Core read them again while pfB-DNS is on (`SettingsChanged`, which reads the platform document too), so DNS comes back by
  itself. The engine does so only while a list is on.
- **With no DNS service configured**, pfB-DNS does not answer, as Unbound does not today. The IP lists work all the same.
- **Dynamic DNS stays as it is.** Whether pfB-DNS answers for such names itself, and follows a host's stable IPv6
  addresses, is decided with the local overrides in [#289](https://github.com/andaru-project/andaru/issues/289), which
  waits for these slices.

## HAProxy

The HAProxy add-on asks Core over a Unix socket and no TCP port (owner, 2026-12-20). pfSense uses loopback TCP only
because it runs HAProxy in a chroot that it gives no way to put a socket into. pfSense keeps that.

- **The socket has a folder of its own,** `/run/pfblockerng-spoa`, apart from the folder of Core's API: the add-on must
  never reach the API. The folder is mounted and not the socket, because a restarted Core makes a new one.
- **Who may connect:** the members of one group. The add-on's service holds the group while it runs and the container
  keeps it, as with the journal's group today. HAProxy must not change its user or group itself, which would drop it.
- **The manifest declares it,** as it declares journal access, and the install dialog says so. Without the declaration
  the folder is not mounted.
- **SELinux:** the folder gets the file context of the add-on bus's folder in `andaru.cil`. The rule that lets a container
  connect is there already; it names the engine's domain, so it fits if Core runs in the same one.
- HAProxy names it as `unix@<path>` in the backend of its SPOE filter. The add-on needs no `hostAccess` port for it.

As built (andaru#1108): the socket is `/run/pfblockerng-spoa/spoa.sock`, its group `pfb-spoa`, the manifest key
`pfblockerngAccess` with reasons, and the folder is at `/run/andaru/pfblockerng-spoa` in the container, read-only. The
folder is tmpfiles.d's and not a runtime directory of Core's unit, which systemd would remove under the container when
Core stops. One switch, `pfblockerng.ipSettings.haproxy`, has Core answer from the Deny lists (`spoa.enabled`) and from
CrowdSec (`crowdsec.spoa`), as pfBlockerNG's one switch on pfSense does. Andaru sends `spoa.enabled` only while an IP
list is on: Core answers from every Deny list that it finds, and the lists of the last Update stay when the last IP list
is turned off, as no Update runs for them then. CrowdSec alone still answers. Core follows it at once, so it is not part of
the revision that starts an Update. While Core does not answer, HAProxy lets requests pass, as pfBlockerNG's own snippets
do without AppSec's failure action `deny`. A trial with the real Core, its nft Outpost and the add-on's HAProxy image had
a listed client and a client banned by CrowdSec refused with 403, another one served, every request served while Core was
stopped, and the listed client refused again once Core was back, through the same mounted folder.

AppSec and CAPTCHA are configured on the CrowdSec tab. The CAPTCHA credential stays in Andaru's secret store and
changing provider requires a new credential. Core decides each request and sends the remedy to HAProxy. A frontend
that asks Core can use AppSec or CAPTCHA only with HAProxy add-on 0.1.7 or later. An older pinned version blocks that
apply if an HTTP frontend is configured to ask Core. HAProxy leaves requests through on a failed exchange unless
AppSec is configured to refuse them. The image packs the visitor pages from the same pfBlockerNG revision as Core, and
the HAProxy add-on mounts those pages read-only.

## Schedules and group policies

pfBlockerNG is getting Users, User Groups and DNS policies per client, which can follow a Schedule of the platform
([pfBlockerNG#1621](https://github.com/pfBlockerNG/pfBlockerNG/issues/1621), then
[pfBlockerNG#1617](https://github.com/pfBlockerNG/pfBlockerNG/issues/1617)). Andaru's firewall rules need Schedules too.

- **One set of Schedules, in Andaru's configuration,** with one page. pfBlockerNG has none of its own (owner,
  2026-12-20): a policy names one of Andaru's, and Core gets their definitions in the platform document.
- **A range past midnight is sent as two,** because Core's ranges end on the day they start: 22:00 to 06:00 becomes 22:00
  to 24:00 on the chosen weekdays and 0:00 to 6:00 on the days after. Nothing switches at the midnight between them.
- **Each program switches what it enforces:** Andaru its firewall rules, Core its DNS policies. A scheduled rule does not
  depend on Core.
- **Both work out the times with the same code,** the Go package that #1621 adds, which has to be one that Andaru can
  import, with the two functions exported that say whether a Schedule is active and when that can next change. Both use
  the same time zone, `clock` in the configuration.
- **The kernel is not left to judge the time.** `nft` turns the hours of a rule into UTC when it loads (tried with
  1.1.3), so after a change between summer and winter time the rule is off by that change until the next load. The engine
  switches the rules at each boundary and when it starts, and the boot's load judges the time too.
- **Open connections:** beside a rule's Schedule is a switch, on by default, that cuts the connections the rule no longer
  allows when the Schedule changes: those a refusing rule now refuses, and those only an ended accepting rule allowed.
  Off, they run to their own end (owner, 2026-12-20).
- **User Groups** can point at Andaru's address aliases, as they point at pfSense's.
- **Andaru sends the ID** of a Schedule or an alias as its name, so that renaming one stops no policy. When it cannot read
  them it says `failed`, and Core keeps what it had: a section left out would mean that there are none.

Schedules for firewall rules are a feature of Andaru's own, [#697](https://github.com/andaru-project/andaru/issues/697),
and wait for no slice but need the shared package. DNS group policies are slice 13.

## Logs, metrics, notices

- **What the two programs say about themselves,** an Update's output included, goes to the default journal under their
  units. Both names join `AndaruServices`, so that the Logs page and the forwarding have them with Andaru's own.
- Core writes firewall entries to the `firewall` journal namespace and DNS entries to a new `dns` namespace, as designed
  in [log spaces](2026-12-19-log-spaces-design.md). The Logs page and the forwarding read both.
- The rules of pfBlockerNG's lists log to netlink group 2, which the Outpost reads, and never to Andaru's group 1. The log
  prefix names the action, the set, the side and the list's ID. A packet is logged by each Match list that matches it, and
  once by the list that decides on it.
- An entry has the feed and the entry of it that held the address when the packet came, from Core. The page calls a list by the name it
  has now, as it does a rule, and a deleted one by its set's. Core says `block` for what the list's rule drops (inbound) and
  for what it rejects (outbound). The API tells them apart by the entry's `PFB_DIRECTION`.
- **The names of clients** are in the platform document, those of static leases and DHCP clients, so entries have them only
  while a DNS service is configured (Core keeps the last ones until it restarts when that is removed). Interfaces have none there: the page names them itself.
- **Losses:** events that the kernel, the Outpost or Core drops in a flood are counted in Core's own messages (the source
  Andaru), not in the firewall log; what comes while the Outpost does not run is counted nowhere. What journald's rate limit drops shows there, as for Andaru's rules.
- The metrics listener adds pfBlockerNG's metrics to `/metrics`, as it is a part of the firewall (owner, 2026-12-31). The
  engine asks Core on each scrape. When Core does not answer, node_exporter's are served alone, and with node
  metrics off the answer is 502. The unit list of node_exporter's systemd collector gets both services then: it is a
  text of its own in the rendered files.
- A program that a check finds down, and another at least 30 s later still does, although a list or CrowdSec is on or pfB-DNS answers DNS, and an Update that fails as a whole or that Core does not take, are notifications, each
  raised once and cleared when it is right again. Neither says why: that is in the journal.
- **Lists and feeds that fail** are one notification, with a line for each list or feed that names it, its
  family and the first reason (Core may keep a script's failure beside a later download's), and one for each
  failure of what the lists share; one line takes the rest when they are more than a notification holds. The engine reads
  Core's `GetUpdateFailures` at each look, at most a minute apart, since country data gets old with no Update, and `GET /api/v1/pfblockerng/status` shows them too, with
  since when. A list keeps what it had where a failure says nothing else; the reasons that mean otherwise say so (some
  AS numbers resolved, a name taken, a set the firewall may not have taken). Each of Core's codes for a
  list has a text, and codes that mean the same to a person share one (`failures` in
  `internal/pfblockerng/failures.go`). The reason holds no URL, no header and no text of Core's or a server's, neither in
  the message nor in its arguments, because a feed's URL can hold a key: of Core's params only `status`, `kind`, `lines`
  and `skipped` are taken, as whole numbers in range or a known kind; one that does not read gives the code's text
  without it. `member_refused`, `rows_left_out`, `regex_feed_heavy` and `safesearch_row_refused` are no failure: the
  list is made and in force, and a person can do nothing about them; neither shows them. The notification is said again only
  when a line changes, not when only the time of a failure does.

## Gaps in pfBlockerNG, to close there

| Gap | Effect | Needed by |
| --- | --- | --- |
| `GetSchedule` keeps a feed's `lastSuccessfulCheck` by its ID | After its source changed, a feed shows the old source's last check until the next one | None |
| `GetSchedule` gives no `lastSuccessfulCheck` for a feed that only an `apply` or `manual` Update has downloaded | A new feed shows no check until its first scheduled one | Slice 5 |
| Core's API has no check for a list script or a hook ([pfBlockerNG#5714](https://github.com/pfBlockerNG/pfBlockerNG/issues/5714)) | Andaru runs `pfb-core --star-script` itself | None |
| Core's API says nothing of a hook that failed, was skipped or ran out of time: the Update succeeds, and only its log says so ([pfBlockerNG#5487](https://github.com/pfBlockerNG/pfBlockerNG/issues/5487)) | The status and the notification cannot show it. Core would need an outcome of each hook in `GetUpdate` (its point in time, its file name, and `completed`, `failed`, `timedOut` or `skipped`), or such failures in `GetUpdateFailures` with codes of their own and no text | Hooks |
| Not of pfBlockerNG: Andaru gives a hook no stored credentials yet. Core gives a Starlark hook the credential sets its row names (`credentialSets`) and hides their values in its logs; Andaru writes each row's `credentialSets` empty | A hook that needs a secret has it in its text, which the texts leave to the administrator | Hooks |
| Core may later use a newer feeds bundle than the image's, while Andaru's check of the settings gives a list script the image's scripts only. A feed may name any of them | A list script that loads a script new in that bundle is refused, and one that loads a script gone from it is accepted and fails at the Update | None |
| The same newer bundle can give a predefined feed another credential set. Core's check of the settings knows the image's bundle only, and Andaru gives Core only the sets that saved feeds name | The feed fails at its Update until it is saved with the new set, and the check can refuse that save for the old one. A version of one's own of the feed works meanwhile, and so does the feed with the next image | None |
| With a settings file, a group without a `listClass` takes `none`: the check passes without naming its set, and an Update succeeds without filling it, or empties it if it was filled | Andaru has to write `deny`, `permit`, `match` or `native` for every IP group | Slice 4 |
| [pfBlockerNG#5093](https://github.com/pfBlockerNG/pfBlockerNG/issues/5093): Core opened no SPOA listener when it reached its Outpost over a socket, as here; only pfSense's Outpost bound one | Closed: Core has a flag for a Unix socket that it opens itself, with a group that may connect, and Andaru starts it with both | Slice 12 |
| [pfBlockerNG#6791](https://github.com/pfBlockerNG/pfBlockerNG/issues/6791): a first TOP1M download that fails ends the whole Update | No change to a group takes effect, IP groups included, until TOP1M downloads or is off. The text of the failure says so | Slice 9 |
| [pfBlockerNG#4830](https://github.com/pfBlockerNG/pfBlockerNG/issues/4830): counts of deleted DNS groups stay | Old rows in the statistics | Slice 9 |
| [pfBlockerNG#4299](https://github.com/pfBlockerNG/pfBlockerNG/issues/4299), [pfBlockerNG#4300](https://github.com/pfBlockerNG/pfBlockerNG/issues/4300): no trace yet | No answer to "why is this blocked?" | Slice 11 |

## Slices

Each is a pull request that leaves `main` working.

| # | Holds | A person sees |
| --- | --- | --- |
| 1 | The table is listed without its elements | Nothing |
| 2 | Both programs in the image, units, users, sandboxes. Neither starts before there is a settings file | Nothing |
| 3 | The filter declares the sets, fills them under the lock, and has the rules and counters, without options for each list | Nothing |
| 4 | In four pull requests: 4a up to `AndaruServices`; 4b-1 the rest and the administrator's own scripts; 4b-2 a newer Core, its checks in the user's language, and lists that fail; the hooks in a pull request of their own. IP lists in the configuration and the API, the settings file, the check, the protocol, ports, other side and interfaces of each list, `andaru realize` starting and stopping both programs, both units in `AndaruServices`; the engine's client for Core's API, Updates, notifications | API and CLI |
| 5 | The pfBlockerNG menu with General, IP, Update and Feeds: the catalog of known feeds, own lists, when they update, the entries and hits of each; the rules on the Rules page | IP lists work |
| 6 | In three pull requests: 6a the address filter, reputation without countries and Kill States; 6b GeoIP, with the countries of reputation; 6c temporary unlocks | Countries, exceptions |
| 7 | pfB-DNS takes port 53, and Network > DNS says so; the platform document; the `dns` log namespace, without which Core does not host DNS | The same DNS, answered by pfB-DNS |
| 8 | Logging of the lists' rules, with the names of list, interface and client | List hits in the firewall log |
| 9 | DNS blocking: lists, category blacklists (UT1), whitelist, SafeSearch; the DNS log | DNS blocking works |
| 10 | Metrics; DNS over TLS, HTTPS and QUIC to clients | Encrypted DNS |
| 11 | The traffic simulator and the explanations on the other pages, as described in #112 | "Why is this blocked?" |
| 12 | CrowdSec: its sets, settings, status and key; HAProxy asks Core over SPOA, with the HAProxy add-on's side in `andaru-project/addons` | CrowdSec decisions block; HAProxy refuses listed clients |
| 13 | Users, User Groups and DNS policies with Schedules, once pfBlockerNG has them | Rules per person and time |

Slices 1 and 2 do not depend on each other. Slice 7 needs only slices 2 and 4. Slice 8 needs 7, because
Core takes firewall events only when it is started with `--dns-host`. It needs no DNS service to be configured.
Slice 12 needs only slices 3 and 4.

**Proof.** Unit tests and golden files for each slice, and the root suite for the sets, the lock and a load during a
refill. One real boot in the VM gate after slice 4 and one after slice 7, with SELinux enforcing.
Slice 12 tries HAProxy against the mounted socket.

## Decided by the owner on 2026-12-20

- **The place of the list rules:** first by default, with a setting to change it.
- **pfBlockerNG has its own menu item,** with the pages it has on pfSense, and the DNS server's settings stay in
  Network > DNS.
- **A fresh box blocks nothing:** no list is on until the administrator picks one.
- **Nothing that Core already does is left out:** CrowdSec, the HAProxy connection, reputation and the category blacklists
  are in the slices above. Hooks are in again too, Starlark only (see [Settings](#settings)).
- **A rule's Schedule has a switch for open connections:** cut by default.
- **HAProxy uses a Unix socket, and local feeds work.**
- **An administrator's own list scripts are Starlark only.** Andaru has no older scripts to carry over.

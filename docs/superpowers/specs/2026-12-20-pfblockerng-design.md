# pfBlockerNG as a part of Andaru

Status: proposed on 2026-12-20.
Issue: [#112](https://github.com/andaru-project/andaru/issues/112). pfBlockerNG's side:
[pfBlockerNG/pfBlockerNG#4739](https://github.com/pfBlockerNG/pfBlockerNG/issues/4739), done but for the gaps below.

Read at `1cda9ad0` (Andaru) and `e4cf1f136` (pfBlockerNG's `devel`). Nothing here was run, except where it says so.
Slices 1 to 3, 4a to 4b-2 of [slice 4](#slices), the hooks, and slices 5 and 6 are built.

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
| Writes | `/var/lib/pfblockerng/core` | `/var/lib/pfblockerng/sets` |
| Reached by | the engine and the Outpost, over a Unix socket | Core, over a Unix socket |

- **Build.** A stage of `image/Containerfile` builds both from a pinned commit of pfBlockerNG, and copies the data Core
  ships (`share`, the list scripts) to `/usr/lib/pfblockerng`: Core in `bin`, its data in `share`, where Core looks
  for it. The pin is raised by a pull request. Apache-2.0 code may be part of an AGPL-3.0 image; the image carries its
  licence file.
- **The engine is the only client for people.** The browser never reaches Core. The engine checks the user's rights,
  asks, and translates.
- **The two users have fixed numbers** in `packaging/sysusers.d`, because `--allow-uid` and `--core-uid` take numbers.
- **Both units start only when the settings file exists** (`ConditionPathExists`), since Core ends at once without one.
  `andaru realize` starts them in each apply, after it has placed the file, and waits until each answers: Core to a call
  of its API, and of the Outpost the kernel's list of sockets says that it listens, as it talks to Core's user only and
  logs any other that connects. A start that fails fails the apply. While both run, they are left running, also when the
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

1. **On a save and in the preflight**, `pfb-core --check-settings --current-settings` judges the rendered document. Its
   `sets` list is what the renderer declares. Andaru never works out a set's name itself. The current settings are always
   passed, as `{}` when none are in force, or when a newer Core no longer reads those that are. A restored backup and a
   configuration from another box are judged by the preflight alone. Their shape is not that of the settings file, which wraps the values and
   carries `format` and a revision above 0: the render makes both.
2. **The result of that check** goes into the render's input beside the facts of the host, so that the renderer does not
   run the program itself.
3. **Secrets** (feed keys, the MaxMind key) stay in Andaru's secret store and are references in the configuration. Only
   the rendered file has the values. It is readable by Core alone and treated as the add-ons' secret files are.
4. **`andaru realize` sends `SettingsChanged`** once the file is placed, in an apply and in a rollback. The engine cannot
   be the one: the timer that rolls back an unconfirmed apply runs without it.
5. **Then an Update has to run.** With a settings file, Core holds no mark that a change waits. The engine keeps the
   revision that the last successful Update applied, and asks for an [Update](#updates) at the next quarter hour while it
   differs. The page shows the wait, with an "Update now" button.
6. **The engine asks for no Update until the apply is confirmed,** and the button waits too. The sets' files are in no
   generation, so an Update before that would leave the new content under the old rules after a rollback. An Update that
   Core's own schedule starts in that window can still do so. The revisions then differ, and step 5 puts it right.

A new list therefore matches nothing until its first Update. The page says so on the list itself. Rules change at the
apply and contents at the Update, so a new list with the name of a deleted one starts with the old one's content.

**List scripts.** A list can name a script that changes its feeds' text before it is read. pfBlockerNG's own come with the image. An
administrator's own are Starlark only: shell and Python scripts would run as programs on the firewall. Andaru's
configuration holds them, so a backup has them too. The engine refuses any name but `*.star` and hands them to Core.

**Hooks** (owner, 2026-12-20) are Starlark only. They run around an Update in Core, as its user. They may make web
requests with `http` and may not start programs with `run()` (owner, 2026-12-22), which pfSense allows (pfBlockerNG
`6a2e5f90e`). No other kind is accepted. Andaru's configuration holds them, and `andaru realize`
writes them to `/run/pfblockerng/hooks`, which Core can read and not change ([Hooks](#hooks)).

### Hooks

**A hook** (`pfblockerng.hooks`, `/api/v1/config/pfblockerng/hooks`) has a `name`, its file name, which says when it runs:
`hook_pre_….star` before an Update builds the lists, `hook_post_….star` after it applied them; a `description`, its
`content`, a `timeout` of 1 to 3,600 seconds, and `enabled`. Up to 32 of at most 65,536 characters each. The name is the
only place that says when, as it is in Core's own check. The hooks are a list with an order, as the IP lists are, and
those of a point in time run one after another in it.

- **They run only while a list is on.** Without one there is no settings file, so Core does not run, and nothing runs a hook.
  `pre` hooks run only when an Update builds something, `post` hooks only after an apply that succeeded: a `post` hook is
  no alarm for a failed Update, and an Update can still fail after it.
- **A save and the preflight load each hook** with Core's own interpreter, as they load list scripts, and look for its
  `hook(ctx)`, from a folder of the hooks alone: Core resolves a hook's `load()` in the hooks' folder. The check runs as the
  engine, which is root, so it gives a hook no `http`: a hook that uses it at its top level, which Core would run, does
  not load. One that names its own `http` does not load either. It gives a hook no `run()` either, so one that names
  `run`, in its `hook(ctx)` or anywhere else, does not load: [Hooks start no program](#hooks-start-no-program). The
  check sees that `hook` is defined, not its parameters, as that needs a call: `def hook():` is saved and fails at each
  run.
- **The document's `hooks.rows`** has a row for each, in the list's order, with `when` from its name. Its description stays
  out, as it does for the lists.
- **The revision does not follow the hooks.** The engine asks for an Update while the lists are not made from the revision
  that is placed, and a hook changes nothing of them: Core reads the rows and the files at each Update, and a changed file
  of the same name needs not even a `SettingsChanged`. Core takes a document whose values changed at the same revision.
  An apply that changes only a hook therefore asks for no Update, unless one runs or ends around the time of the apply: one
  more may follow it then.
- **An Update around an apply:** Core reads the rows at an Update's start and each file when it runs it, so an Update that
  runs during an apply or a rollback can run a new text by the old rows. One that Core's schedule starts while an apply
  waits for its confirmation runs the new hooks, and a rollback does not take back what they did.
- **`andaru realize` writes each hook** to `/run/pfblockerng/hooks/<name>`, root's, mode 0640 and of Core's group, in an
  apply and in a rollback, and removes those that are gone. Core reads the folder from `--hook-dir`.
- **Core judges each file** as pfBlockerNG's `hookfile` does, and runs `pfb-core --star-script --hook` as its own child,
  as its user and in its sandbox. Tried with Core at the image's pin, in an Update with four hooks: the two `pre` hooks and
  the first `post` hook ran in order; one that calls `fail()` and one past its timeout, whose program was ended with it,
  were logged, and the next one ran.
- **A hook that fails is in the log alone.** The Update's `result` stays `success`, and `GetUpdateFailures` has nothing of
  it (tried): the status and the notification cannot show it. Only the Update's log (`GetUpdate`'s `log`) and the journal
  say `exited non-zero` or `TIMED OUT`, and Andaru reads no log text. See [the gaps](#gaps-in-pfblockerng-to-close-there).
- **A hook's text is no place for secrets:** whoever may read the configuration reads it, and history and backups keep it.
  A secret written into a hook is the administrator's own responsibility. A hook cannot use the stored credentials yet
  ([the gaps](#gaps-in-pfblockerng-to-close-there)).

#### Hooks start no program

**Decision** (owner, 2026-12-22): on Andaru a hook may make web requests with `http`, and may not start programs with
`run()`. A program it started could read the settings file, with the feeds' keys and the proxy's password. pfSense keeps
both.

- **A save and the preflight refuse a hook that names `run`,** in its `hook(ctx)` or at its top level, with its own text: hooks on Andaru cannot start programs with `run()`, and can make web requests with `http`. The check
  leaves the name out (`hookShim` in `internal/pfblockerng/check.go`), so Starlark's resolver refuses the hook before it
  runs, as it refuses any name it does not know. The text is chosen by that refusal (`undefined: run`, at a line and
  column of the hook's own file), never by the word in the hook: `run` in a comment or a text loads, and so does a hook
  that defines its own `run`. A hook that only loads one that names `run` keeps the text of a hook that does not load.
- **Nothing else reaches `run()`** (read in Core's interpreter at the image's pin). Starlark has no `eval`, no globals
  object and no attribute that holds a builtin of the module's: `getattr` reaches only the members of a value, and the
  only module besides `http` is `json`. A hook's `load()` takes a bare `.star` name in the hooks' folder alone, which
  only `andaru realize` writes, and which holds only hooks the check judged. A list script is loaded without `run()`.
- **`http` reads no local file and no socket of the box's own** (tried with Core at the image's pin). It is Go's
  `http.DefaultClient`: `file://` and `unix://` fail with `unsupported protocol scheme`, and so does a redirect to
  `file://`. It reaches every TCP service the box and its networks serve, its own loopback and the management web UI
  included, as any client there does; Core's API is a Unix socket, which it cannot reach.
- Core itself would still offer `run()` to a hook that the configuration did not judge, which `andaru realize` never
  places.

**What `run()` could do:** a program that `run()` starts is Core's user in Core's sandbox: it could read the settings file
with the feeds' keys, write Core's state, put a socket of its own in place of Core's API socket, and send the Outpost
jobs as Core (tried with the unit's sandbox). It could not gain root, change a hook or touch the firewall's sets itself.

**Local `file://` feeds** are supported, from a list of allowed folders (owner, 2026-12-20). Andaru has one:
`/var/lib/pfblockerng/feeds`, which is root's. The URL of a list is `file:///var/lib/pfblockerng/feeds/<name>`, and the
file has to be one that everybody may read.

### The configuration of the IP lists

The section `pfblockerng` of the saved configuration holds four collections and one object. Each has the API, the rights,
the history and the CLI of every other object: `/api/v1/config/pfblockerng/ipLists`, `…/scripts`, `…/hooks`,
`…/credentials` and `…/ipSettings`.

**A list** (`pfblockerng.ipLists`) is one group of Core's, in `feeds/ipv4` or `feeds/ipv6`:

| Field | Core's | Notes |
| --- | --- | --- |
| `name` | `name` | 1 to 24 of `0-9A-Za-z_`, once for each family, as the set's name holds it. `DNSBLIP` and the names of the continents are Core's own |
| `description` | None | For the administrator |
| `enabled` | `action`: `Disabled` | A list that is on needs a feed that is on, a country, or entries |
| `family` | The projection | `ipv4`, `ipv6` |
| `action` | `action`, `listClass` | `deny`, `permit`, `match`, or `alias`, which has no rule. A `deny` whose rule is narrowed is `Alias_Deny` for Core, see below |
| `contents` | `listClass` | Of an `alias` only: what Core prepares it as, `deny`, `permit`, `match` or `native`. Left out: `native`, the list as it is |
| `inbound`, `outbound` | The direction in `action` | Each is the rule of one direction; one of the two is needed, and none for an `alias` |
| `update` | `updateFrequency`, `schedule.groups` | `every`: `never`, `1h`, `2h`, `3h`, `4h`, `6h`, `8h`, `12h`, `daily`, `weekly`; `at`: a weekday (1 is Monday), hour and quarter hour of its own |
| `downloadFrom` | `bindAddress` | An IP address of the box. Core uses it for every download but `rsync` |
| `suppressionLimit` | `suppressionCidr` | Of an IPv4 list only, whatever its action: the widest network its feeds may bring, 1 to 32, in place of `suppressionLimitV4` (below). Left out: that one |
| `killStates` | `statesRemoval` | Whether Kill States ends the connections of the list's addresses. Left out: yes. Core never does it for a list that is `Alias_Deny` for it (below) |
| `script` | `preScript` | What changes a download before it is read: the ID of a script of the administrator's own, or the file name of one that pfBlockerNG ships |
| `entries`, `resolveEntries` | `customList`, `whoisConvert` | The text typed by hand; whether it holds domains and AS numbers to look up |
| `feeds` | `feeds` | See below |
| `countries` | `feeds`: one for each, `format` `geoip` | Two-letter codes, see [Countries](#countries) |

The rule of a direction (`inbound`, `outbound`) is Andaru's own, as Core does not know it. All of its parts can be left out:
`zones` (the interfaces; none means every uplink), `addresses` and `not` (the other side: address aliases and literals),
and `ports` (port aliases and literals, which hold the protocol, as in a firewall rule).

A feed has a `name` (Core's `header`, once for each family, and not `<list>_custom`, which is the feed that Core makes of a
list's `entries`), a `source` (`url`: a URL, a domain or an AS number), a
`format` (`auto`, `regex`, `whois`, `asn`, `rsync`), a `state` (`enabled`, `disabled`, `hold`, `flex`), and how it uses
a set of credentials: `credential`, `userField`, `passwordField` and `headers`. `{field}` in the source or in a header's
value stands for one of the set's values.

**A script** (`pfblockerng.scripts`) is a list script of the administrator's own, in Starlark: a `name`, which is its file
name (`ip_pre_….star`), a `description` and its `content`. Up to 32 of at
most 65,536 characters each. They are in the configuration, so backups and the history have them. One that a list names cannot be
deleted.

- **Andaru has no `postScript`.** Core reads the download into the list first and then runs such a script on a copy of
  the download, which it drops afterwards: a Starlark one cannot add to the list (tried in slice 4b-1). It can only empty
  it: when its copy holds no line but comments, and the list has no entry, Core publishes the list empty where it would
  have kept the last one (Core at the image's pin). The document states Core's `postScript` empty.
- **A name that starts with `ip_pre_pfB_`, in any letter case, is refused.** pfBlockerNG keeps those for the scripts it
  ships, now and later (`ip_pre_pfB_AWS_EU.star`, `ip_pre_pfB_ProjectHoneyPot.star`), and Core refuses to save such a
  script.
- **A save and the preflight run each script's top level** in `pfb-core --star-script`, Core's own interpreter, and look for
  its `transform`. Core's API has no check, and would find a mistake only in an Update, where the list stays as it was: its
  failure says that the script failed, and only the log says why. What a script does with a list's text is not tried.
- **Every script is in the settings' revision,** also one that no list names: a script may load another one.

**Credentials** (`pfblockerng.credentials`) are Core's credential sets: a name, and `secrets`, the references to the
stored secrets by field, as a dynamic DNS entry has them. Core signs in with a set over http and https only, so the user
and password of an `ftp` feed go into the feed's own `credentials`. It signs in to no `rsync` server: such a feed takes no
credentials.

**The settings of all IP lists** (`pfblockerng.ipSettings`):

| Field | Core's |
| --- | --- |
| `place`: `listsFirst`, `ownBeforeDeny`, `ownFirst` | None: [Their place](#the-firewall) |
| `combined`: `deny`, `permit`, `match`, `native` | `policy/ip.aggregates`: a set with all lists of that class. A rule names it as `combined:deny` |
| `scheduledUpdates`, `updateAt` | `schedule`: `scheduledUpdates`, `weekday`, `hour`, `minute` |
| `applyWindow`, `maxFailures`, `checkText` | `ingest`: `applyWindow`, `skipFeedLimit`, `feedSanity` |
| `blockPrivateHosts`, `allowedHosts` | `ingest`: `feedHostFilter`, `feedHostAllowlist` |
| `proxy`: `url`, `username`, `password` | `ingest`: `proxyUrl`, `proxyUser`, `proxyPassword` |
| `ipinfoToken` | `extras.ipinfoToken`, for AS numbers |
| `maxmind`: `account`, `licenseKey` | `extras`: `maxmindAccount`, `maxmindKey`. Both or neither; the key is a stored secret |
| `suppression`, `suppressionLimitV4`, `suppressionLimitV6` | `ingest`: `suppression`, `suppressionCidrV4` (1 to 17), `suppressionCidrV6` (1 to 64). Left out: no limit |
| `suppressed`: `address`, `description` | `policy/ip`: `suppressionV4`, `suppressionV6`, each address as the network it is in (`cidr`). One list for both families, an address or a network of IPv4 /8 to /32 or IPv6 /32 to /128 |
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
- **Suppression** works on what feeds bring, and never exempts an address typed in a list's own entries. While it is on,
  Core takes entries that are private or reserved addresses out of the feeds of every list, also Permit, Match and Alias
  ones (a wider public network that holds some stays whole), and a
  feed's network wider than the limit becomes the address it was written with (`2a03:1234:5678::/20` becomes
  `2a03:1234:5678::`). The `suppressed` addresses it takes out only of lists that block: Deny lists, also an
  `Alias_Deny` one, and Alias lists whose combined list is Deny. A limit set while suppression is off does nothing. A
  list's own limit (`suppressionLimit`) acts on any IPv4 list.
- **Reputation** works on IPv4 lists that block. Max counts the entries of each feed in a /24 after Core merged
  neighboring ones: 81.2.69.1 to 81.2.69.7 are three. A list's own entries are a feed of their own for it. pMax counts
  across lists and blocks the /24; deduplication may leave it in one of them. dMax counts across lists too, but leaves a
  /24 of an excluded country alone, as Max does; pMax does not look at countries. Max acts first, then dMax, then pMax.
  dMax blocks nothing without country data, and Max then blocks also in excluded countries; IP › Reputation says so while
  no access is saved and after the data failed. All were tried with Core.
- **Kill States:** after each Update that applied the lists, also when no list's content changed, the Outpost ends every
  connection, in either direction, of the addresses of the Deny lists whose `killStates` is on. It never ends one of an
  address of the box's own networks, a private or reserved address, a `suppressed` one, or one typed in a Permit list's
  own entries, even when a Deny list holds it. The countries and feeds of a Permit list exempt nothing. It never
  includes an `Alias_Deny`, an Alias, a Permit, a Match or a combined list (tried with Core).
- **The document is there only while a list is on.** Lists that are off are in it too, as `Disabled`.
- **The revision is made from the document without its secrets, and their names and versions,** so the same
  configuration gives the same file, and another value of a secret another revision. The values themselves are not in
  it: Core logs the revision and a preview shows it, and a weak password could be guessed from it.
- **Deduplication and CIDR aggregation are always on** and no setting (owner, 2026-12-20): `dedup` and `aggregate` are
  written as true. nftables keeps a set as ranges anyway.
- **The lists have an order,** which the administrator sets: Core keeps an address that several Deny lists hold in the
  first of them.
- **A Deny list with a narrowed rule goes to Core as `Alias_Deny`** with the class `deny`: one with zones, addresses, `not`
  or ports on either of its directions. From pfBlockerNG#5119 on, Core takes an address out of a list only when an earlier
  one blocks it in at least the same directions, and it cannot know what Andaru's rule leaves out. As an alias list, it
  stands in for no other list and no other list for it. The set's name, its class and Andaru's rules stay the same.
- **Refused before Core sees it:** what the tables above exclude, references to what is not there, and a credential field
  that its set does not have, which Core would find only at the download. Everything else is Core's to judge.
- **Refused on Core's answer:** what it refuses, and a list that it names no set for, as its name is that of a combined one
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

### Countries

A country is an input of a list, beside its feeds and its own entries, and never a list of its own: Andaru does not use
pfSense's nine lists of continents (Core's `feeds/geoip` stays off). A list may hold countries of several continents, and a
country may be in several lists.

- **A country is its two-letter code** (`DE`, and `XK` for Kosovo), in `countries` and in `reputation.excludedCountries`.
  Nothing of MaxMind's is stored, so another provider ([#291](https://github.com/andaru-project/andaru/issues/291)) can
  take its place. Continents are not stored either: the page only sorts by them.
- **The table of codes and continents** is Core's (`go/pfb_core/geoip/countries.json` at the image's pin), copied into the
  image as the catalog of feeds is and read by a test in the image's build. The engine serves it
  (`GET /api/v1/pfblockerng/countries`). The browser names the countries (`Intl.DisplayNames`); the continents have texts,
  as Chromium has no names for them. A save refuses a code that the table lacks (`UK`), as Core takes any and finds no
  data for it in each Update; while the table does not read, none is refused. Notifications name a country by its code, as
  Go has no names: up to five countries of a list that fail alike, and the number of more.
- **Core gets a feed for each,** `<list>_country_<code>`, after the administrator's feeds. Those names are taken, and nobody
  sees them: a failure names the countries, and one line takes all countries of a list that fail alike.
- **The data** comes from MaxMind's GeoLite2, with the account ID and license key on IP › GeoIP. Core downloads it in the
  first Update after the access is there, also when only Reputation needs it, and from then on looks for new data once a
  day, also while scheduled Updates are off. A list then follows it, also one that is never updated.
- **Without data a country is empty** and says so on its list; the rest of the list works, and nothing is blocked that
  should not be, but for the /24s of excluded countries under Max (gaps). A save is not refused for a missing access. A download that fails, or an access that is removed, leaves
  the data and the lists as they are. A failed daily check is tried again the next day; without any data, each Update tries.
- **A changed license key is not tried while there is data,** until the next daily check. IP › GeoIP shows when a daily
  check last worked, while an access is saved, as Core counts a check that asked nothing too, and why the last one did not. Core records no time for the first download.
- **Like a feed** (tried with Core): suppressed addresses are taken out where the list blocks, an earlier Deny list keeps an
  address that a later one holds too, the list's script runs on the country's networks, and Max, dMax and pMax count
  them. Kill States ends its connections too, which was read in Core and not tried. The limit of all lists does not touch
  a country, but the list's own does (gaps).
- **Size,** measured with made-up data of the United States' size, 175,000 IPv4 and 132,000 IPv6 networks: the first Update
  took 7 s with the download, later ones 1 to 5 s. Core used 219 MB at most, the Outpost 61 MB, and `nft` loaded both
  sets in 2 s with 198 MB. The two files hold 5 MB of the 64 MiB that a load of the filter reads,
  so about a dozen copies of such a country fit. Beyond them an apply is refused with a message that names the list, and
  the loaded filter stays with the lists it has; a boot or a rollback then loads the filter with empty lists
  ([below](#the-firewall)).

### Updates

Core reads its settings when `andaru realize` sends `SettingsChanged`, in an apply and in a rollback. It is not restarted for
them, so an Update that runs goes on. Only when Core or the Outpost does not run are both restarted, which ends one. Its lists change in an Update only, and the engine asks for that
(`internal/engine/pfblockerng.go`).

- **At the next quarter hour after the confirmation,** while Core's lists are not made from the settings that run. Never
  while an apply awaits its confirmation. "Update now" (`POST /api/v1/pfblockerng/update`) does the same at once, and when
  nothing waits, or the engine waits to try again after a failure, it downloads every feed again.
- **The engine asks for a `manual` Update and not for an `apply` one.** Tried with Core at the image's pin: an `apply` Update
  builds new lists and takes changed entries and actions, but leaves a list that was built before as it is when its script
  changed. A `manual` one for the IP lists runs the scripts again, without a download.
- **A changed source needs a download of all feeds** (`force: download`), as no other Update of the engine's follows it. The
  engine keeps a hash of each feed's source, and asks for the download when one differs from the configuration's, or when
  the content may come from another source since. A header's name and value are part of the source. Another value of a
  secret counts as another source where the secret is part of the address or of a header (`{field}`), and not where it
  only signs in. It asks again for the download while its Update fails as a whole, or Core
  does not run it: such an Update may not have reached a feed whose source changed, and Core keeps no failure of a feed it
  did not reach. One whose download failed is marked by Core, which downloads it again in any later Update.
- **A feed whose new source fails to download keeps the old one's entries.** The engine knows it from the failures
  (below), and says so. Core tries such a feed again by itself: it marks a feed whose download failed, and its scheduler
  starts a `retry` Update for it at a quarter hour with nothing else due, which asks the new source. An Update of Core's schedule asks
  it too, and so does one asked for without a download (tried with Core at the image's pin); an apply's Update does not,
  as it makes only what the apply changed. Core does not try it again while scheduled Updates are off (tried), and its
  schedule passes over a list that is never updated. Core counts a feed's failed downloads by the local calendar day:
  once they reach `maxFailures`, an Update of its schedule drops the mark without asking, which ends the retries. One
  asked for without a download does not look at the count and still asks the marked feed once more (tried), and one that
  downloads every feed asks it again. `maxFailures` 0 sets no limit. While scheduled Updates are off, the engine asks again itself: an Update
  after its own that succeeded with such a feed counts as one that did not, so the next one waits as after a failure,
  and it downloads only what failed. Until then the status says that a change waits (`waiting`), as the lists
  are not yet what the settings say. Such an Update downloads the feed also when its list is never updated (tried). A
  feed whose download worked but that failed after it, such as at its script or as no list, has no mark, so the engine's
  next ask downloads every feed, also when the Update that got the new source did not download (tried). Not for a list
  that is never updated: a download of every feed passes over it, and an Update without one gets its feed while it has
  no list yet (tried). Each ask waits longer, up to a day. With `maxFailures` above 0 the engine asks
  at most that many times for the same settings, as Core would download the feed no more that day, and then stops until
  the next change or "Update now": the change no longer counts as waiting, and only the failure, in the status and the
  notification, says that the feed has the old source's entries. The engine counts its own tries, not Core's count of
  the day, so after a day's end it does not start again by itself. A list that is never updated is downloaded only by an
  Update asked for without a download, while it has no list yet or its download failed, and by an apply's Update while
  it has none yet. An Update that
  downloads every feed, "Update now" too, passes over it, so its changed source is downloaded by none, which the gaps
  below say. A list or a feed that is off has no source, as Core drops its
  content.
- **A feed on `hold` keeps the list it has,** also when its source changed and in an Update that downloads: Core downloads such a
  feed once. With a script, its old download is read again. When the feed is turned on again, the new source comes with
  an "Update now" that downloads (tried), or once Core's own schedule finds the download changed.
- **One feed that fails does not make the Update fail,** also not when it is the only one: Core's result is `success` (tried).
  The list keeps what it had.
- **After an Update of the engine's own that does not count,** it waits longer each time: until the next quarter hour, then
  30 minutes, 1, 2, 4 and 8 hours, and from then on a day. Providers shut out a box that asks too often. Other settings,
  "Update now" and an Update that counts start anew.
- **Which revision an Update applied:** Core's API does not say. The engine keeps which settings file was there when it
  asked. If the same one is there when the Update has ended with success, that is what the lists are made from. If another
  was placed meanwhile, as by a rollback, it is unknown, and the engine asks again, without a longer wait if the Update
  ended with success. It tells the files apart by their times
  and compares these with no clock. Only the waits after a failure use the clock: one that is set back by less than a day can lengthen a
  wait by that time, and one set back by more ends it. The engine keeps all this in
  `pfblockerng-state.json` in its state folder, so it outlasts a restart.
- **Core's own Updates** by its schedule go on beside this. They change nothing of what was applied, also when they fail, and
  do not count for a change that waits. Only if the settings file changed around one, what the lists are made from is
  unknown.
- **While another Update runs (`conflict`), or Core does not answer,** the Update is asked for as soon as that is over.
- **When Core refuses the scripts or the Update,** the next try is at the next quarter hour. After three quarter hours in a
  row at which it refused or did not answer, a notification says so.
- **When Core knows of no Update at all,** its state was deleted, and everything waits again.
- **The scripts** go to Core before each Update that the engine asks for, and are compared at each quarter hour at which it may ask
  (`ListListScripts`, `ReadListScript`). One that is missing, differs or is too many is put right, and an Update follows.
- **A list's file that does not read** gets an Update at once, which writes it again: after an apply that it refused, and
  while the sets are empty because of it. Once for each such apply and for each time the sets are empty. A file that is too
  large, or whose lock is taken, gets none. Afterwards the sets are loaded without waiting for the next try, and the
  administrator applies again. It cannot help when pfBlockerNG is off and a damaged file of earlier is there when
  it is turned on: no Core runs then.
- **`GET /api/v1/pfblockerng/status`** (`andaru ctl pfblockerng`) shows whether both programs run, the last Update, whether a
  change waits and until when, each feed's last successful check and that of the country data, and the lists, feeds and
  countries that failed, with the reason, since when, and whether a feed has its old source's entries (`oldSource`).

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
- **A list's own entries are not opened,** as a suppression never exempts them. Core refuses a row for such a set. The
  engine then refuses the whole unlock and names the lists to look in: opening the other lists alone would show an address
  as unlocked that stays blocked. An own entry that a feed of the same list holds too, or a feed of an earlier list that
  blocks the same directions, counts as the feed's once Core has removed duplicates
  ([pfBlockerNG#5119](https://github.com/pfBlockerNG/pfBlockerNG/issues/5119)), so such an address can be unlocked.
- **While the lists change,** Core may refuse an unlock with no own entry to name, for example when a list was switched
  off and its Update is still to come. The same goes for any change while Core has not made an earlier one: the
  row of another address may be what it refuses. The answer then says that nothing was changed, and to try again in a
  few minutes.
- **A limit:** an address that becomes an own entry during its unlock is blocked again at the next Update. Core keeps its
  row, so the page shows the address as unlocked until the end. That is Core's to change.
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

- The load holds the lock `/var/lib/pfblockerng/sets/lock` from before it reads the files until `nft` returns. It takes the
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
- **Each list has the rule options it has on pfSense:** protocol, ports, the other side's addresses and the interfaces
  from slice 4 on, and logging from slice 8 on. They are in Andaru's configuration, as Core does not know them.
- **A rule's `addresses` and `ports` are compared with the packet after NAT,** as those of own rules are: an inbound rule
  for a forwarded port names the internal address and port. Source NAT comes later, so an outbound rule names the sender's own
  address.

**CrowdSec** uses the same files, lock, counters and kind of rule as the lists. Two things differ: Core changes its sets as
decisions arrive, without an Update, and `--check-settings` does not name them, so Andaru declares them when CrowdSec is on.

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
  outgoing traffic. The page says so beside the setting.
- Match rules only count, and log from slice 8 on, so they stand first with every setting.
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
- **The Outpost fills a set over netlink** at the image's pin, and no longer reads the other sets. Measured in slice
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
| IP | General, IPv4, IPv6, GeoIP, Reputation, CrowdSec |
| DNS | General, Status, DNSBL, DNSBL Groups, DNSBL Category, DNSBL SafeSearch |
| Update | None |
| Reports | Unified, Alerts, IP Block Stats, IP Permit Stats, IP Match Stats, DNS Reply, DNS Reply Stats, DNSBL Block Stats |
| Feeds | IPv4, IPv6, DNSBL, Credentials |

- **Left out:** Logs, as the entries are in System > Logs, and Sync and Software, as Andaru does both itself.
- **Network > DNS stays** the place of the DNS server's own settings: upstream servers, local names, and encrypted DNS to
  clients. Every box needs them, also one that blocks nothing. From slice 7 on, a note at the top of that page says
  "Powered by pfB-DNS" (owner, 2026-12-20), translated as every other text is. pfBlockerNG > DNS holds the blocking and
  links there for the rest.
- **Firewall > Rules** shows the lists' rules in their place and links to pfBlockerNG. Schedules and aliases stay under
  Firewall, as the administrator's own rules use them too.
- **Feeds** shows pfBlockerNG's catalog of known feeds (`pfblockerng_feeds.json` at the image's pin, copied into the
  image with its `i18n` folder; no copy is kept by hand). The engine serves its IPv4 and IPv6 groups and the credentials
  they need (`GET /api/v1/pfblockerng/catalog`), reduced to what the page shows. A file that is missing or of another
  form is a 503, and the rest of the page works without it; the image's build reads the pinned file the same way, so a
  pin it cannot read fails there. A feed is found in a list by its source, as pfSense finds it: a past address of the
  feed is the feed, http and https apart are the feed (said so), and a value of credentials typed into the address
  stands for its field. A person adds a feed to a new or an existing list, or a group as a list: the list opens in the
  editor, filled in and not saved. A feed that a list has (by its source, or by its name, which is unique in a family),
  that its provider stopped, or whose credentials are not saved yet or lack a field it uses cannot be added; a group's list leaves such feeds
  out and names them, but for the discontinued ones, and a group with none left cannot be added. A list has one script,
  which reads all its feeds: a feed joins only a list whose script is its own, both none, or a list without feeds or
  entries, which takes the feed's. A group's list takes the script its feeds share, and updates as the group says. Credentials are
  found by the catalog's name of them, as pfSense keeps them, and the Credentials tab holds them all, with the providers
  that need an account and where one registers.
- **The catalog's texts.** Its credentials and their fields are `{"i18n": key}` with pfBlockerNG's own catalogs beside
  it, which the page resolves as an add-on's. A group's `description` and a feed's `info` are English: the page shows
  Andaru's own text of each known group by its name, and none for a group a newer pin adds until one is written. The
  names of providers, feeds and groups are names, never translated. A feed's `info` is not shown. Where it warns, the
  page has a note of its own for the feed: a very large feed (`LB_BL`), one that blocks harmless addresses
  (`Abuse_Feodo_C2_Agr`), and how often Q-Feeds' Community data changes.
- **Countries** are chosen in a list's editor: a search, and the continents with their countries, each continent as a whole or
  opened. A search shows the matches alone, below plain headings. IP › GeoIP holds only the access to the data. The table of lists says how many countries a list has.
- **Entries and hits** show beside each list on IP › IPv4 and IPv6, and beside the combined lists. Both come with the
  rule counters (`GET /api/v1/status/rule-counters`, `sets`): the renderer writes each set's list, its ID or
  `combined:<class>`, as the set's comment, so the realizer names the list of a set without working out its name.
  - **Entries** are the lines of the Outpost's file of the set (`/var/lib/pfblockerng/sets`), as the Outpost counts them
    itself; nothing lists the set's elements. Each read of the counters streams each file once, counting its lines.
    While the lists are empty every set holds 0 and no file is read; a set without a file holds 0; a file
    that is a link, not a plain file, over 64 MiB or unreadable is unknown, shown as such and never as 0.
  - **Hits** of a Deny or Permit list are its rule's, kept across loads and boots as an own rule's are. A Match list
    counts in its set's counter only, which a load starts again: the page says "since the rules were last loaded". An
    Alias list has no rule. There are no hits per feed: a set holds a list's feeds together.
- **Firewall › Rules** shows the lists' rules of the saved settings, read only, as one block before the own rules and
  one after, as their place sets: Match first, then Permit, then Deny, each in Core's order (the resource of the set,
  `ip-set/<name>/<family>`). Each row says the action, for each direction the zones, addresses and ports, what the firewall
  holds of the list (empty, or not loaded yet) and what it matched, and links to the list. An inbound Permit says that it only lets traffic through the firewall, and
  the block after the own rules says that the firewall's own connections meet the outbound lists first, as the
  renderer puts them. Lists that are off are not there, and the page is as before without lists. The traffic simulator says, while a list is on, that it does not know
  the lists' addresses.
- **Temporary unlocks** are the first section of IP › General, apart from the form of the settings, as they act at once. It
  shows each address with the lists that blocked it and the time left. A lasting exemption is a suppressed address,
  on the same page.
- **Users, User Groups and DNS policies** get the place that pfBlockerNG gives them on pfSense. It has no page for them yet.

## DNS

| Mode | pfB-DNS | Unbound |
| --- | --- | --- |
| Recursive | On port 53, asks Unbound | On loopback, with a PROXYv2 port |
| Forward | On port 53, asks the upstream servers | Not started |

- **An upstream keeps its settings:** DNS over TLS, its port and its TLS name are handed to Core, whose default is plain
  UDP.
- **Recursive mode never asks a public server.** Core falls back to Quad9, Cloudflare and Google when Unbound does not
  answer. Andaru's recursive mode promises that no outside resolver is used, so this has to be off.

- **The platform document** tells Core the addresses to listen on, the local domain, the static leases, the DHCP
  clients' names and who may ask. A helper of `andaru realize` writes it by a rename, and the engine sends
  `PlatformChanged`. It is in `/run`, placed at boot and by each apply, as the other files of a generation are. In Core's
  state folder, where Core looks today, the document of an unconfirmed generation would outlive a reboot.
- **What changes outside an apply** is written by the jobs that write Unbound's files today: the lease sync, and the sync
  of delegated prefixes.
- **An address that appears later** needs a `PlatformChanged`, for example once IPv6 has finished its check for
  duplicates. Unbound binds ahead of the address and Core does not. The address sync sends it for every DNS listener, also
  on a box with no DHCP and no delegated prefix, where it has nothing to do today.
- **Who may ask** is always written, as Core allows everyone when the section is missing. Core judges the client's address
  only, and Unbound also the address it asked. So the networks are listed as today, unless DNS is served on a delegated
  prefix or a virtual address, where every client that the filter lets through may ask today. Then everyone is allowed
  and the filter alone decides, for the other listeners too.
- **An apply waits** for pfB-DNS, as it waits for Unbound today. Both files are placed first. Then `SettingsChanged`
  answers with a generation, which `PlatformChanged` does not, and `GetDNSStatus` says what became of that one. With a DNS
  service it has to be `serving`, and every listener whose address the box has by now `listening`. Without one it has to be
  `stopped`. Otherwise the apply fails and rolls back.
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
  the same time zone. The box has no setting for one yet and needs it.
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
- The rules of pfBlockerNG's lists log to netlink group 2, which the Outpost reads, and never to Andaru's group 1.
- The metrics listener gains `/pfblockerng/metrics`. The engine asks Core on each scrape. The unit list of
  node_exporter's systemd collector gets both services then: it is a text of its own in the rendered files.
- A program that does not run for 30 s although a list is on, and an Update that fails as a whole or that Core does not take, are notifications, each
  raised once and cleared when it is right again. Neither says why: that is in the journal.
- **Lists and feeds that fail** are one notification, with a line for each list or feed that names the list, its
  family, the feed and the first reason (Core may keep a script's failure beside a later download's), and one for each
  failure of what the lists share; one line takes the rest when they are more than a notification holds. The engine reads
  Core's `GetUpdateFailures` once it has started, also while an Update runs, and after each Update, and `GET /api/v1/pfblockerng/status` shows them too, with
  since when. A list keeps what it had where a failure says nothing else; the reasons that mean otherwise say so (some
  AS numbers resolved, a script left out, a name taken, a set the firewall may not have taken). Each of Core's codes for an
  IP list has a text, and codes that mean the same to a person share one (`failures` in
  `internal/pfblockerng/failures.go`). The reason holds no URL, no header and no text of Core's or a server's, neither in
  the message nor in its arguments, because a feed's URL can hold a key: of Core's params only `status`, `kind`, `lines`
  and `skipped` are taken, as whole numbers in range or a known kind; one that does not read gives the code's text
  without it. `member_refused`, `rows_left_out` and `regex_feed_heavy` are no failure: the
  list is made and in force, and a person can do nothing about them; neither shows them. The notification is said again only
  when a line changes, not when only the time of a failure does.

## Gaps in pfBlockerNG, to close there

| Gap | Effect | Needed by |
| --- | --- | --- |
| `GetUpdate` does not say which revision of the settings an Update applied | The engine works it out from the settings file that was there before and after the Update | None |
| An `apply` Update leaves a list as it is when its script or its source changed | The engine asks for a `manual` one | None |
| Only a forced download of every feed follows a changed source, and not for a list that is never updated (`Never`) | One changed URL downloads all feeds again. On a list that is never updated it has no effect, and no failure says so | None |
| `GetSchedule` keeps a feed's `lastSuccessfulCheck` by its name | After its source changed, a feed shows the old source's last check until the next one | None |
| A list's own limit cuts a country's wide networks down to one address: with 16, Germany's 5.0.0.0/12 blocks only 5.0.0.0. The limit of all lists leaves countries alone | A list with countries and a limit of its own blocks much less than its countries | None |
| Without a country database, Max blocks whole /24s of the excluded countries too, and Core reports no failure of it | After a first download that failed, IP › Reputation can only say that country data may be missing | None |
| Max, dMax and pMax count a country's networks as listed addresses | A /24 that two countries share is blocked whole when the listed one has more networks in it than the limit | None |
| `GetSchedule` records no `lastSuccessfulCheck` for country data that a `manual` Update downloaded | IP › GeoIP shows no time until the first daily check | None |
| `GetSchedule` counts a daily check without a MaxMind access as successful, though it asked nothing | After the access is saved again, IP › GeoIP shows the time of that check until the next one | None |
| `GetSchedule` gives no `lastSuccessfulCheck` for a feed that only an `apply` or `manual` Update has downloaded | A new feed shows no check until its first scheduled one | Slice 5 |
| The catalog's group `description` and feed `info` are English, not `{"i18n": key}` as its credentials are | Andaru keeps its own text of each known group; a new group shows none until one is written | None |
| Core's API gives a set's number of entries only with its body, in the resources the Outpost fetches during an Update | The realizer counts the lines of the Outpost's file of each set | None |
| Core's API has no check for a list script | Andaru runs `pfb-core --star-script` itself | None |
| Core's API says nothing of a hook that failed, was skipped or ran out of time: the Update succeeds, and only its log says so ([pfBlockerNG#5487](https://github.com/pfBlockerNG/pfBlockerNG/issues/5487)) | The status and the notification cannot show it. Core would need an outcome of each hook in `GetUpdate` (its point in time, its file name, and `completed`, `failed`, `timedOut` or `skipped`), or such failures in `GetUpdateFailures` with codes of their own and no text | Hooks |
| Andaru gives a hook no stored credentials yet. Core gives a Starlark hook the credential sets its row names (`credentialSets`, [pfBlockerNG#5490](https://github.com/pfBlockerNG/pfBlockerNG/issues/5490), at the image's pin) and hides their values in its logs; Andaru writes each row's `credentialSets` empty | A hook that needs a secret has it in its text, which the texts leave to the administrator | Hooks |
| Core gives every Starlark hook `run()`, with no flag to refuse it | Andaru refuses it by the hooks it accepts ([Hooks start no program](#hooks-start-no-program)) | Hooks |
| `--check-settings` accepts a feed's set of credentials, and a list script, that do not exist | Andaru checks both itself, as Core finds out only at the download | None |
| Core signs in to no `rsync` server, and uses no chosen source address for one | Andaru refuses credentials for such a feed | None |
| With a settings file, a group without a `listClass` takes `none`: the check passes without naming its set, and an Update succeeds without filling it, or empties it if it was filled | Andaru has to write `deny`, `permit`, `match` or `native` for every IP group | Slice 4 |
| Core reads `dns_platform.json` in its state folder only | It needs a flag for the path | Slice 7 |
| In forward mode an unknown name of the local domain goes to the public server | Unbound answers "no such name" today; pfB-DNS has to do the same | Slice 7 |
| In recursive mode Core falls back to public resolvers, with no way to turn it off | Queries leave the box to servers nobody chose | Slice 7 |
| [pfBlockerNG#5093](https://github.com/pfBlockerNG/pfBlockerNG/issues/5093): Core opens no SPOA listener when it reaches its Outpost over a socket, as here; only pfSense's Outpost binds one | HAProxy cannot ask Core. Core gets a flag for a Unix socket that it opens itself, with a group that may connect | Slice 12 |
| [pfBlockerNG#4830](https://github.com/pfBlockerNG/pfBlockerNG/issues/4830): counts of deleted DNS groups stay | Old rows in the statistics | Slice 9 |
| [pfBlockerNG#4299](https://github.com/pfBlockerNG/pfBlockerNG/issues/4299), [pfBlockerNG#4300](https://github.com/pfBlockerNG/pfBlockerNG/issues/4300): no trace yet | No answer to "why is this blocked?" | Slice 11 |
| With `dns_platform.json` Core learns no MAC addresses, and notices show an ID where the administrator typed a name | A User known by a MAC address only matches no client; notices are hard to read | Slice 13 |

## Slices

Each is a pull request that leaves `main` working.

| # | Holds | A person sees |
| --- | --- | --- |
| 1 | The table is listed without its elements | Nothing |
| 2 | Both programs in the image, units, users, sandboxes. Neither starts before there is a settings file | Nothing |
| 3 | The filter declares the sets, fills them under the lock, and has the rules and counters, without options for each list | Nothing |
| 4 | In four pull requests: 4a up to `AndaruServices`; 4b-1 the rest and the administrator's own scripts; 4b-2 a newer Core, its checks in the user's language, and lists that fail; the hooks in a pull request of their own. IP lists in the configuration and the API, the settings file, the check, the protocol, ports, other side and interfaces of each list, `andaru realize` starting and stopping both programs, both units in `AndaruServices`; the engine's client for Core's API, Updates, notifications | API and CLI |
| 5 | The pfBlockerNG menu with General, IP, Update and Feeds: the catalog of known feeds, own lists, when they update, the entries and hits of each; the rules on the Rules page | IP lists work |
| 6 | In three pull requests: 6a suppression, reputation without countries and Kill States; 6b GeoIP, with the countries of reputation; 6c temporary unlocks | Countries, exceptions |
| 7 | pfB-DNS takes port 53, and Network > DNS says so; the platform document; the `dns` log namespace, without which Core does not host DNS | The same DNS, answered by pfB-DNS |
| 8 | Logging of the lists' rules, with the names of list, interface and client | List hits in the firewall log |
| 9 | DNS blocking: lists, category blacklists (UT1 and others), whitelist, SafeSearch; the DNS log | DNS blocking works |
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

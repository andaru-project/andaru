# Repository rules

## Pull request reviews

Once CI is green, request Leveret by posting a top-level comment containing only `@leveret-dev review`.
Check the reviewed commit against the current head and triage findings like Codex findings.

## Before building a fix

Ask this on the issue first (owner, 2026-12-31): has anyone met the fault (a report, a failing CI run, a reproduction on
a running box), or was it only traced by reading code? What must happen for it to occur where the code runs? What does
the user lose, and does the system already put it right (a retry is refused, the next refresh corrects it)?

- **Always build,** whatever stands below: a fault met in normal use, lost data or a lost secret, a firewall that fails
  open, anything an outsider can reach (that goes to the coordinator first, see "Security findings").
- **Else, if rare and harmless or put right by itself:** close as not planned with that reason; do not build, do not ask.
- **A review finding in code the pull request did not touch** gets an issue only if it is on the "always build" list. No
  fix of the fix of the fix.
- **A warning** is one sentence in one place, not a matrix of variants.

Do not build for:

- a lost reply between the browser and the engine, or on a local socket, when a retry is refused or the page polls anyway;
- the engine or Netplane failing to read its own files while it runs, root's regular files included: fail closed and
  log, with no state of its own on a page; nor for parts of one process failing apart from each other;
- two administrators changing the same thing in the same second;
- a hand-edited or impossible stored value that no page, restore, import or API caller can produce;
- defences for the public internet (own rate limiters, logging of guessed passwords) on a listener of the management
  network, beyond the standard library's timeouts and connection limits; limits far above any size measured;
- a test harness alone, in production code.

## Landing

Every change reaches `main` through a pull request and GitHub's merge queue; nobody pushes to `main`. The queue tests
the pull request on top of the current `main` and of those ahead of it (`All checks passed` in `ci.yml`), and squashes
it when that is green. So a moved `main` needs no rebase; a conflict does.

- **Before:** CI green, every review finding answered. The pull request's title becomes the commit's title (a
  repository setting): the queue ignores `--subject` and `--body`.
- **Reply, then resolve** (owner, 2026-12-31): the queue takes no pull request with an open review thread. Its author
  answers every thread with the verdict (fixed in which commit, or rejected and why) and then resolves it, never
  without that answer. A thread that needs a human decision stays open. List them with
  `gh api graphql -f query='{repository(owner:"andaru-project",name:"andaru"){pullRequest(number:N){reviewThreads(first:100){nodes{id isResolved path}}}}}'`,
  resolve one with
  `gh api graphql -f query='mutation{resolveReviewThread(input:{threadId:"ID"}){thread{isResolved}}}'`.
- **Add to the queue:** `gh pr merge N --squash --match-head-commit <reviewed SHA>`, without `--delete-branch`, which
  `gh` refuses here. It returns before the pull request lands; wait for the state `MERGED`. With a check still running
  or a review thread still open it reports success too, but the pull request only waits: it enters the queue by itself
  once that is done, so look at `isInMergeQueue`. `gh` needs the repository setting "Allow auto-merge" for this
  (cli/cli#13398). Never run `gh pr merge` right after a push: wait until the new commit's CI run shows on the pull
  request, because until then GitHub may judge it by the commit before.
- **Out of the queue but still open:** a check failed or timed out on the merged result, or it conflicts. Read the
  `merge_group` run or rebase, fix, and queue it again.
- **To take it out,** before you push to it, for example: "Remove from queue" on its page, or
  `gh api graphql -f query='mutation{dequeuePullRequest(input:{id:"<node ID>"}){clientMutationId}}'`.
  Only waiting, so not queued yet: `gh pr merge N --disable-auto`.
- **Release branches** ([#1101](https://github.com/andaru-project/andaru/issues/1101)): a version X.Y is tested and
  released from `release/X.Y`, which the owner cuts from `main`; development goes on in `main`. A fix goes to `main`
  first. Once it has landed, run `git cherry-pick -x <its commit on main>` on a branch from `origin/release/X.Y` and open
  a pull request to `release/X.Y`. What only that branch needs, such as a pin, goes there alone. That branch has no merge
  queue: rebase the pull request on it first, then merge with the same command once CI is green and every thread is
  resolved.
- **Never pass `--admin`, never push to `main` or `release/*`** (owner, 2026-12-31). GitHub allows both to the owner's
  account, which agents use, but the right is the owner's alone: no agent lands past the queue, the check or an open review thread.
  Exception: the coordinator, for one pull request, on the owner's word.
- **At the start of a session,** switch on the Git hooks of the clone, once for all its worktrees. `.githooks/pre-push`
  refuses an agent's push to `main` and `release/*`:
  `git config core.hooksPath "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/.githooks"`

## Release notes

A pull request that changes what a user has to do before an update, or notices after it, adds that to "Next release" in
`RELEASE-NOTES.md`, in plain sentences for users, and creates the section when the last release took it.
After a rebase, and once the queue has merged it, check that the note is still there, not in the section of a version
already released. What only exists
since the last release has no note when it changes again.
When `release/X.Y` is cut, "Next release" gets the first version from that branch as its heading on the branch. On `main`,
the notes the branch has move to a section with that heading; those added since the cut stay in "Next release". The note of a fix that goes to the branch too belongs, on both, in the section
of the version that brings it.

## Localization

Every text a person reads is translatable ([design](docs/superpowers/specs/2026-12-01-localization-design.md)).

- **Web UI:** show text with `t('key', args)` from `web/src/i18n.ts`, and add the English to `web/src/locales/en.json`
  (flat, keys sorted, named by screen and purpose). Counts use plural keys (`key.one`, `key.other`), never `s` suffixes.
  `npm run lint` refuses written text in JSX, in text props and object keys (`label`, `title`, `placeholder`,
  `description`, `aria-label`, `alt`, `error`, `message`, `notice`) and in setters such as `setError` and `setNotice`,
  and any string that reads as a sentence, in every file under `web/src` but tests. No file is exempt, and a test
  refuses disable comments (`eslint-disable`, `oxlint-disable`) for the rule.
  The compiler holds every `t()` call to the catalog: its key (a plural family by its base) and its arguments come
  from `web/src/catalogArgs.ts`, which `npm run catalog:types` writes from `en.json`; a test fails when it is stale,
  and another fails on a key no code uses.
- **Translations:** the other files in `web/src/locales` are translations ([#1062](https://github.com/andaru-project/andaru/issues/1062)).
  Write English only: the page shows the English of a key that a translation lacks. Whoever changes the meaning of an
  English text, or removes a key, removes that key from every translation in the same change, and all forms of a
  plural key: the page shows another form of the translation before the English. A test refuses a translated key that
  English lacks and other placeholders than the English has; no test sees a changed meaning.
  The words to use are in [translating.md](docs/dev/translating.md).
- **Add-ons:** manifest texts are `{"i18n": "key"}` and script messages are `messages.*` keys with arguments;
  `andaru-addon-lint` refuses English. The engine never resolves them: it ships each manifest's catalogs beside its
  keys, and a script message's texts with its arguments, and the UI resolves them (`addonTexts`, `engineText`).
- **Engine messages:** a message for the user is a `*msg.Error` (`internal/msg`): a `msg.Key` constant naming
  `engine.<key>` in `web/src/locales/en.json` and its `Params`; its English for logs, the CLI and operators is that
  catalog's text, which Go reads from the same file (`web/src/locales`, embedded) ([design](docs/superpowers/specs/2026-12-01-engine-message-type-design.md)). Helpers take it
  (`writeMessage`, `invalidMessage`, `failure`, `fault`, `find`); text from elsewhere (an error from a library, a
  remote service or an add-on) travels as the `{detail}` of a keyed message (`msg.Wrap`). The web UI renders the key,
  and the engine's English only for a key it does not know. Logs are not localized. `internal/catalogcheck` refuses a key that is
  not a constant, a constant missing from the catalog, an `engine.` catalog entry no constant names, a literal params
  map missing a placeholder of its text, and a message (any struct with `Key`, `Message` and `Params`) built without
  its key.

## Security findings

A finding that an outsider could use to get in or to read data goes to the coordinator first (owner, 2026-12-31),
whether you found it, a review did or a user told you. Write nothing about it in public until the coordinator says how:
no issue, pull request, commit or comment. Not sure whether a finding is one, such as a crash that an outsider can cause:
ask the coordinator first. For everybody else, `SECURITY.md` says how to report one.
The one exemption (owner, 2026-12-31) is the issue that `vulnerabilities.yml` keeps by itself: it lists only published
advisories about packages in our public images.

## Secrets

- **Notifications never carry a secret.** No notification (its title, its message, its params, or a `{detail}` taken
  from a library, remote-service or add-on error) may contain a secret's value, whole or in part, on any channel or in
  the UI. A secret here is any value held in the secret store, and any credential a request carries (a URL with a
  token, an `Authorization` header, a password). Errors from requests that carry credentials are redacted before they
  become a notification's detail (`redact` in `internal/outbound`, `redact` in `internal/ddns`); text that cannot be
  shown to be free of secrets is left out rather than passed on. Behind them, the notifications layer runs every raise
  through `Scrub` in `internal/notify` before it records it or hands it to a channel: each secret-store value, and the
  forms text carries it in, becomes `***`, whatever its length. It is the backstop, not a sender's licence to pass errors on
  unredacted: it does not look for values under 6 bytes, may leave two bytes at each end of a base64 encoding that
  holds one, and finds a value cut short only before a cut's ellipsis. It knows the store's current values only: a
  notification published before its secret was replaced is scrubbed against the new value, so the old one can remain.
- **Outputs are scrubbed as a backstop** ([#381](https://github.com/andaru-project/andaru/issues/381)): typed secrets
  (below) are the rule; the scrub catches text Andaru relays but does not type, such as an error from a library, a
  remote service or an add-on's script. `internal/redact` holds the forms a value takes in text and the scrub, which
  `notify.Scrub` uses too. The engine learns its secret store's values at its start and after each save
  (`redact.Learn`), and scrubs those of 6 bytes or more from every bus event (`Bus.Publish`), every API error body
  (`writeJSON`) and its logs (`redact.Handler`, the default logger), which also hide an attribute, or a key of a map
  keyed by text that an attribute holds (and of the maps that are its values, not of maps in a slice, pointer or
  struct), whose name says it holds a secret (`redact.Secret`: `password`, `token`, `key` and the like, as a whole part
  of the name). Every Andaru program's `main` starts with `redact.Stderr`, which scrubs standard error and makes the
  default loggers scrub; a test in `internal/redact` refuses a program that does not, and code that writes to
  `os.Stderr`, builds a logger or writes to the journal around it. Besides the engine, two learn values
  (`redact.Add`): andaru-outbound every value of 6 bytes or more it has read from its secrets file since it started,
  and the `andaru realize` helpers the add-ons' secrets, which an add-on's script may log back (its log lines are
  scrubbed before they reach the journal). Name a log attribute
  for what it is, never `key` or `auth` for a non-secret. Events and error bodies are data, scrubbed in their strings
  only and of `redact.DataForms`: not the host of a URL that says more than its host, no base64 group under 6 bytes,
  and not a value's start before a cut, which a publisher reading its event back could learn a secret from a
  character at a time. As `Scrub` is, it is the backstop: a value is known only once learnt (a save's new value just
  after it), and no job may carry a store secret's value on the bus (the settings repository's deploy key is not in
  the store).
- **Typed secrets** ([#381](https://github.com/andaru-project/andaru/issues/381)): new code carries a secret in the
  types of `internal/secret`, never in a `string`. A reference to a stored secret is a `secret.Secret`, which prints as
  `[secrets.<name>]`; its value, from `Secret.Reveal`, is a `secret.SecretValue`, which helpers take as it is and
  which prints, logs and serializes as `***`. Only the final call into a library converts it, `string(v)`.
  `internal/secretcheck` (run by `go test`) refuses revealing a secret, converting its value and building one from a
  plain string anywhere but the call sites on its allowlist, and keeping a value in an unexported struct field or as a
  map key; adding a site there is a reviewed change.

## Named values

A line of Go makes sense without reading another part of the code. Where it would not, a name says what the value is:

- **A value of a fixed set** (a link kind, a collection, an add-on's exposure) is a constant of a named type, declared
  in one place: `render.LinkVLAN`, `config.CollectionZones`, `addon.ExposureInternal`. Reuse the constant that exists.
  Values of different things stay apart, even when their text is the same.
- **A number with a meaning** (a column, a state, a type code) is a constant.
- **A pair or tuple read by position** is a struct, or its parts go into named variables first:
  `name, publicKey := f[0], f[2]`.
- **An array is indexed by constants** only for a fixed set that code also walks (`paths[docSharedConfig]`). A list of
  constants is for walking or membership: `kinds[2]` is no better than `2`.

Not named: JSON field names, the text of a command's arguments, messages, regular expressions, 0 and 1 as a start, end
or step, and a value used once where its meaning shows. Older code may not follow this yet; code you change does.

## Tests

- **Tests are deterministic.** No test depends on the real clock (`Date.now()`, `new Date()`, `time.Now()`), the host's
  time zone, random values or how fast the machine runs. Use a fixed instant and named zones (vitest
  `vi.setSystemTime`, an injected clock, Go's `testing/synctest`); DST cases use fixed instants too.
- **Never assert on time.** How long a computer takes is not a property of the code: a loaded runner is slower, a fast
  one is faster, and a test that asserts on elapsed time, or waits a while and assumes that was enough, fails or passes
  by luck. A test waits for the event it depends on (a message, a promise, a closed channel, a rendered state, a hook
  the code under test calls), never for a duration. A timeout exists only to fail a wait that never ends: make it
  generous (seconds, not milliseconds) and never let it decide the result.
- **Prove absence by an event, not by a time window.** "Wait 200 ms and see that nothing arrived" passes on a slow
  machine whatever the code does. To show a queue, channel, bus or handler did not receive or do something, first
  reach a point where it would have: `synctest.Wait()` once every goroutine is blocked (letting the bubble's fake clock
  pass any retry or backoff first), a marker sent behind the thing under test and processed in order, or a hook the
  code calls at the step in question. Then check, without blocking, that nothing arrived.
- **Fake timers are moved after the timer exists.** Advance a fake clock only once the code has armed the timer or
  interval it is waiting on (await the render or promise that arms it, or use the async timer helpers that flush
  pending work), so a test cannot skip a timer that was not yet set.

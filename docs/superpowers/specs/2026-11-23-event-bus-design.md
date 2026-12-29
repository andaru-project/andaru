# The event bus

Status: steps 1 to 4 built, the add-on socket excepted, for [#154](https://github.com/andaru-project/andaru/issues/154). The owner's decisions are under "Owner decisions".

The bus was first built on MQTT, with the mochi-mqtt broker embedded in the engine and a SQLite storage hook. The reviews of that build found about twenty ways a durable subscriber could lose events without being told (#165, #167). Nearly all came from the seam between the broker's sessions in memory and their copy in SQLite, and some needed a fork of mochi to close. The owner then chose a bus of Andaru's own, on 2026-11-23: a log in SQLite with cursors, which has no second copy of anything to keep in step.

## The problem

Andaru's processes learn of changes in different ways today. The web UI polls for a new settings head or build, and the engine re-reads what it needs. Add-ons will need the same: a certificate renewed, an alias changed or deleted. pfSense offers such hooks only to some packages; Andaru offers them to everyone allowed to have them.

One bus carries these changes. Andaru's own processes subscribe to it in memory, and other processes subscribe over a socket. A process reads the current state once when it starts, and from then on events drive it. It subscribes before it reads the state: a change made while it reads then arrives as an event, and none falls between the read and the subscription. Changes to state are non-durable, so a process following state uses a live subscription; a durable consumer reads only durable events, and attaches before it reads whatever it needs at start, for the same reason.

The web UI follows the bus through the engine: the engine serves the events a browser may see as Server-Sent Events, and `andaru-web` passes the stream through like any other API request.

## Owner decisions

- **A bus of Andaru's own** (2026-11-23), not MQTT.
  - **The store:** a log of events in SQLite, with a cursor per durable consumer.
  - **The wire:** a protocol of JSON lines on a Unix socket, simple enough that a client for an add-on takes a few dozen lines in any language.
  - **Why:** the only boundary between systems is the add-ons, and they reach Andaru through a layer of their own, so a standard protocol buys little.
- **Durable means at least once.** A durable event is in the log once its publish returns. Each durable consumer gets it, and gets it again until the consumer says it is done with it, across restarts of the bus and of the consumer. Consumers must handle duplicates.
- **Non-durable events take the risk.** A non-durable event goes to the subscribers present, once, and is lost if a process dies. Whoever publishes or subscribes to it accepts that.
- **A change to state that a process reads at start is non-durable.** Examples: a certificate changed, firewall rules modified, an alias changed or removed. A subscriber that missed one because a process died re-reads the state when it starts or reconnects anyway. The event is a convenient way to learn of a change while running, not the record of it. Durable events are for content that cannot be read back from state.
- **The publisher chooses, per publish,** whether an event is durable. A notifier may publish its notifications durably or not.
- **Permissions at both ends.** Every topic is gated twice:
  - a publisher may publish only on the topics it is granted for publishing;
  - a subscriber may subscribe, or consume, only on the topics it is granted for subscribing.

  The bus never redacts an event. A subscriber that shows an event to a user filters what that user may see.
- **Notifications are events.** Andaru's own subsystems publish notification events, and so do add-ons granted that permission. Only the notification subsystem may subscribe to them.
- **Add-on grants follow Android's model.**
  - An add-on's manifest requests its topics. The administrator grants or denies each request at install, or at an update that requests a new one.
  - Grants are never added automatically. An update that stops requesting one loses it.
  - A grant changed later takes effect when the add-on restarts, and the change restarts it.
  - Add-ons must work without any grant they requested.

## Topics and payloads

A topic names what changed, from the general to the specific, with `/` between levels: `config/head`, `apply/<id>`, `alias/<id>`, `certificate/<id>`, `notification/<source>`. A filter may use `+` for one level, and `#` as its last level for any number of levels, none included. A grant covers a filter only if it matches everything the filter can match, so `alias/+` does not cover `alias/#`.

The payload is JSON of at most 512 KiB, and the bus refuses anything else; a topic has at most 1 KiB. Frames are written without escaping, so an event takes its own size in a frame and every event fits a line of the protocol. It holds:

- **`id`:** unique per event. A subscriber that sees an `id` again drops the duplicate.
- **`type`:** the event, such as `config.head.changed`. Its name carries a version when its payload changes incompatibly (`…changed.v2`), under the same rules as the settings schema.
- **`time`** and **`source`:** when it happened and who published it.
- **`data`:** the event's own content.

## The bus

The engine opens the bus before it serves its API, and closes it after. The bus is one SQLite file, `bus.db` in the state directory, with four tables:

- **`events`:** the log of durable events, numbered in order (`seq`).
- **`consumers`:** each durable consumer and each add-on's queue, with its filter (a queue has none), its cursor (the last event it is done with) and whether a gap is pending.
- **`listens`:** the topics each queue listens to, with the last event before it began (`since`) and, once it stopped, the last event it still takes (`until`).
- **`meta`:** how far the cap removed events, and until when a replaced store gives returning consumers a gap.

A consumer can be read in two ways:

- **In the engine (`Consume`).** The engine reads one with a handler: an event is done with once the handler returns nil, and an error retries it after a pause.
- **Over the socket.** A client reads its own consumer. It is sent at most 64 events before it acknowledges, and its acknowledgements are cumulative.
  - A client's consumers are named under its user name, apart from the engine's, so no client reads another's. User names hold no `/`.
  - A consumer is read by one connection at a time. A new one takes it over, and the old connection gets a `detached` frame and may consume the name again.
  - A client that reconnects gets everything after its cursor again.

A new consumer starts at the end of the log, since it reads the state it follows when it starts.

A **subscription** is live and not stored. It gets every event on its filter from the moment it is made, durable or not, and nothing it missed.

An add-on has neither: it has one **queue**, if its manifest declares topics to subscribe to.

- **The engine owns it.** The engine creates it while the add-on is enabled, before the add-on may connect, and deletes it when the add-on is disabled or removed: once the generation that does so is confirmed, since a rollback brings the add-on back, and also for an add-on that went while the engine was down. Then it also deletes the queue's listening to a topic no longer granted; the add-on's next connection already leaves that topic out. The add-on never creates or deletes a queue, and can neither subscribe nor consume.
- **The add-on listens.** Over its connection it listens to a topic it was granted, or unlistens. A connection reads the queue from its first listen or unlisten on, one at a time, as a consumer is: the last to listen takes it over, and a connection that only publishes never does. An add-on listens again, to a topic it already listens to, to read its queue after it reconnects. At most 256 topics it listened to may still hold events for it.
- **What the queue holds.** An event whose topic it listened to as the event was published. A durable one waits in the log until the add-on acks it, across reconnections. One that is not durable is held in memory while the add-on is connected, and dropped while it is not, or when 256 already wait. Both come in the order each publisher published them: one that is not durable follows the durable events published before it, and needs no ack.

**Retention.** The log keeps an event until every consumer is done with it, however long that takes: a consumer that stops or fails before its handler returns, or before it acks, has the event again when it comes back. A queue passes over the events it does not take, so one whose add-on is away holds in the log only those it listens to. A consumer is never removed for being away; an add-on's queue goes when the add-on is disabled or removed, as above. The log's size is capped instead (`MaxLog`, 64 MiB of payload by default): a publish that takes it past the cap has the oldest events dropped, down to three quarters of the cap, with a warning, and a consumer that had not read them is told of the gap. Long before that, a consumer with an event on its filter that has waited over an hour is raised as an engine notification, and logged: an add-on enabled but not running, or a service that keeps failing, for that long is broken. The notification clears once it catches up.

**Gaps.** A consumer is told with a gap, before anything else, when events it should have had are gone. It then reads on from the oldest event kept. A gap arises in three ways:

- the log outgrew its cap and dropped them, whether the consumer was away or attached and behind;
- the store was replaced;
- the consumer came back with another filter, since what the old one skipped is not coming back.

A gap is stored with the consumer, and stays pending until the consumer is done with it, as an event would be: in the engine, until its handler returns nil; over the socket, until the client acks the gap frame's `seq`, a negative token of that frame's own, so that no ack of an event clears it. A consumer's row is written only by the attachment that holds it: one taken over cannot move the new reader's cursor or touch its gap. That one signal covers every way a durable consumer can miss an event: the notification subsystem, for one, marks that notifications may have been missed.

**The store.** A store the bus cannot open is moved aside (`bus.db.unreadable`, over an earlier one) and the bus starts with an empty one, rather than stopping the engine. For seventy days, every consumer that comes back to it is told of a gap. A prune that fails when the store opens leaves the store as it is, and is tried again within the hour.

### The protocol

A client connects to a Unix socket and exchanges one JSON object per line each way.

1. **Hello.** It first sends `{"op":"hello","user":…,"token":…}`.
2. **Requests.** Each request carries an `id`, and is answered with `{"op":"ok","id":…}` or `{"op":"error","id":…,"message":…}`. The requests are:
   - `publish`, with `topic`, `payload` and `durable`. A durable publish is answered once the event is in the log.
   - `subscribe`, with `filter`.
   - `consume`, with `consumer` and `filter`.
3. **Acks.** `{"op":"ack","consumer":…,"seq":…}` says a consumer is done with its events up to `seq`, or with its gap when `seq` is the gap frame's token. It gets no answer.
4. **From the bus.** The bus sends:
   - `{"op":"event","topic":…,"payload":…,"seq":…}`, which names the `consumer` when it is for one;
   - `{"op":"gap","consumer":…,"seq":…}`;
   - `{"op":"detached","consumer":…}`, when another connection took the consumer over.

A write to a client has ten seconds. A client 256 frames behind is disconnected, so it never holds up a publisher. In the engine, a live subscription (`Subscribe`) runs its handler in a goroutine of its own, fed by a queue of 256 events: publishing only puts an event in each queue, so no publisher waits for a subscriber, nor one subscriber for another. A subscriber has its events in the order they were published; one that follows several filters takes them through one subscription (`SubscribeAll`), so that order holds across its filters. An event that does not fit a subscriber's queue is dropped for that subscriber alone, with a warning once until it keeps up again; a durable one is in the log all the same, for the durable consumers. Ending a subscription drops its queue. Only a durable publish waits, for the log's insert. Tests wait for the handlers with `Settle`. A connection may read 64 consumers and hold 256 subscriptions, and a consumer's name has at most 128 bytes. A refused client is told why before its connection closes. A consumer that cannot read the log tries again after a second. `internal/bus` has the Go client, `bus.Dial`, whose replies never wait for its events to be read; a client that leaves 4096 deliveries unread loses its connection, as on the bus's side.

### Sockets

- **`bus.sock`, for Andaru's root processes.** It sits beside the engine's API socket: root-owned, mode 0600, in the engine's runtime directory. Only root reaches it, so a client there is trusted with the grants of the user name it gives. `andaru realize` publishes on it.
- **`/run/andaru-services/bus.sock`, for Andaru's unprivileged services** (#173). tmpfiles.d creates the directory, root-owned and mode 0710 with the group `andaru-services`; the engine binds the socket there, mode 0660 in that group, as it does the web socket. A client is known by its peer user ID (`SO_PEERCRED`): its hello must give the user name that user ID has, whatever token it sends, or it is refused. Only Andaru's service users are named there, each a static sysusers.d user (the engine reads `/etc/passwd`); any other account is refused, so a root-only name such as `realize` cannot be claimed. Grants stay per user name; the first is `andaru-outbound`'s, which may subscribe to `delivery/#` and publish on `notification/delivery`. The engine unit needs the group to start; run outside it without the group, the engine serves root alone and says so.
- **For add-ons,** `/run/andaru-addons/bus-socket/bus.sock`: a client authenticates with the token the engine gives its add-on, and reads its queue (see the [add-ons design](2026-11-27-addons-design.md)).

### The web UI

A browser does not connect to the bus.

**The engine's stream.** The engine serves `GET /api/v1/events` on its web socket.

- **Who may open it.** The engine checks the session cookie and `configuration.read`.
- **What it sends.** It subscribes to `config/head` and `apply/+`, and writes each event's payload, compacted, as one Server-Sent Event data line.
- **Heartbeat.** Every 25 seconds it writes a comment and checks the session again. A stream therefore ends within that time of its session ending or losing the capability.
- **Activity.** Neither opening nor keeping the stream counts as activity for the idle timeout.
- **Slow browsers.** A browser that falls 16 events behind loses its stream.

**`andaru-web`.**

- **HTTP/2.** It serves HTTP/2 as well as HTTP/1.1, so a page's stream shares its connection with its requests.
- **Its own connections.** It passes the stream through with a pool of backend connections of its own.
- **Write limit.** Each write of a stream must finish within a minute, so a browser that stops reading loses its stream.
- **Shutdown.** Shutting down `andaru-web` ends its streams at once.

## What is built

1. **The bus** (`internal/bus`), as described above, started by the engine with `bus.sock`. The tests cover:
   - live subscriptions;
   - consumers in the engine and over the socket: order, retries, the window and acknowledgements, a backlog of several batches, a restart, a new consumer at the end of the log, and a takeover of a name with the old connection still working;
   - gaps by age, while attached, by expiry and for a replaced store, each pending until done with;
   - pruning;
   - grants at both ends and authentication;
   - an unusable store.

   Removing any of those mechanisms fails a test.
2. **The first events.**
   - **`config/head`.** The configuration store calls `OnSave` with each version committed as the head, at its one commit point. A save, a restore, an upgrade's answers and a migration on start all publish. The type is `config.head.changed`, with `data` `{"version": "<id>"}`.
   - **`apply/<id>`.** The engine publishes it once it has stored a new generation, before realize runs it, and again when realize returns to the engine. `andaru realize` publishes it once an activation has begun (before the wait for networkd, which can take 30 seconds), and after each activate, confirm and rollback, the timer's rollback included. The engine passes `--bus-socket` for that, and if the engine is down realize only warns. The type is `apply.changed`, with `data` `{"id": <id>}`.
   - **The web UI** follows both through the engine's stream instead of polling every 15 seconds:
     - It reads the change state when the stream opens and at every event.
     - It reads once when a stream fails.
     - A stream the server refuses is opened again every 15 seconds.
     - A hidden tab holds no stream.
     - While an apply is under way, it reads every 15 seconds: those events are not durable, and a lost one must not hide the confirmation the apply waits for.

## What comes next

3. **Notifications** ([#116](https://github.com/andaru-project/andaru/issues/116), [design](2026-11-23-notifications-design.md)): the notification subsystem as the first durable consumer (built).
4. **The socket for unprivileged services** (built in #173). A socket for add-ons, with the grants from add-on manifests, comes with the add-on model.

## Risks

- **A durable publish and the change it reports are in two files.** A change committed in another store, and then lost with the process before its durable event is written, leaves no event. The first durable publishers (notifications) must write their event in the same step as what they report, or be able to raise it again from state.
- **`andaru-web` holds at most 64 event streams.** A 65th open page waits for a connection and follows no events until it gets one.

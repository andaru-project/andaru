# First boot: the install seed and the web service

Status: implemented for [#409](https://github.com/andaru-project/andaru/issues/409), 2026-12-03.

**Goal:** a box installed from the ISO applies the installer's seed as its first configuration and serves the web UI
on its management addresses, so the operator confirms that apply from the web with nothing written by hand.

**Spec:** slice 3 of the [installer plan](2026-11-20-installer-iso.md), as calls 6 to 8 of
[first boot, safe mode and resets](../specs/2026-11-19-first-boot-safe-mode-resets-design.md) define it, and steps 4
to 9 of the [setup design](../specs/2026-11-18-andaru-setup-design.md) for the web service. These calls cover what
those documents leave open, or what the code as it stands makes them say differently.

## Author calls

1. **The web service's configuration is part of the generation.** The renderer writes `/run/andaru-web/web.conf`
   (andaru-web's listeners, origins and certificate paths) and `/run/andaru-web/engine-web.conf` (the engine's web
   arguments) from the management segment, beside every other file a generation places in `/run`. Apply, confirm,
   rollback and boot therefore keep them in step with the management addresses with no code of their own, and a
   rollback to the factory network removes them. This replaces the setup design's call 4 (the engine writing
   `/etc/andaru`), which the engine's sandbox forbids and which a rollback or a reboot would not undo.
   - **Listeners and origins:** one `--listen` and one origin per static address of the management segment, at 8443.
     andaru-web takes `--listen` more than once.
   - **Management recovery:** the recovery file (`/run/andaru-web/recovery.env`), read after `web.conf`, sets
     `ANDARU_WEB_ARGS` to the recovery segment's listener and origin. The bootstrap certificate's fingerprint is read
     from the `web.conf` the generation placed.
   - **No host-name origin:** the declaration holds no host name, so the renderer cannot write one. The host name is in
     the certificate.
   - **Dynamic management** ([#421](https://github.com/andaru-project/andaru/issues/421)): when a family of the
     management segment takes its address from DHCP, SLAAC, DHCPv6 or a delegated prefix, `web.conf` also names its
     interface (`ANDARU_WEB_INTERFACE`). Root follows the addresses it holds there: on activation, and on each run of
     `andaru realize prefixes` (networkd's link and DHCP lease changes, and its 60-second timer), it writes
     `/run/andaru-web/dynamic.env` with every listener and origin, the static ones included, for andaru-web and for
     the engine; renews the certificate to name them; and restarts both when the file changes. Both units read it after
     the generation's file, and andaru-web reads `recovery.env` after it. The engine's origins therefore come from its
     arguments as before, and a lost lease's origin revokes the browser sessions at the engine's restart. Until the
     interface holds an address, a segment with no static one leaves andaru-web skipped (its `ExecCondition` on
     empty arguments) and the engine without a web socket. Temporary, tentative, deprecated and IPv6 link-local
     addresses are left out. While the interface holds no address (a carrier lost for a moment, or a card gone), the
     file for the same interface and static addresses stays until one is, so a short outage on a single family does
     not end every browser session. Otherwise it lists exactly what is held, each family as it returns, so an address
     lost for good while another is held stops being trusted.
2. **Realize runs the web service.** On activation and rollback it generates the certificate when it is missing or does
   not name every listen address (ECDSA P-256, ten years, the addresses and the host name; the key `0400` for
   andaru-web, the certificate `0644`), restarts andaru-web when its files change and stops it when they go, as it does
   the metrics listener. When the engine's arguments change it restarts the engine (`try-restart --no-block`): a
   pending apply's rollback timer does not depend on the engine, so this never loses one. `andaru-web.service` is
   enabled; its `ConditionPathExists` on both files keeps it off until a generation configures it, and the engine starts
   after `andaru-network-boot`, which places them at boot.
3. **The filter opens 8443 with 22** on the management segment, restricted to its allowed sources, whenever the web
   service renders (setup design call 7, without a separate `management.web` flag).
4. **The seed is applied through the engine's own root API.** At start, on a box with no generation, no kept copy and no
   reset journal, the engine reads the seed strictly (`config.ReadInstallSeed`), renames it to
   `/var/lib/andaru/install-seed.applied.json` (the record that it was applied once) and posts the batch the web setup
   assistant would build, then the apply with a 600-second timer, as root. A seed the reader refuses stays where it is
   and applies nothing. A batch the store refuses saved nothing, so its record goes too; an apply refused leaves the
   record, as the saved configuration is the seed's. Either way the console says why.
5. **Finishing it.** After each change to an apply, and at start, the engine looks at the first generation: once it is
   confirmed, it audits `setup.completed` and deletes the record. Whether the apply was confirmed from the web, with
   `andaru ctl`, or while the engine was restarting makes no difference. A rolled-back seed stays on the box until a
   later configuration is confirmed.
6. **The first administrator is the web setup assistant's.** Spec call 7 has the seed create the administrator with the
   installer's SSH key and no password. Andaru accounts hold no SSH keys yet (spec call 10), and the web bootstrap
   creates the first administrator only while no account exists, so the seed creates no account: the operator enters
   the setup code in the web UI, creates the administrator, and confirms the pending apply there. The seed's SSH key is
   checked but not used, and goes with the seed. Once spec call 10 lands, the seed's key belongs to that account.
7. **The console shows the way in.** The engine keeps `/run/issue.d/50-andaru.issue`, which agetty prints above the
   login prompt, and asks agetty to redraw it when it changes: the web URLs and the certificate's SHA-256 fingerprint,
   the setup code while no account exists, and how the seed stands (pending with its deadline, refused with why, or
   rolled back). This stands in for the console's setup step until `andaru console` exists.
8. **The web setup assistant does not fight the seed.** Creating the first administrator opens the assistant only while
   nothing is saved, as the shell offers it only then, so after the seed the operator lands on the dashboard and
   confirms the pending apply from the shell's pending notice.

## Not in this change

- Offering a rolled-back seed again on the console, `andaru console` and its password gate (spec calls 8 and 11). The
  console never confirms: since [#421](https://github.com/andaru-project/andaru/issues/421), the web service follows
  a dynamic management address too, and the first apply is confirmed from the web interface.
- SSH keys owned by Andaru accounts (spec call 10).
- Host-name origins.

# SSH settings

Issue: [#574](https://github.com/andaru-project/andaru/issues/574). Andaru had no SSH setting: the image disabled
`sshd.service`, nothing managed authorized keys, and the anti-lockout rule accepted TCP 22 whether or not `sshd` ran.

## System-wide: `management.ssh`

```json
"management": { "segment": "seg_…", "ssh": { "enabled": true, "port": 22, "passwords": false } }
```

- Absent means off. `enabled`, `port` (1-65535) and `passwords` are all required once the block exists, so a block
  turned off keeps its port and password choice.
- **Node-local.** It lives in `management`, which settings sync already keeps per node (`splitDeclaration`). The
  standby configuration (`config.StandbyDeclaration`) keeps it, so a standby answers SSH as its own settings say, on
  its standby address. A factory reset drops it (the kept LAN closure clears `ssh`): SSH is off after a reset.
- **Port.** SSH counts among the firewall's own listeners (`hostListeners`) only while it is on. A port another of the
  firewall's services or an enabled add-on takes (DNS, the web interface, the metrics listener and so on) is refused
  at `/management/ssh/port`, and those services and add-ons are refused SSH's port. Port forwards are not checked, as for the web interface.
- **Anti-lockout rule.** The fixed management accept, the recovery accept and the allowed-sources drop take SSH's port
  while SSH is on, and drop the SSH half while it is off. The Rules screen's "Before any rule" texts follow.
- **Root login** stays off (`PermitRootLogin no`), with no field. SSH answers where it did before: on the management
  segment, the management zones and, in recovery, the recovery segments, under the allowed sources.

`render` writes `/run/andaru-ssh/sshd_config` while SSH is on; `andaru realize` starts `sshd.service` on it,
restarts it when it changes and stops it when it goes, as it runs node_exporter; a boot queues it. The image's
`sshd.service.d/50-andaru.conf` runs sshd with `-f` on that file, and only while it exists. The file puts Andaru's
settings first and includes Fedora's `/etc/ssh/sshd_config` after them; sshd keeps the first value it reads.

```
Port 22
PermitRootLogin no
AllowUsers admin
AuthorizedKeysFile /etc/ssh/andaru/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
Include /etc/ssh/sshd_config
```

SELinux: `/run/andaru-ssh` is `etc_t`, which `sshd_t` reads, as is `/etc/ssh/andaru` by its path; `sshd_t` may bind
any port (`andaru.cil`), since the port is the administrator's choice.

## Per user: SSH access in the identity store

- Each account gains `sshAllowed` and `sshKeys` (OpenSSH public keys as `authorized_keys` writes them, without
  options; at most 16, each at most 4096 bytes, none twice). They live in the `accounts` table and travel with the
  users: backups, restores and settings sync carry them, so keys follow identity sync, with no sync of their own.
  Keys are not secrets.
- **OS account.** Every SSH sign-in is the console account `admin` (#535), which has `sudo` through `wheel` with the
  admin password. A shell is root-equivalent, so only an enabled account holding the administrator role that is
  allowed SSH has its keys installed: `AllowUsers admin` and `AuthorizedKeysFile` name nothing else. The keys file
  groups each account's keys under a comment with its login; sshd logs each sign-in's key fingerprint.
- **Passwords.** With `passwords` on, sshd accepts admin's password, which is the web interface admin's.
  Turning passwords on is a system-wide choice; the per-account toggle governs keys only, as every sign-in is admin.
- **Who sets it.** SSH access changes from the root console or a signed-in browser session with `users.manage`,
  never with an API token: a token outlives who issued it, and SSH access is a shell. A token cannot give it back
  either, by enabling an account or granting it the administrator role when that would install its keys. A restore
  is the exception it already is for passwords: the token of an administrator scoped to every capability may restore
  the users, their credentials and so their SSH access, as the restore's own authorization allows.
- Disabling an account or revoking its keys stops new sign-ins; sessions already open stay, as they all are admin's.
- The engine writes `/etc/ssh/andaru/authorized_keys` (root, 0644, in a directory tmpfiles.d creates) at its start and
  after each change of the users (`identity.Store.OnChange`), so restores, imports and resets reach it. The file
  stays on disk, so SSH keeps working while the engine is down. A failed write is tried again after a minute. The rendered sshd
  configuration sets `AuthorizedKeysCommand none` and `AuthorizedPrincipalsFile none`, so no other key source counts.
- Changes are audited as account updates, as other account fields are. SSH sign-ins are in the journal.
- A factory reset deletes the accounts, so the file is rewritten without keys.

Per-user OS accounts, with their own `sudo` rule by role or capability, would let each administrator sign in under
their own login; they need account lifecycle (creation, renames, removal, homes) that this change does not take on.

## Console and CLI

- `andaru ctl ssh` asks whether to turn SSH on, its port and whether it accepts admin's password, then saves and
  applies as `andaru ctl management` does. `andaru ctl ssh enable|disable`, `port N` and `passwords on|off` change
  one setting and save and apply it without asking.
- `andaru ctl users update ID --revision N --ssh-allowed true|false --ssh-keys FILE` sets an account's access and
  replaces its keys (one per line; `/dev/stdin` reads standard input). `andaru ctl users get ID` lists them.
- The console menu (#499) does not exist yet; its SSH entry comes with it.

## Web UI

- Network, Interfaces, Management access: an SSH block (enable, port, accept the admin password) and a summary line.
- System, Users: an existing account's dialog has "Allow SSH" and its keys, one per line; the list shows a badge with
  the number of keys of an account allowed SSH.

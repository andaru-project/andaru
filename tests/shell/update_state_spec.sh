#shellcheck shell=sh
# The snapshot of an update on trial and the way back (image/files/usr/libexec/andaru-update-state).

Describe 'andaru-update-state'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  script="$root/image/files/usr/libexec/andaru-update-state"
  old=fedora-coreos/deploy/aaaa.0
  new=fedora-coreos/deploy/bbbb.0
  third=fedora-coreos/deploy/cccc.0

  # Commands that need root, a boot loader or a file system with shared blocks. $work/fail names one that fails, by its
  # words; $work/calls has what ostree, systemctl and btrfs were asked to change.
  setup() {
    work=$(mktemp -d)
    mkdir -p "$work/bin" "$work/lib/andaru/engine" "$work/lib/andaru-update" "$work/sysroot/ostree/boot.1/fedora-coreos/k"
    for image in "$old" "$new" "$third"; do
      mkdir -p "$work/sysroot/ostree/deploy/$image/usr/lib"
      printf 'NAME="Andaru"\nPRETTY_NAME="Andaru 2 (Fedora CoreOS 45)"\n' >"$work/sysroot/ostree/deploy/$image/usr/lib/os-release"
    done
    mkdir -p "$work/boot/grub2"
    echo '# counts' >"$work/counter"
    echo old >"$work/lib/andaru/engine/data"
    printf '%s\n' "$old" >"$work/deployments"
    : >"$work/calls"; : >"$work/fail"; echo xfs >"$work/fs"; echo "$old" >"$work/booted"
    cat >"$work/bin/lib" <<'END'
work=$(dirname "$(dirname "$0")")
if [ -s "$work/fail" ]; then
  case "$(basename "$0") $*" in *"$(cat "$work/fail")"*) echo "$(basename "$0"): made to fail" >&2; exit 1 ;; esac
fi
END
    cat >"$work/bin/ostree" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
case "$*" in
"admin status --json")
  jq -Rn --arg booted "$(cat "$work/booted")" '{deployments: [inputs | capture("^(?<staged>staged )?(?<stateroot>[^/]*)/deploy/(?<checksum>[^.]*)[.](?<serial>.*)$")]
    | to_entries | map(.value + {index: .key, staged: (.value.staged != null), serial: (.value.serial | tonumber),
      booted: ("\(.value.stateroot)/deploy/\(.value.checksum).\(.value.serial)" == $booted)})}' "$work/deployments" ;;
"admin set-default "*)
  echo "$*" >>"$work/calls"
  if [ ! -e "$work/deaf" ]; then
    line=$(sed -n "$(($3 + 1))p" "$work/deployments")
    { echo "$line"; grep -Fxv "$line" "$work/deployments"; } >"$work/d" || :
    mv "$work/d" "$work/deployments"
    rm -rf "$work/sysroot/ostree/boot.1" # it makes boot.0 instead, and the kernel's link leads nowhere
  fi ;;
"show --print-metadata-key=ostree.manifest-digest "*) echo "'sha256:$3'" ;;
*) exit 9 ;;
esac
END
    cat >"$work/bin/systemctl" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
echo "systemctl $*" >>"$work/calls"
END
    cat >"$work/bin/sleep" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
if [ "$1" = infinity ]; then
  : >"$work/waited"
  kill -TERM "$PPID" # the restart stops the early unit, whose shell waits for that
  exit 0
fi
echo "sleep $1" >>"$work/calls"
END
    cat >"$work/bin/btrfs" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
case "$*" in
"subvolume list -o "*) cat "$work/nested" 2>/dev/null || : ;;
"subvolume snapshot "*) cp -a "$3" "$4" ;;
"subvolume create "*) echo "btrfs $*" >>"$work/calls"; mkdir "$3" ;;
"property set "*) echo "btrfs $*" >>"$work/calls" ;;
*) exit 9 ;;
esac
END
    cat >"$work/bin/stat" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
case "$*" in "-f -c %T "*) cat "$work/fs" ;; *) exec /bin/stat "$@" ;; esac
END
    cat >"$work/bin/cp" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
echo "$*" >"$work/copied"
for a; do shift; case $a in --reflink=* | --preserve=*) ;; *) set -- "$@" "$a" ;; esac; done
exec /bin/cp "$@"
END
    cat >"$work/bin/mv" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
[ "$1" = --exchange ] || exec /bin/mv "$@"
/bin/mv -T "$3" "$3.x" && /bin/mv -T "$4" "$3" && /bin/mv -T "$3.x" "$4" && : >"$work/exchanged"
END
    cat >"$work/bin/unshare" <<'END'
#!/bin/sh
shift
exec "$@"
END
    cat >"$work/bin/mount" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
echo "mount $*" >>"$work/calls"
END
    cat >"$work/bin/grub2-editenv" <<'END'
#!/bin/sh
. "$(dirname "$0")/lib"
case $2 in
list) cat "$1" ;;
set) echo "$3" >"$1" ;;
unset) : >"$1" ;;
esac
END
    printf '#!/bin/sh\n. "$(dirname "$0")/lib"\n[ "$(cat "$work/fail")" != exchanged ] || [ ! -e "$work/exchanged" ] || exit 1\nexec /bin/sync "$@"\n' >"$work/bin/sync"
    chmod +x "$work/bin"/*
    PATH="$work/bin:$PATH"
    export ANDARU_CMDLINE="$work/cmdline" ANDARU_SYSROOT="$work/sysroot" ANDARU_LIB="$work/lib" ANDARU_BOOT="$work/boot" ANDARU_COUNTER="$work/counter"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  record="lib/andaru-update/record.json"
  snapshot="lib/andaru-update/snapshot"
  # boots IMAGE is the start of the early unit when the boot loader's entry leads to IMAGE.
  boots() {
    mkdir -p "$work/sysroot/ostree/boot.1/fedora-coreos/k"
    ln -sfn "../../../deploy/$1" "$work/sysroot/ostree/boot.1/fedora-coreos/k/0"
    echo "console=tty0 ostree=/ostree/boot.1/fedora-coreos/k/0 rw" >"$work/cmdline"
    echo "$1" >"$work/booted"
    rm -f "$work/waited"
    sh "$script" boot
    status=$?
    return $status
  }
  on_disk() { printf '%s\n' "$@" >"$work/deployments"; }
  passed() { jq -n '{passed: $ARGS.positional}' --args "$@" >"$work/$record"; }
  get() { jq -c "$1" "$work/$record"; }
  data() { cat "$work/lib/andaru/engine/data"; }
  left() { find "$work/lib/andaru-update" -mindepth 1 -maxdepth 1 ! -name record.json ! -name update.lock -exec basename {} \; | grep -vx gone.reserve | sed 's/gone\..*/gone/' | sort | tr '\n' ' '; }
  # The update from old to new, whose image wrote to the state.
  on_trial() {
    passed "$old"
    on_disk "$new" "$old"
    boots "$new" && echo new >"$work/lib/andaru/engine/data"
  }

  Describe 'an image that passed'
    It 'changes nothing without a trial'
      passed "$old"
      before=$(cat "$work/$record")
      When call boots "$old"
      The status should be success
      The value "$(cat "$work/$record")" should equal "$before"
      The value "$(left)" should equal ''
      The contents of file "$work/calls" should equal ''
    End
    It 'says so by its status, for the unit that deletes what the installer left'
      passed "$old"
      boots "$old"
      rm -r "$work/sysroot/ostree/boot.1" # as ostree does
      When run sh "$script" passed
      The status should be success
    End
    It 'starts whatever a leftover does'
      passed "$old"
      mkdir "$work/$snapshot"
      echo 'mv -T' >"$work/fail"
      When call boots "$old"
      The status should be success
      The stderr should include 'made to fail'
    End
    It 'puts the state back when an update was left without a result'
      on_trial
      When call boots "$old"
      The status should be success
      The stderr should equal ''
      The value "$(data)" should equal old
      The contents of file "$work/calls" should equal 'admin set-default 1'
      The value "$(get '[.trial, .passed, .failed.image, .failed.version, .failed.digest, .failed.why, .failed.reverted]')" \
        should equal "[null,[\"$old\"],\"$new\",\"Andaru 2 (Fedora CoreOS 45)\",\"sha256:bbbb\",\"left\",true]"
      The value "$(get '.failed | [.booted, .at] | all(test("^20.*Z$"))')" should equal true
      The value "$(left)" should equal 'gone '
    End
    It 'deletes what the failed image left later'
      on_trial
      boots "$old"
      When run sh "$script" clean
      The status should be success
      The value "$(left)" should equal ''
      The value "$(data)" should equal old
    End
  End

  Describe 'an image that has not passed'
    It 'says so by its status'
      boots "$old"
      When run sh "$script" passed
      The status should be failure
    End
    It 'starts without a snapshot when none on the disk has'
      on_disk "$new" "$third"
      When call boots "$new"
      The status should be success
      The path "$work/$record" should not be exist
      The value "$(left)" should equal ''
    End
    It 'goes on trial with a snapshot'
      passed "$old"
      on_disk "$new" "$old"
      When call boots "$new"
      The status should be success
      The value "$(get '.trial | [.from, .image, .boots, .phase, .version, .digest]')" \
        should equal "[\"$old\",\"$new\",1,null,\"Andaru 2 (Fedora CoreOS 45)\",\"sha256:bbbb\"]"
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
      The value "$(get .trial.snapshot)" should equal "\"$(cat "$work/$snapshot/.snapshot")\""
      The path "$work/lib/andaru/.snapshot" should not be exist
      The contents of file "$work/copied" should start with '-dRT --reflink=always --preserve=mode,ownership,timestamps,links,context,xattr '
      The value "$(stat -c %s "$work/lib/andaru-update/gone.reserve")" should equal 4194304
    End
    It 'takes the snapshot of a subvolume on btrfs'
      echo btrfs >"$work/fs"
      passed "$old"
      on_disk "$new" "$old"
      When call boots "$new"
      The status should be success
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
    End
    It 'keeps the snapshot at its second and third boot'
      on_trial
      name=$(get .trial.snapshot)
      boots "$new"
      When call boots "$new"
      The status should be success
      The value "$(get '[.trial.boots, .trial.snapshot]')" should equal "[3,$name]"
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
      The contents of file "$work/calls" should equal ''
    End
    It 'is the default one again after a failed check'
      on_trial
      boots_again() { sh "$script" back && boots "$new"; }
      When call boots_again
      The status should be success
      The stderr should include "restarting into $old"
      The value "$(head -n 1 "$work/deployments")" should equal "$new"
    End
    It 'goes back at its fourth boot, and the image before it puts the state back'
      on_trial
      boots "$new"
      boots "$new"
      goes_back() { boots "$new" && [ -e "$work/waited" ] && data && boots "$old"; }
      When call goes_back
      The status should be success
      The output should equal new
      The stderr should include "restarting into $old"
      The contents of file "$work/calls" should equal 'admin set-default 1
systemctl --no-block reboot'
      The value "$(data)" should equal old
      The value "$(get '[.trial, .failed.why, .failed.reverted]')" should equal '[null,"boots",true]'
    End
    It 'goes on at its fourth boot when no image that passed is left'
      on_trial
      boots "$new"
      boots "$new"
      on_disk "$new" "$third"
      When call boots "$new"
      The status should be success
      The stderr should include 'this one goes on'
      The value "$(data)" should equal new
      The value "$(get '[.trial, .failed.why, .failed.reverted]')" should equal '[null,"boots",false]'
      The value "$(left)" should equal 'gone '
      The contents of file "$work/calls" should equal ''
    End
    It 'takes the place of another image on trial, with the snapshot of the last one that passed'
      on_trial
      name=$(get .trial.snapshot)
      boots "$new"
      on_disk "$new" "$third" "$old" # started from the boot menu
      When call boots "$third"
      The status should be success
      The value "$(head -n 1 "$work/deployments")" should equal "$third"
      The value "$(get '.trial | [.from, .image, .boots, .snapshot, .digest]')" \
        should equal "[\"$old\",\"$third\",1,$name,\"sha256:cccc\"]"
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
    End
  End

  Describe 'without a snapshot'
    Describe 'whatever failed'
    Parameters
      xfs 'cp -dRT' 'cp: made to fail'
      btrfs 'subvolume snapshot' 'btrfs: made to fail'
      xfs 'sync -f' 'sync: made to fail'
      xfs 'snapshot.new' 'made to fail'
      xfs 'mv -T' 'mv: made to fail'
    End
    It "goes back at once and changes nothing ($1, $2)"
      echo "$1" >"$work/fs"
      passed "$old"
      on_disk "$new" "$old"
      echo "$2" >"$work/fail"
      When call boots "$new"
      The status should be success
      The stderr should include "$3"
      The contents of file "$work/calls" should equal 'admin set-default 1
systemctl --no-block reboot'
      The value "$(data)" should equal old
      The value "$(get .trial)" should equal null
    End
    End
    It 'records why'
      passed "$old"
      on_disk "$new" "$old"
      echo 'cp -dRT' >"$work/fail"
      When call boots "$new"
      The stderr should include 'made to fail'
      The value "$(get '.failed | [.image, .why, .detail, .reverted]')" should equal "[\"$new\",\"snapshot\",\"cp: made to fail\",true]"
      The value "$(left)" should equal ''
    End
    It 'names the time before what failed'
      passed "$old"
      on_disk "$new" "$old"
      # Each look at the clock is a minute later than the one before it.
      printf '#!/bin/sh\necho x >>"$(dirname "$0")/../looks"\nprintf "2026-12-29T10:%%02d:00Z\\n" "$(wc -l <"$(dirname "$0")/../looks")"\n' >"$work/bin/date"
      printf '#!/bin/sh\ndate >"$(dirname "$0")/../failed-at"\nexit 1\n' >"$work/bin/cp"
      chmod +x "$work/bin/date" "$work/bin/cp"
      When call boots "$new"
      The stderr should include 'restarting into'
      The contents of file "$work/failed-at" should equal 2026-12-29T10:02:00Z
      The value "$(get .failed.booted)" should equal '"2026-12-29T10:01:00Z"'
    End
    It 'copies a state with a subvolume inside into a subvolume'
      echo btrfs >"$work/fs"
      echo 'ID 300 gen 9 top level 256 path x' >"$work/nested"
      passed "$old"
      on_disk "$new" "$old"
      When call boots "$new"
      The status should be success
      The contents of file "$work/calls" should equal "btrfs subvolume create $work/$snapshot.new"
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
      The value "$(get .trial.snapshot)" should equal "\"$(cat "$work/$snapshot/.snapshot")\""
      The contents of file "$work/copied" should include '--reflink=auto'
    End
    It 'stops the boot when there is no way back either'
      passed "$old"
      on_disk "$new" "$old"
      : >"$work/deaf"
      echo 'cp -dRT' >"$work/fail"
      When call boots "$new"
      The status should be failure
      The stderr should include 'is not the default image'
      The contents of file "$work/calls" should equal 'admin set-default 1'
    End
  End

  # A cut is a command that fails where the power would go: what is on the disk is the same.
  Describe 'a cut'
    It 'of the copy leaves one that does not count'
      passed "$old"
      on_disk "$new" "$old"
      mkdir "$work/$snapshot.new"
      When call boots "$new"
      The status should be success
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
      The value "$(left)" should equal 'gone snapshot '
    End
    It 'before the trial is recorded leaves a snapshot that does not count'
      passed "$old"
      on_disk "$new" "$old"
      mkdir "$work/$snapshot"
      echo another >"$work/$snapshot/.snapshot"
      When call boots "$new"
      The status should be success
      The value "$(cat "$work/$snapshot/engine/data")" should equal old
      The value "$(left)" should equal 'gone snapshot '
    End
    Describe 'while the state is put back'
    cuts() {
      on_trial
      on_disk "$third" "$new" "$old"
      echo "$1" >"$work/fail"
      if boots "$old" 2>/dev/null; then return 1; fi
      : >"$work/fail"
      boots "$2"
    }
    Parameters
      'admin set-default' "$old" # before anything
      'mv --exchange' "$old"     # noted, not exchanged
      'mv --exchange' "$new"     # and the failed image is started again
      'exchanged' "$old"         # exchanged, the trial not ended
      'exchanged' "$new"
      'mv --exchange' "$third"
    End
    It "is finished ($1, then $2)"
      When call cuts "$1" "$2"
      The status should be success
      The value "$(data)" should equal old
      The value "$(get .failed.image)" should equal "\"$new\""
    End
    End
    It 'stops the boot while the state cannot be put back'
      on_trial
      echo 'mv --exchange' >"$work/fail"
      When call boots "$old"
      The status should be failure
      The stderr should include 'made to fail'
      The value "$(get .trial.phase)" should equal '"restoring"'
    End
    It 'makes room before it notes that the state is put back'
      on_trial
      # The disk is full: nothing is written to the record while the reserve is there.
      cat >"$work/bin/jq" <<'END'
#!/bin/sh
work=$(dirname "$(dirname "$0")")
case "$*" in *'phase = "restoring"'*) [ ! -e "$work/lib/andaru-update/gone.reserve" ] || exit 1 ;; esac
exec /usr/bin/env PATH=/usr/bin:/bin jq "$@"
END
      chmod +x "$work/bin/jq"
      When call boots "$old"
      The status should be success
      The value "$(data)" should equal old
    End
    It 'stops the boot when the image that passed cannot be made the default one'
      on_trial
      : >"$work/deaf"
      When call boots "$old"
      The status should be failure
      The stderr should include 'is not the default image'
      The value "$(data)" should equal new
    End
    It 'stops the boot when the snapshot is not the one of the trial'
      on_trial
      echo another >"$work/$snapshot/.snapshot"
      When call boots "$old"
      The status should be failure
      The stderr should be present
      The value "$(data)" should equal new
    End
    It 'stops the boot when the record cannot be read'
      echo '{"passed":' >"$work/$record"
      When call boots "$new"
      The status should be failure
      The stderr should be present
    End
  End

  It 'makes the state on btrfs when there is none'
    echo btrfs >"$work/fs"
    rm -r "$work/lib/andaru"
    When call boots "$new"
    The status should be success
    The contents of file "$work/calls" should equal "btrfs subvolume create $work/lib/andaru"
  End

  Describe 'after a failed check'
    back() { sh "$script" back; }
    looks_again='sleep 600
systemctl --no-block start andaru-update-trial.service'
    It 'restarts into the image that the trial came from, whatever is on the disk'
      on_trial
      on_disk "$new" "$third" "$old"
      When call back
      The status should be success
      The stderr should include "restarting into $old"
      The contents of file "$work/calls" should equal 'admin set-default 2
systemctl --no-block reboot'
      The value "$(get .trial.why)" should equal '"checks"'
      The value "$(data)" should equal new
    End
    It 'takes another image that passed when that one is gone'
      on_trial
      jq --arg third "$third" '.passed += [$third]' "$work/$record" >"$work/r"
      mv "$work/r" "$work/$record"
      on_disk "$new" "$third"
      When call back
      The stderr should include "restarting into $third"
    End
    It 'does not restart when no image that passed is left'
      on_trial
      on_disk "$new" "$third"
      When call back
      The status should be success
      The stderr should include 'this one goes on'
      The value "$(get '[.trial, .failed.why, .failed.reverted]')" should equal '[null,"checks",false]'
      The contents of file "$work/calls" should equal "$looks_again"
      The value "$(left)" should equal ''
    End
    It 'fails, to be tried again, when the image is not the default one then'
      on_trial
      : >"$work/deaf"
      When call back
      The status should be failure
      The stderr should include 'is not the default image'
      The contents of file "$work/calls" should equal 'admin set-default 1'
    End
    It 'has the image looked at again later without a trial'
      passed "$old"
      mkdir "$work/lib/andaru-update/gone.1"
      When call back
      The status should be success
      The contents of file "$work/calls" should equal "$looks_again"
      The value "$(left)" should equal ''
    End
    It 'waits for the lock'
      on_trial
      cat >"$work/bin/flock" <<'END'
#!/bin/sh
echo "flock $*" >>"$(dirname "$(dirname "$0")")/calls"
exit 1
END
      chmod +x "$work/bin/flock"
      When call back
      The status should be failure
      The contents of file "$work/calls" should equal 'flock -w 60 9'
    End
  End

  It 'keeps the snapshot of the trial and the room when it deletes'
    on_trial
    When run sh "$script" clean
    The value "$(left)" should equal 'snapshot '
    The path "$work/lib/andaru-update/gone.reserve" should be exist
  End

  Describe 'the count of an update'"'"'s starts'
    counted() { cat "$work/boot/grub2/grubenv" 2>/dev/null; }
    # stops IMAGE is the shutdown of IMAGE, once the boot loader has its entries for the next start.
    stops() { echo "$1" >"$work/booted"; sh "$script" arm; }

    It 'begins at the shutdown into an image that has not passed'
      passed "$old"
      on_disk "$new" "$old"
      When call stops "$old"
      The status should be success
      The value "$(counted)" should equal andaru_starts=3
      The contents of file "$work/boot/grub2/custom.cfg" should equal '# counts'
    End
    Parameters
      'the same image' "$old" "$old" "$old"
      'an image that passed' "$old $new" "$new" "$old"
      'the way back from a trial' "$old" "$old" "$new"
      'no image that passed' "" "$new" "$old"
      'another installation' "$old" fedora-coreos-2/deploy/bbbb.0 "$old"
    End
    It "does not begin for $1"
      # shellcheck disable=SC2086 # a list
      passed $2
      on_disk "$3" "$4"
      When call stops "$4"
      The status should be success
      The value "$(counted)" should equal ''
    End
  End

  Describe 'a shutdown with a count'
    It 'does not begin one when the second entry is another image'
      passed "$old"
      on_disk "$new" "$third" "$old"
      echo "$old" >"$work/booted"
      When run sh "$script" arm
      The status should be success
      The path "$work/boot/grub2/grubenv" should not be exist
    End
    counted() { cat "$work/boot/grub2/grubenv"; }
    left() { passed "$old"; on_disk "$new" "$old"; echo "andaru_starts=$1" >"$work/boot/grub2/grubenv"; echo "$old" >"$work/booted"; }

    It 'ends it when the next image has passed'
      left 0
      passed "$old" "$new"
      When run sh "$script" arm
      The status should be success
      The value "$(counted)" should equal ''
    End
    It 'ends it when a factory reset comes before the image has passed'
      left 2
      on_disk fedora-coreos-2/deploy/bbbb.0 "$new" "$old"
      echo "$new" >"$work/booted"
      When run sh "$script" arm
      The status should be success
      The value "$(counted)" should equal ''
    End
    It 'leaves the way back alone that could not be made to stay'
      left back
      jq -c --arg new "$new" '.failed = {image: $new}' "$work/$record" >"$work/r" && mv "$work/r" "$work/$record"
      When run sh "$script" arm
      The status should be success
      The value "$(counted)" should equal andaru_starts=back
    End
    It 'counts another update afresh'
      left back
      jq -c --arg third "$third" '.failed = {image: $third}' "$work/$record" >"$work/r" && mv "$work/r" "$work/$record"
      When run sh "$script" arm
      The status should be success
      The value "$(counted)" should equal andaru_starts=3
    End
  End

  Describe 'a counted start'
    counted() { cat "$work/boot/grub2/grubenv"; }
    left() { passed "$old"; on_disk "$new" "$old"; echo "andaru_starts=$1" >"$work/boot/grub2/grubenv"; }

    It 'of the update begins its trial, and is counted until it has passed'
      left 0
      When call boots "$new"
      The status should be success
      The value "$(counted)" should equal andaru_starts=3
      The value "$(get .trial.boots)" should equal 1
    End
    It 'of an image without a way back ends the count'
      left 0
      passed
      When call boots "$new"
      The status should be success
      The value "$(counted)" should equal ''
    End
    It 'of an image that passed ends the count'
      left 0
      passed "$new"
      When call boots "$new"
      The status should be success
      The value "$(counted)" should equal ''
    End
    It 'of the image before it, once none is left, says that the update did not start'
      left back
      When call boots "$old"
      The status should be success
      The error should include "$new did not start"
      The value "$(get '[.trial, .failed.image, .failed.version, .failed.digest, .failed.why, .failed.reverted, .failed.booted]')" \
        should equal "[null,\"$new\",\"Andaru 2 (Fedora CoreOS 45)\",\"sha256:bbbb\",\"start\",true,null]"
      The value "$(head -n 1 "$work/deployments")" should equal "$old"
      The value "$(counted)" should equal ''
      The value "$(data)" should equal old
    End
    It 'of the update that ends while the snapshot is made is one of the three'
      left 1
      # The count is looked at while the copy is made. That the copy fails then ends the test's boot soon.
      printf '#!/bin/sh\ncat "$(dirname "$0")/../boot/grub2/grubenv" >"$(dirname "$0")/../seen"\nexit 1\n' >"$work/bin/cp"
      chmod +x "$work/bin/cp"
      When call boots "$new"
      The status should be success
      The error should include 'restarting into'
      The contents of file "$work/seen" should equal andaru_starts=1
    End
    It 'puts the state back when the kernel failed at a later start of the trial'
      on_trial
      jq -c '.trial += {checks: [{check: "engine"}], detail: "x"}' "$work/$record" >"$work/r" && mv "$work/r" "$work/$record"
      echo andaru_starts=back >"$work/boot/grub2/grubenv"
      When call boots "$old"
      The status should be success
      The error should include "$new did not start"
      The value "$(get '[.trial, .failed.image, .failed.why, .failed.reverted, .failed.checks, .failed.detail]')" \
        should equal "[null,\"$new\",\"start\",true,null,null]"
      The value "$(data)" should equal old
      The value "$(counted)" should equal ''
    End
    Parameters
      2
      0
    End
    It "of the image before it changes nothing when somebody chose it in the boot menu with $1 left"
      left "$1"
      When call boots "$old"
      The status should be success
      The value "$(counted)" should equal "andaru_starts=$1"
      The value "$(get .failed)" should equal null
      The value "$(head -n 1 "$work/deployments")" should equal "$new"
    End
  End

  Describe 'a counted way back'
    counted() { cat "$work/boot/grub2/grubenv"; }
    left() { passed "$old"; on_disk "$new" "$old"; echo "andaru_starts=$1" >"$work/boot/grub2/grubenv"; }

    It 'is taken again at the next start when it cannot be made to stay'
      left back
      echo 'admin set-default' >"$work/fail"
      When call boots "$old"
      The status should be success
      The error should include 'not noted'
      The value "$(counted)" should equal andaru_starts=back
    End
    It 'does not become the default image when the count cannot be set'
      left back
      echo 'grub2-editenv '"$work/boot/grub2/grubenv"' set' >"$work/fail"
      When call boots "$old"
      The status should be success
      The error should include 'cannot be set'
      The value "$(head -n 1 "$work/deployments")" should equal "$new"
      The value "$(counted)" should equal andaru_starts=back
    End
    It 'does not follow a choice in the boot menu when the last start is counted and that cannot be changed'
      on_trial
      echo andaru_starts=0 >"$work/boot/grub2/grubenv"
      echo 'grub2-editenv '"$work/boot/grub2/grubenv"' set' >"$work/fail"
      When call boots "$old"
      The status should be failure
      The error should include 'cannot be set'
      The value "$(head -n 1 "$work/deployments")" should equal "$new"
    End
    It 'from a failed check does not wait for the count'
      on_trial
      echo "$new" >"$work/booted"
      echo andaru_starts=3 >"$work/boot/grub2/grubenv"
      echo 'grub2-editenv '"$work/boot/grub2/grubenv"' set' >"$work/fail"
      When run sh "$script" back
      The status should be success
      The error should include 'cannot be set'
      The value "$(head -n 1 "$work/deployments")" should equal "$old"
      The contents of file "$work/calls" should include 'systemctl --no-block reboot'
    End
    It 'is taken again too when the update was on trial'
      on_trial
      echo andaru_starts=back >"$work/boot/grub2/grubenv"
      echo 'admin set-default' >"$work/fail"
      When call boots "$old"
      The status should be failure
      The error should include 'is not the default image'
      The value "$(counted)" should equal andaru_starts=back
    End
    It 'never leaves "back" once the entries have changed places'
      left back
      echo 'grub2-editenv '"$work/boot/grub2/grubenv"' unset' >"$work/fail"
      When call boots "$old"
      The status should be success
      The error should include 'counts on as before'
      The value "$(head -n 1 "$work/deployments")" should equal "$old"
      The value "$(counted)" should equal andaru_starts=3
    End
    It 'stays after the start of the image before the update'
      left back
      echo "$old" >"$work/booted"
      When run sh "$script" clean
      The status should be success
      The value "$(counted)" should equal andaru_starts=back
    End
    It 'counts afresh before the entries change places, whoever has them do so'
      on_trial
      echo andaru_starts=0 >"$work/boot/grub2/grubenv"
      echo 'grub2-editenv '"$work/boot/grub2/grubenv"' unset' >"$work/fail"
      When call boots "$old"
      The status should be success
      The error should include 'counts on as before'
      The value "$(data)" should equal old
      The value "$(counted)" should equal andaru_starts=3
    End
    It 'ends with the trial, for an update that passed'
      passed "$old" "$new"
      on_disk "$new" "$old"
      echo "$new" >"$work/booted"
      echo andaru_starts=3 >"$work/boot/grub2/grubenv"
      When run sh "$script" clean
      The status should be success
      The value "$(counted)" should equal ''
    End
  End
End

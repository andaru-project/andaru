#shellcheck shell=sh
# The generator that mounts the running installation's /var
# (image/files/usr/lib/systemd/system-generators/andaru-var-generator).

Describe 'andaru-var-generator'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  generator="$root/image/files/usr/lib/systemd/system-generators/andaru-var-generator"

  # Two disks with an Andaru each, the running one on sda.
  setup() {
    work=$(mktemp -d)
    mkdir -p "$work/early" "$work/sys/dev/block"
    for disk in sda sdb; do
      for part in 4:root 5:andaru-var; do
        dir=$work/sys/devices/$disk/$disk${part%%:*}
        mkdir -p "$dir"
        printf 'DEVNAME=%s\nDEVTYPE=partition\nPARTNAME=%s\n' "$disk${part%%:*}" "${part#*:}" >"$dir/uevent"
      done
    done
    ln -s ../../devices/sda/sda4 "$work/sys/dev/block/8:4"
    ln -s ../../devices/sdb/sdb4 "$work/sys/dev/block/8:20"
    printf '%s\n' '22 1 0:20 / / ro - overlay composefs ro' '23 22 8:4 / /sysroot ro - xfs /dev/sda4 rw' >"$work/mountinfo"
    export ANDARU_CMDLINE="$work/cmdline" ANDARU_MOUNTINFO="$work/mountinfo" ANDARU_SYS="$work/sys"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  generate() {
    echo "$1" >"$work/cmdline"
    sh "$generator" "$work/normal" "$work/early" "$work/late"
  }
  ostree=/ostree/boot.1/fedora-coreos/0123abcd/0

  It 'mounts the directory of the stateroot that runs, from the disk it runs from'
    When call generate "console=tty0 ostree=$ostree rw"
    The status should be success
    The contents of file "$work/early/var.mount" should include 'What=/dev/sda5
Where=/var
Options=X-mount.subdir=fedora-coreos'
    The value "$(cat "$work/early/local-fs.target.requires/var.mount")" should equal "$(cat "$work/early/var.mount")"
  End
  It 'follows a boot of another installation'
    When call generate 'ostree=/ostree/boot.0/andaru-2/0123abcd/1'
    The contents of file "$work/early/var.mount" should include 'Options=X-mount.subdir=andaru-2'
  End
  It 'names a device that never exists, not the partition of another disk, when the disk has none'
    rm "$work/sys/devices/sda/sda5/uevent"
    When call generate "ostree=$ostree"
    The contents of file "$work/early/var.mount" should include 'What=/dev/no-andaru-var-on-this-disk
'
  End
  It 'does nothing where no installation booted'
    When call generate 'console=tty0'
    The status should be success
    The path "$work/early/var.mount" should not be exist
  End

  Describe 'the options of btrfs'
    Parameters
      '' ''
      'andaru.btrfs.compress=lzo' ''
      'andaru.fs=xfs andaru.btrfs.autodefrag=on' ''
      'andaru.fs=btrfs' ',compress=zstd,noatime'
      'andaru.fs=btrfs andaru.btrfs.compress=zstd andaru.btrfs.atime=off andaru.btrfs.autodefrag=off' ',compress=zstd,noatime'
      'andaru.fs=btrfs andaru.btrfs.compress=lzo andaru.btrfs.atime=on andaru.btrfs.autodefrag=on' ',compress=lzo,autodefrag'
      'andaru.fs=btrfs andaru.btrfs.compress=off andaru.btrfs.atime=on' ''
      'andaru.fs=btrfs andaru.btrfs.compress=gzip,subvol=x andaru.btrfs.atime=* andaru.btrfs.autodefrag=yes' ',compress=zstd,noatime'
    End
    It "are '$2' for '$1'"
      When call generate "ostree=$ostree $1"
      The status should be success
      The line 8 of contents of file "$work/early/var.mount" should equal "Options=X-mount.subdir=fedora-coreos$2"
    End
  End

  It 'reads each choice as the installer does'
    both() {
      sed -n '/^btrfs_options() {/,/^}/p' "$generator" >"$work/generator"
      sed -n '/^btrfs_options() {/,/^}/p' "$root/image/iso/andaru-install" >"$work/installer"
      [ -s "$work/generator" ] && cmp "$work/generator" "$work/installer"
    }
    When call both
    The status should be success
  End
End

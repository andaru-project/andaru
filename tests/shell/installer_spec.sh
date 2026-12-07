#shellcheck shell=sh
# The ISO's installer (image/iso/andaru-install): each step against captures of the live system, and the seed it
# writes against docs/dev/install-seed.md's fixtures, byte for byte.

Describe 'andaru-install'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  data="$root/tests/shell/installer"
  seeds="$root/image/iso/testdata"
  # The fixture's hashes, of install-seed-fixture-2026; the specs never run andaru itself.
  fixture_hash=$(jq -r .adminPasswordHash "$seeds/management.json")
  fixture_console_hash=$(jq -r .adminConsoleHash "$seeds/management.json")
  Include "$root/image/iso/andaru-install"
  # Never the real one, anywhere in these specs: they run as root on the test host.
  systemctl() { echo "systemctl $*"; }

  Describe 'IPv4 answers'
    Parameters
      192.168.1.1/24 success
      10.0.0.0/31 success
      10.0.0.1/32 success
      192.168.01.1/24 failure
      192.168.1.0/24 failure
      192.168.1.255/24 failure
      127.0.0.1/8 failure
      224.0.0.1/24 failure
      0.0.0.0/8 failure
      192.168.1.1/0 failure
      192.168.1.1/33 failure
      192.168.1.1/024 failure
      192.168.1.1 failure
      1.2.3/24 failure
      256.1.1.1/24 failure
    End
    It "holds $1 to the validator's rules for a host address"
      When call ip4_local "$1"
      The status should be "$2"
    End
  End

  Describe 'the DHCP range offered'
    Parameters
      192.168.1.1/24 192.168.1.100-192.168.1.199
      10.0.0.254/24 10.0.0.100-10.0.0.199
      192.168.1.150/24 192.168.1.100-192.168.1.149
      192.168.1.110/24 192.168.1.111-192.168.1.199
      10.1.2.3/8 10.1.2.100-10.1.2.199
      172.16.5.1/16 172.16.5.100-172.16.5.199
      192.168.1.129/25 192.168.1.178-192.168.1.227
      192.168.1.1/28 192.168.1.6-192.168.1.11
      192.168.1.1/29 192.168.1.3-192.168.1.5
      192.168.1.4/29 192.168.1.3-192.168.1.3
      192.168.1.1/30 ''
      192.168.1.0/31 ''
      192.168.1.1/32 ''
    End
    It "derives $2 for $1 as config.DefaultDHCP does"
      When call dhcp_default "$1"
      The output should equal "$2"
    End
  End

  Describe 'DHCP ranges'
    Parameters
      192.168.1.1/24 192.168.1.100-192.168.1.199 success
      192.168.1.1/24 192.168.1.2-192.168.1.254 success
      192.168.1.1/24 192.168.1.50-192.168.1.50 success
      192.168.1.1/24 192.168.1.0-192.168.1.99 failure
      192.168.1.1/24 192.168.1.100-192.168.1.255 failure
      192.168.1.1/24 192.168.1.1-192.168.1.99 failure
      192.168.1.50/24 192.168.1.2-192.168.1.99 failure
      192.168.1.1/24 192.168.1.199-192.168.1.100 failure
      192.168.1.1/24 192.168.2.100-192.168.2.199 failure
      192.168.1.1/24 192.168.1.100 failure
      192.168.1.1/24 192.168.1.100-192.168.01.199 failure
      192.168.1.1/24 '192.168.1.100 - 192.168.1.199' failure
      10.0.0.0/31 10.0.0.1-10.0.0.1 success
      10.1.2.3/8 10.200.0.0-10.200.0.255 success
    End
    It "holds $2 on $1 to the validator's rules for a DHCP range"
      M_ADDR=$1
      When call dhcp_range "$2"
      The status should be "$3"
    End
  End

  Describe 'IPv4 unicast addresses'
    Parameters
      255.255.255.255 failure
      0.0.0.0 failure
      239.255.255.255 failure
      224.0.0.0 failure
      240.0.0.1 success
      126.255.255.255 success
      128.0.0.1 success
    End
    It "checks $1 as Go's validUnicast does"
      When call ip4_unicast "$1"
      The status should be "$2"
    End
  End

  Describe 'disks'
    stick=$(cat "$data/lsblk-stick.json")
    It 'finds the boot medium from a partition of an isohybrid stick'
      When call boot_disk "$stick" /dev/sdb1
      The output should equal sdb
    End
    It 'finds the boot medium from an optical drive'
      When call boot_disk "$stick" /dev/sr0
      The output should equal sr0
    End
    It 'lists writable disks of 8 GB or more, never the boot medium, a read-only disk or zram'
      When call disks "$stick" sdb
      The output should equal 'sda /dev/sda 32000000000 QEMU_HARDDISK
vdb /dev/vdb 12884901888 '
    End
    It 'refuses a disk other than the target with a filesystem labelled boot'
      When call boot_labels "$(cat "$data/lsblk-stray-boot.json")" sda
      The output should equal '/dev/sdd3 on /dev/sdd'
    End
    It 'accepts a boot label on the target itself'
      When call boot_labels "$(cat "$data/lsblk-stray-boot.json")" sdd
      The output should equal ''
    End
    It 'reads andaru.disk= from the kernel command line'
      CMDLINE="$data/cmdline"
      When call cmdline_disk
      The output should equal /dev/disk/by-id/ata-QEMU_HARDDISK_QM00001
    End
    It 'takes the last andaru.disk=, as the kernel does'
      CMDLINE=$(mktemp)
      echo 'andaru.disk=/dev/sda console=tty0 andaru.disk=/dev/vdb' >"$CMDLINE"
      When call cmdline_disk
      The output should equal /dev/vdb
      rm -f "$CMDLINE"
    End
    It 'keeps the loop device when its file is in RAM'
      findmnt() { case $* in *FSTYPE*) echo tmpfs ;; *-T*) echo tmpfs ;; *) echo /dev/loop0 ;; esac; }
      losetup() { echo /run/andaru.iso; }
      When call boot_source
      The output should equal /dev/loop0
    End
    It 'follows a loop device backed by a disk, and from its partition'
      findmnt() { echo /dev/loop0p1; }
      losetup() { [ "$3" = /dev/loop0 ] && echo /dev/sdb; }
      When call boot_source
      The output should equal /dev/sdb
    End
    It 'fails when the file is on a filesystem it cannot follow'
      findmnt() { case $* in *FSTYPE*) echo zfs ;; *-T*) echo tank/home ;; *) echo /dev/loop0 ;; esac; }
      losetup() { echo /home/me/andaru.iso; }
      When call boot_source
      The status should be failure
      The output should equal ''
    End
    It 'drops a btrfs subvolume from the device holding the file'
      findmnt() { case $* in *FSTYPE*) echo btrfs ;; *-T*) echo '/dev/sdb2[/@home]' ;; *) echo /dev/loop0 ;; esac; }
      losetup() { echo /home/me/andaru.iso; }
      When call boot_source
      The output should equal /dev/sdb2
    End
    It 'follows a loop-mounted ISO to the stick holding its file'
      findmnt() { case $* in *FSTYPE*) echo vfat ;; *-T*) echo /dev/sdb1 ;; *) echo /dev/loop0 ;; esac; }
      losetup() { echo /run/ventoy/andaru.iso; }
      When call boot_source
      The output should equal /dev/sdb1
    End
    It 'resolves andaru.disk= through a link to a listed disk'
      link=$(mktemp -u)
      ln -s /dev/sda "$link"
      When call resolve_disk "$link" "$(disks "$stick" sdb)"
      The output should equal 'sda /dev/sda 32000000000 QEMU_HARDDISK'
      rm -f "$link"
    End
    It 'refuses andaru.disk= naming the boot medium'
      When call resolve_disk /dev/sdb "$(disks "$stick" sdb)"
      The status should be failure
    End
    It 'refuses andaru.disk= naming a disk under 8 GB'
      When call resolve_disk /dev/vda "$(disks "$stick" sdb)"
      The status should be failure
    End
  End

  Describe 'NICs'
    It 'lists physical Ethernet ports with their permanent MAC, lowercased'
      SYS=$(mktemp -d)
      When call nics "$(cat "$data/ip-link.json")"
      The output should equal 'enp1s0 52:54:00:aa:bb:01
enp2s0 52:54:00:aa:bb:02'
      rm -rf "$SYS"
    End
    It 'leaves out Wi-Fi'
      SYS=$(mktemp -d)
      mkdir -p "$SYS/class/net/enp2s0/wireless"
      When call nics "$(cat "$data/ip-link.json")"
      The output should equal 'enp1s0 52:54:00:aa:bb:01'
      rm -rf "$SYS"
    End
  End

  Describe 'the seed'
    It 'matches management.json'
      reset_answers; M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=192.168.1.100-192.168.1.199 M_HASH=$fixture_hash M_CONSOLE_HASH=$fixture_console_hash
      When call eval 'seed_json | cmp - "$seeds/management.json"'
      The status should be success
    End
    It 'matches management-dhcp-off.json'
      reset_answers; M_MAC=52:54:00:aa:bb:01 M_ADDR=10.0.0.1/30 M_HASH=$fixture_hash M_CONSOLE_HASH=$fixture_console_hash
      When call eval 'seed_json | cmp - "$seeds/management-dhcp-off.json"'
      The status should be success
    End
  End

  # The screens, driven through ui() with scripted answers, one per line; "<cancel>" cancels, and a yes/no question
  # takes "yes" or "no".
  Describe 'the questions'
    setup() {
      work=$(mktemp -d)
      mkdir -p "$work/sys/class/net/enp1s0" "$work/sys/class/net/enp2s0" "$work/sys/block/sda" "$work/sys/block/vdb"
      echo 7 >"$work/sys/block/sda/diskseq"
      echo 1 >"$work/sys/class/net/enp1s0/carrier"
      SYS=$work/sys CMDLINE=$work/cmdline
      echo 'console=tty0' >"$CMDLINE"
    }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    # Each call's arguments go to ui.log, one line per call. Running out of answers cancels, so a flow that asks more
    # than its script fails instead of looping.
    ui() {
      printf '%s|' "$@" >>"$work/ui.log"
      echo >>"$work/ui.log"
      [ -s "$work/answers" ] || { echo exhausted >>"$work/said"; return 1; }
      answer=$(sed -n 1p "$work/answers")
      sed -i 1d "$work/answers"
      case $answer in '<cancel>') return 1 ;; esac
      case " $* " in *" --yesno "*) [ "$answer" = yes ]; return ;; esac
      printf '%s\n' "$answer"
    }
    say() { printf '%s\n' "$1" >>"$work/said"; }
    lsblk_json() { cat "$data/lsblk-stick.json"; }
    boot_source() { echo /dev/sdb1; }
    ip_links() { cat "$data/ip-link.json"; }
    ip() { :; }
    sleep() { :; }
    answers() { printf '%s\n' "$@" >"$work/answers"; }
    # The password policy, as andaru hash-password applies it, for the passwords these specs type; what it read is
    # logged, to show the password went in on standard input.
    hash_password() {
      read -r typed
      printf '%s\n' "$typed" >>"$work/hashed"
      case $typed in admin*) return 1 ;; esac
      printf '%s\n%s\n' "$fixture_hash" "$fixture_console_hash"
    }

    It 'collects management.json, asking again after a refused address'
      answers sda enp1s0 192.168.1.0/24 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The contents of file "$work/said" should equal 'That is not a usable IPv4 host address with its prefix length.'
      The contents of file "$work/ui.log" should include 'Management: enp1s0 (52:54:00:aa:bb:01), 192.168.1.1/24'
      The contents of file "$work/hashed" should equal 'install-seed-fixture-2026'
    End
    It 'offers the derived DHCP range, and asks again after a refused one'
      answers sda enp1s0 192.168.1.1/24 yes 192.168.1.1-192.168.1.99 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The contents of file "$work/said" should start with 'That is not a range in the management subnet'
      The contents of file "$work/ui.log" should include '--yesno|Run a DHCP server on the management LAN?'
      The contents of file "$work/ui.log" should include '--inputbox|DHCP range on the management LAN, as first-last, or empty for none.|12|76|192.168.1.100-192.168.1.199|'
      The contents of file "$work/ui.log" should include 'DHCP server: 192.168.1.100 to 192.168.1.199'
    End
    It 'runs no DHCP server when told no'
      answers sda enp1s0 192.168.1.1/24 no install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The variable M_DHCP should equal ''
      The contents of file "$work/ui.log" should include 'DHCP server: off'
    End
    It 'offers no DHCP server on a subnet with no room for one'
      answers sda enp1s0 10.0.0.1/30 no install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management-dhcp-off.json"'
      The status should be success
      The contents of file "$work/ui.log" should include '--defaultno|--yesno|Run a DHCP server'
    End
    It 'takes an empty range for no DHCP server, on a subnet with no room for one'
      answers sda enp1s0 10.0.0.1/32 yes '' install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The variable M_DHCP should equal ''
    End
    It 'asks for the password again when the two differ or the policy refuses it'
      answers sda enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 violet-lemur-2026 violet-lemur-2027 admin-box-2026 admin-box-2026 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The line 1 of contents of file "$work/said" should equal 'The two passwords differ.'
      The line 2 of contents of file "$work/said" should start with 'That password is refused'
      The contents of file "$work/ui.log" should include '--passwordbox|Password for admin'
      The contents of file "$work/ui.log" should not include 'violet-lemur'
    End
    It 'stops when the password cannot be hashed'
      hash_password() { cat >/dev/null; return 2; }
      answers sda enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'The password could not be hashed: see '
    End
    It 'stops when andaru gives no console hash'
      hash_password() { cat >/dev/null; echo "$fixture_hash"; }
      answers sda enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'The password could not be hashed: see '
    End
    It 'lists every port for management'
      answers sda '<cancel>'
      When call questions
      The status should equal 1
      The line 2 of contents of file "$work/ui.log" should start with '--menu|The management port'
      The line 2 of contents of file "$work/ui.log" should include '|enp1s0|'
      The line 2 of contents of file "$work/ui.log" should include '|enp2s0|'
    End
    It 'notes a disk under 20 GB'
      answers '<cancel>'
      When call questions
      The status should equal 1
      The line 1 of contents of file "$work/ui.log" should include '|vdb|12.9 GB, small: add-ons will need more room'
      The line 1 of contents of file "$work/ui.log" should not include 'sdb'
    End
    It 'refuses a management port whose MAC another port shares'
      ip_links() { jq '.[2].address = "52:54:00:aa:bb:01"' "$data/ip-link.json"; }
      answers sda enp1s0
      When call questions
      The status should equal 1
      The contents of file "$work/said" should equal "Another port has enp1s0's MAC address (52:54:00:aa:bb:01), so Andaru could not tell them apart."
    End
    It 'cancels, rather than answering No, on Escape at a yes/no question'
      ui() { case " $* " in *" --yesno "*) return 255 ;; esac; sed -n 1p "$work/answers"; sed -i 1d "$work/answers"; }
      answers sda enp1s0 192.168.1.1/24
      When call questions
      The status should equal 1
    End
    It 'does not offer an answer starting with "-" back to whiptail'
      answers sda enp1s0 --bad 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The contents of file "$work/ui.log" should include '--inputbox|Management IPv4 address and prefix length. The rest of the network is set up in the web interface.|12|76||'
    End
    It 'starts over when the typed disk name is wrong'
      answers sda enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sdb
      When call questions
      The status should equal 1
      The contents of file "$work/said" should equal 'That was not sda; nothing was written.'
    End
    It 'stops when the chosen disk has no sequence number'
      answers vdb
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'The kernel gives vdb no disk sequence number'
    End
    It 'stops when andaru.disk= names the boot medium'
      echo 'console=tty0 andaru.disk=/dev/sdb' >"$CMDLINE"
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'andaru.disk=/dev/sdb cannot be installed to'
    End
    It 'stops when another disk has a filesystem labelled boot'
      lsblk_json() { cat "$data/lsblk-stray-boot.json"; }
      answers sda
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'Another disk has a filesystem labelled "boot" (/dev/sdd3 on /dev/sdd)'
    End
    It 'skips the typed confirmation with andaru.disk='
      echo 'console=tty0 andaru.disk=/dev/sda' >"$CMDLINE"
      answers enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes
      When call questions
      The status should equal 0
      The variable DISK should equal /dev/sda
    End
  End

  # The write, with every command that touches a disk replaced by one that logs its arguments.
  Describe 'the write'
    setup() {
      work=$(mktemp -d)
      mkdir -p "$work/iso" "$work/sys/class/block/sda4" "$work/sys/block/sda" "$work/root"
      echo 7 >"$work/sys/block/sda/diskseq"
      echo archive >"$work/iso/andaru.oci"
      echo 4 >"$work/sys/class/block/sda4/partition"
      ISO=$work/iso SYS=$work/sys
      # A function cannot carry this name in every POSIX shell.
      mkdir "$work/bin"
      printf '#!/bin/sh\necho "coreos-installer $*" >>"%s/log"\n' "$work" >"$work/bin/coreos-installer"
      chmod +x "$work/bin/coreos-installer"
      PATH=$work/bin:$PATH
      reset_answers
      DISK=/dev/sda DISK_NAME=sda DISK_LINE='sda /dev/sda 32000000000 QEMU_HARDDISK' DISK_SEQ=7 BOOT=sdb
      M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=192.168.1.100-192.168.1.199
    }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    log() { echo "$*" >>"$work/log"; }
    lsblk_json() { jq '.blockdevices += [{name: "sda4", path: "/dev/sda4", type: "part", size: 1, ro: false, pkname: "sda", label: "root", fstype: "xfs", model: null}]' "$data/lsblk-stick.json"; }
    sgdisk() { log sgdisk "$@"; }
    udevadm() { log udevadm "$@"; }
    growpart() { log growpart "$@"; return "${GROWPART_STATUS:-0}"; }
    mount() { log mount "$@"; [ -n "${NO_STATEROOT:-}" ] || mkdir -p "$2/$STATEROOT_VAR"; }
    xfs_growfs() { log xfs_growfs; }
    umount() { log umount; cp -R "$1/." "$work/root/"; rm -rf "${1:?}/ostree"; }
    uname() { echo x86_64; }
    sync() { :; }
    stage() { printf '%s\n' "$work/root/$STATEROOT_VAR/andaru-install"; }

    It 'runs the spike'"'"'s steps in order and leaves the archive and the seed, 0700 and 0600'
      When call write_install
      The status should equal 0
      The output should include 'andaru-install: coreos-installer install /dev/sda'
      The contents of file "$work/log" should equal "coreos-installer install /dev/sda --console tty0 --console ttyS0,115200n8 --ignition-file $DEST_IGN
sgdisk --disk-guid=R --move-second-header /dev/sda
udevadm settle
growpart /dev/sda 4
mount /dev/sda4 $(sed -n 's/^mount \/dev\/sda4 //p' "$work/log")
xfs_growfs
umount"
      The contents of file "$(stage)/andaru.oci" should equal archive
      The contents of file "$(stage)/install-seed.json" should equal "$(seed_json)"
      The value "$(stat -c %a "$(stage)")" should equal 700
      The value "$(stat -c %a "$(stage)/install-seed.json")" should equal 600
      The path "$(stage)/.andaru.oci.partial" should not be exist
    End
    It 'goes on when growpart has nothing to grow'
      GROWPART_STATUS=1
      When call write_install
      The status should equal 0
      The output should include 'andaru-install: grow /dev/sda 4'
    End
    It 'stops when growpart fails'
      GROWPART_STATUS=2
      When call write_install
      The status should equal 1
      The output should include 'andaru-install: grow /dev/sda 4'
      The error should equal 'andaru-install: failed: grow /dev/sda 4'
      The contents of file "$work/log" should not include mount
    End
    It 'fails, and unmounts, when the root has no stateroot'
      NO_STATEROOT=1
      When call write_install
      The status should equal 1
      The output should include 'andaru-install: umount'
      The error should include 'failed: test -d'
      The path "$work/root/$STATEROOT_VAR" should not be exist
    End
    It 'refuses a boot label on a disk plugged in since the disk screen'
      lsblk_json() { jq '.blockdevices += [{name: "sda4", path: "/dev/sda4", type: "part", size: 1, ro: false, pkname: "sda", label: "root", fstype: "xfs", model: null}, {name: "sde2", path: "/dev/sde2", type: "part", size: 1, ro: false, pkname: "sde", label: "boot", fstype: "ext4", model: null}]' "$data/lsblk-stick.json"; }
      When call write_install
      The status should equal 1
      The error should equal 'andaru-install: remove the disk with /dev/sde2 on /dev/sde: a filesystem labelled boot would stop the first boot'
      The path "$work/log" should not be exist
    End
    It 'refuses a disk replaced since it was chosen'
      echo 42 >"$work/sys/block/sda/diskseq"
      DISK_SEQ=41
      When call write_install
      The status should equal 1
      The error should equal 'andaru-install: /dev/sda was replaced since it was chosen'
      The path "$work/log" should not be exist
    End
    It 'refuses a disk whose sequence number cannot be read'
      rm "$work/sys/block/sda/diskseq"
      DISK_SEQ=''
      When call write_install
      The status should equal 1
      The error should equal 'andaru-install: /dev/sda was replaced since it was chosen'
    End
    It 'refuses a disk that is no longer the one chosen'
      DISK_LINE='sda /dev/sda 64000000000 Other'
      When call write_install
      The status should equal 1
      The error should include '/dev/sda is no longer the disk chosen'
      The path "$work/log" should not be exist
    End
  End

  Describe 'the password hash'
    setup() {
      work=$(mktemp -d)
      mkdir -p "$work/iso"
      # The medium's andaru, standing in for andaru hash-password: it says how it was called and what it read.
      printf '#!/bin/sh\necho "$0 $*: $(cat)"\n' >"$work/iso/andaru"
      chmod 0444 "$work/iso/andaru"
      ISO=$work/iso RUN=$work/run
      mkdir -p "$RUN"
    }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    It 'runs the andaru on the medium from /run, the password on standard input'
      When call eval 'printf "%s\n" violet-lemur-2026 | hash_password'
      The status should be success
      The output should equal "$work/run/andaru-hash-password hash-password: violet-lemur-2026"
      The path "$work/run/andaru-hash-password" should be executable
    End
  End

  Describe 'the console lock'
    setup() { work=$(mktemp -d); mkdir -p "$work/iso"; : >"$work/iso/andaru.oci"; : >"$work/iso/andaru"; ISO=$work/iso RUN=$work; }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    session() { echo session; }
    tty() { echo /dev/tty1; }

    It 'refuses to start without the archive'
      rm "$work/iso/andaru.oci"
      When run main
      The status should equal 1
      The error should include 'andaru.oci is missing'
    End
    It 'refuses to start without andaru, which hashes the admin password'
      rm "$work/iso/andaru"
      When run main
      The status should equal 1
      The error should include 'andaru is missing'
    End
    It 'starts a session once Enter is pressed'
      Data
        #|
      End
      When run main
      The status should equal 0
      The output should include session
      The contents of file "$work/andaru-install.console" should equal tty1
    End
    It 'names the console installing, and starts no session, while the lock is held'
      echo ttyS0 >"$work/andaru-install.console"
      exec 8>>"$work/andaru-install.lock"
      flock -n 8
      Data
        #|
      End
      When run main
      The output should include 'The installer is running on ttyS0.'
      The output should not include session
    End
  End
  Describe 'the summary'
    It 'names the disk, the port, the address and the DHCP server'
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=192.168.1.100-192.168.1.199
      When call summary
      The output should equal 'Disk: /dev/sda (everything on it will be erased)
Management: enp1s0 (52:54:00:aa:bb:01), 192.168.1.1/24
DHCP server: 192.168.1.100 to 192.168.1.199
Administrator: admin, on the web interface and the console, with the password given'
    End
    It 'says when the DHCP server is off'
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=''
      When call summary
      The line 3 of output should equal 'DHCP server: off'
    End
  End

  Describe 'the end of an install'
    setup() { work=$(mktemp -d); DISK=/dev/sda; }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    questions() { return 0; }
    write_install() { return 0; }
    clear() { :; }
    It 'powers off once Enter is pressed, so the medium comes out with the box off'
      Data
        #|
      End
      When run session
      The status should equal 0
      The output should include 'Press Enter to power off. Then remove the install medium'
      The output should include 'systemctl poweroff'
    End
    It 'says to hold the power button, and stops, when the power-off fails'
      systemctl() { echo "systemctl $*"; return 1; }
      Data
        #|
      End
      When run session
      The status should equal 1
      The output should include 'hold the power button'
    End
    It 'does not power off at the end of input'
      When run session </dev/null
      The status should equal 0
      The output should not include systemctl
    End
  End
End

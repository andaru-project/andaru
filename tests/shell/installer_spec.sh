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
    It 'lists writable disks that are large enough, never the boot medium, a read-only disk or zram'
      When call disks "$stick" sdb
      The output should equal 'sda /dev/sda 32000000000 QEMU_HARDDISK
vdb /dev/vdb 128849018880 '
    End
    It 'takes a disk of 24 GB, and none that is smaller'
      sized() { disks "$(echo "$stick" | jq --argjson size "$1" '(.blockdevices[] | select(.name == "sda")).size = $size')" sdb | cut -d' ' -f1 | paste -sd' '; }
      When call sized 24000000000
      The output should equal "sda vdb"
      The value "$(sized 23999999999)" should equal vdb
    End
    It 'refuses a disk other than the target with a file system labeled boot'
      When call other_partitions "$(cat "$data/lsblk-stray-boot.json")" sda
      The output should equal '/dev/sdd3 on /dev/sdd (file system labeled boot)'
    End
    It 'refuses a disk other than the target with a partition named andaru-var'
      other='.blockdevices += [{name: "sde2", path: "/dev/sde2", type: "part", pkname: "sde", label: null, partlabel: "andaru-var"}]'
      When call other_partitions "$(echo "$stick" | jq "$other")" sda
      The output should equal '/dev/sde2 on /dev/sde (partition named andaru-var)'
    End
    It 'accepts such a partition on the target itself'
      other='.blockdevices += [{name: "sda5", path: "/dev/sda5", type: "part", pkname: "sda", label: null, partlabel: "andaru-var"}]'
      When call other_partitions "$(echo "$stick" | jq "$other")" sda
      The output should equal ''
    End
    It 'accepts a boot label on the target itself'
      When call other_partitions "$(cat "$data/lsblk-stray-boot.json")" sdd
      The output should equal ''
    End
    It 'reads andaru.disk= from the kernel command line'
      CMDLINE="$data/cmdline"
      When call cmdline andaru.disk
      The output should equal /dev/disk/by-id/ata-QEMU_HARDDISK_QM00001
    End
    It 'takes the last andaru.disk=, as the kernel does'
      CMDLINE=$(mktemp)
      echo 'andaru.disk=/dev/sda console=tty0 andaru.disk=/dev/vdb' >"$CMDLINE"
      When call cmdline andaru.disk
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
    It 'refuses andaru.disk= naming a disk that is too small'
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
      answers sda xfs enp1s0 192.168.1.0/24 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The contents of file "$work/said" should equal 'That is not a usable IPv4 host address with its prefix length.'
      The contents of file "$work/ui.log" should include 'Management: enp1s0 (52:54:00:aa:bb:01), 192.168.1.1/24'
      The contents of file "$work/hashed" should equal 'install-seed-fixture-2026'
    End
    It 'offers the derived DHCP range, and asks again after a refused one'
      answers sda xfs enp1s0 192.168.1.1/24 yes 192.168.1.1-192.168.1.99 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The contents of file "$work/said" should start with 'That is not a range in the management subnet'
      The contents of file "$work/ui.log" should include '--yesno|Run a DHCP server on the management LAN?'
      The contents of file "$work/ui.log" should include '--inputbox|DHCP range on the management LAN, as first-last, or empty for none.|12|76|192.168.1.100-192.168.1.199|'
      The contents of file "$work/ui.log" should include 'DHCP server: 192.168.1.100 to 192.168.1.199'
    End
    It 'runs no DHCP server when told no'
      answers sda xfs enp1s0 192.168.1.1/24 no install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The variable M_DHCP should equal ''
      The contents of file "$work/ui.log" should include 'DHCP server: off'
    End
    It 'offers no DHCP server on a subnet with no room for one'
      answers sda xfs enp1s0 10.0.0.1/30 no install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management-dhcp-off.json"'
      The status should be success
      The contents of file "$work/ui.log" should include '--defaultno|--yesno|Run a DHCP server'
    End
    It 'takes an empty range for no DHCP server, on a subnet with no room for one'
      answers sda xfs enp1s0 10.0.0.1/32 yes '' install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The variable M_DHCP should equal ''
    End
    It 'asks for the password again when the two differ or the policy refuses it'
      answers sda xfs enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 violet-lemur-2026 violet-lemur-2027 admin-box-2026 admin-box-2026 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/management.json"'
      The status should be success
      The line 1 of contents of file "$work/said" should equal 'The two passwords differ.'
      The line 2 of contents of file "$work/said" should start with 'That password is refused'
      The contents of file "$work/ui.log" should include '--passwordbox|Password for admin'
      The contents of file "$work/ui.log" should not include 'violet-lemur'
    End
    It 'stops when the password cannot be hashed'
      hash_password() { cat >/dev/null; return 2; }
      answers sda xfs enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'The password could not be hashed: see '
    End
    It 'stops when andaru gives no console hash'
      hash_password() { cat >/dev/null; echo "$fixture_hash"; }
      answers sda xfs enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026
      When call questions
      The status should equal 2
      The contents of file "$work/said" should start with 'The password could not be hashed: see '
    End
    It 'lists every port for management'
      answers sda xfs '<cancel>'
      When call questions
      The status should equal 1
      The line 3 of contents of file "$work/ui.log" should start with '--menu|The management port'
      The line 3 of contents of file "$work/ui.log" should include '|enp1s0|'
      The line 3 of contents of file "$work/ui.log" should include '|enp2s0|'
    End
    It 'offers the disks with their sizes'
      answers '<cancel>'
      When call questions
      The status should equal 1
      The line 1 of contents of file "$work/ui.log" should include '|vdb|128.8 GB'
      The line 1 of contents of file "$work/ui.log" should not include 'sdb'
    End
    It 'offers XFS first, says what btrfs costs, and asks no more about XFS'
      answers sda xfs '<cancel>'
      When call questions
      The status should equal 1
      The line 2 of contents of file "$work/ui.log" should include 'btrfs writes many times more to the disk than XFS'
      The line 2 of contents of file "$work/ui.log" should include '|xfs|Recommended|btrfs|'
      The line 3 of contents of file "$work/ui.log" should start with '--menu|The management port'
      The value "$(file_system_text)" should equal XFS
      The value "$(var_options)" should equal ''
    End
    It 'takes the options of btrfs as they are offered'
      answers sda btrfs Continue '<cancel>'
      When call questions
      The status should equal 1
      The line 3 of contents of file "$work/ui.log" should include '|10|Continue||Compression|zstd: compress files (zstd, lzo, or off)|Access times|off: '
      The value "$(var_options)" should equal ',compress=zstd,noatime'
    End
    It 'changes an option of btrfs each time it is selected'
      answers sda btrfs Compression 'Access times' Defragmentation Continue '<cancel>'
      When call questions
      The status should equal 1
      The line 6 of contents of file "$work/ui.log" should include '|Compression|lzo: compress files (zstd, lzo, or off)|Access times|on: record file reads (adds disk writes)|Defragmentation|on: '
      The value "$(var_options)" should equal ',compress=lzo,autodefrag'
      The value "$(file_system_text)" should equal 'btrfs, compression lzo, access times on, defragmentation on'
    End
    It 'goes through every compression and back'
      answers sda btrfs Compression Compression Compression 'Access times' 'Access times' Defragmentation Defragmentation Continue '<cancel>'
      When call questions
      The status should equal 1
      The line 5 of contents of file "$work/ui.log" should include '|Compression|off: '
      The value "$(var_options)" should equal ',compress=zstd,noatime'
    End
    Describe 'the file system on the kernel command line'
      Parameters
        'andaru.disk=/dev/sda' 1 ''
        'andaru.disk=/dev/sda andaru.fs=xfs' 1 ''
        'andaru.fs=btrfs' 1 ',compress=zstd,noatime'
        'andaru.fs=btrfs andaru.btrfs.compress=off andaru.btrfs.atime=on andaru.btrfs.autodefrag=on' 1 ',autodefrag'
        'andaru.fs=ext4' 2 'andaru.fs=ext4 is not valid: use one of xfs, btrfs.'
        'andaru.fs=btrfs andaru.btrfs.compress=zlib' 2 'andaru.btrfs.compress=zlib is not valid: use one of zstd, lzo, off.'
        'andaru.fs=btrfs andaru.btrfs.atime=yes' 2 'andaru.btrfs.atime=yes is not valid: use one of on, off.'
        'andaru.fs=btrfs andaru.btrfs.autodefrag=1' 2 'andaru.btrfs.autodefrag=1 is not valid: use one of on, off.'
        'andaru.fs=xfs andaru.btrfs.compress=lzo' 2 'The andaru.btrfs.* arguments need andaru.fs=btrfs.'
        'andaru.btrfs.atime=off' 2 'The andaru.btrfs.* arguments need andaru.fs=btrfs.'
      End
      It "is taken, or refused, without a question: $1"
        echo "$1" >"$CMDLINE"
        case $1 in andaru.disk=*) answers '<cancel>' ;; *) answers sda '<cancel>' ;; esac
        When call questions
        The status should equal "$2"
        if [ "$2" = 1 ]; then
          The value "$(var_options)" should equal "$3"
          The contents of file "$work/ui.log" should not include 'file system of'
        else
          The contents of file "$work/said" should equal "$3"
        fi
      End
    End
    It 'refuses a management port whose MAC another port shares'
      ip_links() { jq '.[2].address = "52:54:00:aa:bb:01"' "$data/ip-link.json"; }
      answers sda xfs enp1s0
      When call questions
      The status should equal 1
      The contents of file "$work/said" should equal "Another port has enp1s0's MAC address (52:54:00:aa:bb:01), so Andaru could not tell them apart."
    End
    It 'cancels, rather than answering No, on Escape at a yes/no question'
      ui() { case " $* " in *" --yesno "*) return 255 ;; esac; sed -n 1p "$work/answers"; sed -i 1d "$work/answers"; }
      answers sda xfs enp1s0 192.168.1.1/24
      When call questions
      The status should equal 1
    End
    It 'does not offer an answer starting with "-" back to whiptail'
      answers sda xfs enp1s0 --bad 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sda
      When call questions
      The status should equal 0
      The contents of file "$work/ui.log" should include '--inputbox|Management IPv4 address and prefix length. The rest of the network is set up in the web interface.|12|76||'
    End
    It 'starts over when the typed disk name is wrong'
      answers sda xfs enp1s0 192.168.1.1/24 yes 192.168.1.100-192.168.1.199 install-seed-fixture-2026 install-seed-fixture-2026 yes sdb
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
    It 'stops when another disk has a file system labeled boot'
      lsblk_json() { cat "$data/lsblk-stray-boot.json"; }
      answers sda
      When call questions
      The status should equal 2
      The contents of file "$work/said" should equal 'The installed system could take a partition of another disk for its own: /dev/sdd3 on /dev/sdd (file system labeled boot). Remove that disk, or rename what is listed, then install again.'
    End
    It 'stops when another disk has a partition named andaru-var'
      lsblk_json() { jq '.blockdevices += [{name: "sde2", path: "/dev/sde2", type: "part", pkname: "sde", label: null, partlabel: "andaru-var"}]' "$data/lsblk-stick.json"; }
      answers sda
      When call questions
      The status should equal 2
      The contents of file "$work/said" should include '/dev/sde2 on /dev/sde (partition named andaru-var)'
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
      mkdir -p "$work/iso" "$work/sys/class/block/sda4" "$work/sys/block/sda" "$work/var"
      echo 7 >"$work/sys/block/sda/diskseq"
      echo archive >"$work/iso/andaru.oci"
      echo 4 >"$work/sys/class/block/sda4/partition"
      echo 1050624 >"$work/sys/class/block/sda4/start"
      ISO=$work/iso SYS=$work/sys
      # Functions cannot carry these names in every POSIX shell.
      mkdir "$work/bin"
      for name in coreos-installer mkfs.xfs mkfs.btrfs; do
        printf '#!/bin/sh\necho "%s $*" >>"%s/log"\n' "$name" "$work" >"$work/bin/$name"
      done
      chmod +x "$work/bin/"*
      PATH=$work/bin:$PATH
      reset_answers
      DISK=/dev/sda DISK_NAME=sda DISK_LINE='sda /dev/sda 32000000000 QEMU_HARDDISK' DISK_SEQ=7 BOOT=sdb
      M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=192.168.1.100-192.168.1.199
    }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    # The log names the directory a partition is mounted at "MNT".
    log() { echo "$*" | sed "s|${mnt:-none}|MNT|g" >>"$work/log"; }
    root_line='{name: "sda4", path: "/dev/sda4", type: "part", size: 1, ro: false, pkname: "sda", label: "root", partlabel: "root", fstype: "xfs", model: null}'
    # andaru-var is on the disk once sgdisk made it; another disk with one was plugged in meanwhile.
    lsblk_json() {
      jq --arg log "$(cat "$work/log" 2>/dev/null)" ".blockdevices += [$root_line]
        | if (\$log | contains(\"change-name\")) then .blockdevices += [{name: \"sda5\", path: \"/dev/sda5\", type: \"part\", size: 1, ro: false, pkname: \"sda\", label: null, partlabel: \"andaru-var\"}, {name: \"sde2\", path: \"/dev/sde2\", type: \"part\", size: 1, ro: false, pkname: \"sde\", label: null, partlabel: \"andaru-var\"}] else . end" "$data/lsblk-stick.json"
    }
    sgdisk() { log sgdisk "$@"; }
    udevadm() { log udevadm "$@"; }
    growpart() { log growpart "$@"; return "${GROWPART_STATUS:-0}"; }
    mount() { log mount "$@"; }
    xfs_growfs() { log xfs_growfs "$@"; }
    chcon() { log chcon "$@"; }
    btrfs() { log btrfs "$@"; mkdir "$3"; }
    umount() { log umount "$@"; [ -z "$(ls "$1")" ] || { cp -a "$1/." "$work/var/"; rm -r "${1:?}/fedora-coreos"; }; }
    uname() { echo x86_64; }
    sync() { :; }
    stage() { printf '%s\n' "$work/var/fedora-coreos/andaru-install"; }

    It 'makes both partitions and leaves the archive and the seed in the directory of the installation, 0700 and 0600'
      When call write_install
      The status should equal 0
      The output should include 'andaru-install: coreos-installer install /dev/sda'
      # 1050624 units of 512 bytes are 525312 KiB; 12 GiB on is 13108224.
      The contents of file "$work/log" should equal "coreos-installer install /dev/sda --console tty0 --console ttyS0,115200n8 --append-karg panic=10 --ignition-file $DEST_IGN
sgdisk --disk-guid=R --move-second-header /dev/sda
udevadm settle
sgdisk --new=5:13108224K:0 --change-name=5:andaru-var /dev/sda
udevadm settle
growpart /dev/sda 4
mkfs.xfs -q -f /dev/sda5
mount -o rw /dev/sda4 MNT
xfs_growfs MNT
umount MNT
mount -o rw /dev/sda5 MNT
chcon system_u:object_r:var_t:s0 MNT MNT/fedora-coreos
chcon system_u:object_r:var_lib_t:s0 MNT/fedora-coreos/lib
umount MNT"
      The contents of file "$(stage)/andaru.oci" should equal archive
      The contents of file "$(stage)/install-seed.json" should equal "$(seed_json)"
      The value "$(stat -c %a "$work/var/fedora-coreos")" should equal 755
      The value "$(stat -c %a "$(stage)")" should equal 700
      The value "$(stat -c %a "$(stage)/install-seed.json")" should equal 600
      The path "$(stage)/.andaru.oci.partial" should not be exist
      The value "$(stat -c %a "$work/var/fedora-coreos/lib")" should equal 755
      The path "$work/var/fedora-coreos/lib/andaru" should not be exist
    End
    It 'writes btrfs with the options chosen, which the installed system keeps, and the state in a subvolume'
      FS=btrfs BTRFS_COMPRESS=lzo BTRFS_ATIME=on BTRFS_AUTODEFRAG=on
      When call write_install
      The status should equal 0
      The output should include 'andaru-install: mkfs.btrfs'
      The line 1 of contents of file "$work/log" should equal "coreos-installer install /dev/sda --console tty0 --console ttyS0,115200n8 --append-karg panic=10 --append-karg andaru.fs=btrfs --append-karg andaru.btrfs.compress=lzo --append-karg andaru.btrfs.atime=on --append-karg andaru.btrfs.autodefrag=on --ignition-file $DEST_IGN"
      The contents of file "$work/log" should end with "mkfs.btrfs -q -f /dev/sda5
mount -o rw /dev/sda4 MNT
xfs_growfs MNT
umount MNT
mount -o rw,compress=lzo,autodefrag /dev/sda5 MNT
chcon system_u:object_r:var_t:s0 MNT MNT/fedora-coreos
chcon system_u:object_r:var_lib_t:s0 MNT/fedora-coreos/lib
btrfs subvolume create MNT/fedora-coreos/lib/andaru
chcon system_u:object_r:var_lib_t:s0 MNT/fedora-coreos/lib/andaru
umount MNT"
      The value "$(stat -c %a "$work/var/fedora-coreos/lib/andaru")" should equal 711
      The contents of file "$(stage)/andaru.oci" should equal archive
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
      The contents of file "$work/log" should not include mkfs
    End
    It 'fails, and unmounts, when the archive cannot be written'
      rm "$work/iso/andaru.oci"
      When call write_install
      The status should equal 1
      The output should include 'andaru-install: umount'
      The error should include 'andaru-install: failed: cp'
      The contents of file "$work/log" should end with 'umount MNT'
      The path "$(stage)/andaru.oci" should not be exist
    End
    # The first boot looks for the archive only.
    It 'leaves no archive without its seed'
      write_seed() { return 1; }
      When call write_install
      The status should equal 1
      The output should include 'andaru-install: write_seed'
      The error should include 'andaru-install: failed: write_seed'
      The path "$(stage)/andaru.oci" should not be exist
    End
    It 'refuses a boot label on a disk plugged in since the disk screen'
      lsblk_json() { jq '.blockdevices += [{name: "sda4", path: "/dev/sda4", type: "part", size: 1, ro: false, pkname: "sda", label: "root", fstype: "xfs", model: null}, {name: "sde2", path: "/dev/sde2", type: "part", size: 1, ro: false, pkname: "sde", label: "boot", fstype: "ext4", model: null}]' "$data/lsblk-stick.json"; }
      When call write_install
      The status should equal 1
      The error should equal 'andaru-install: remove the disk with /dev/sde2 on /dev/sde (file system labeled boot): the installed system could take it for its own'
      The path "$work/log" should not be exist
    End
    It 'refuses another andaru-var on a disk plugged in since the disk screen'
      lsblk_json() { jq '.blockdevices += [{name: "sde2", path: "/dev/sde2", type: "part", pkname: "sde", label: null, partlabel: "andaru-var"}]' "$data/lsblk-stick.json"; }
      When call write_install
      The status should equal 1
      The error should include '/dev/sde2 on /dev/sde (partition named andaru-var)'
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
      reset_answers; DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=192.168.1.100-192.168.1.199
      When call summary
      The output should equal 'Disk: /dev/sda (everything on it will be erased)
'"File system: XFS"'
Management: enp1s0 (52:54:00:aa:bb:01), 192.168.1.1/24
DHCP server: 192.168.1.100 to 192.168.1.199
Administrator: admin, on the web interface and the console, with the password given'
    End
    It 'says when the DHCP server is off'
      reset_answers; DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M_ADDR=192.168.1.1/24 M_DHCP=''
      When call summary
      The line 4 of output should equal 'DHCP server: off'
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

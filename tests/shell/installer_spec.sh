#shellcheck shell=sh
# The ISO's installer (image/iso/andaru-install): each step against captures of the live system, and the seed it
# writes against docs/dev/install-seed.md's fixtures, byte for byte.

Describe 'andaru-install'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  data="$root/tests/shell/installer"
  seeds="$root/image/iso/testdata"
  Include "$root/image/iso/andaru-install"
  # Never the real one, anywhere in these specs: they run as root on the test host.
  systemctl() { echo "systemctl $*"; }

  ed25519='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa admin@laptop'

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

  Describe 'PPPoE answers'
    It 'takes 255 bytes'
      When call ppp_answer "$(printf '%255s' '' | tr ' ' a)"
      The status should be success
    End
    It 'refuses 256 bytes, which pppd would truncate'
      When call ppp_answer "$(printf '%256s' '' | tr ' ' a)"
      The status should be failure
    End
    It 'counts bytes, not characters'
      When call ppp_answer "$(printf '%128s' '' | sed 's/ /é/g')"
      The status should be failure
    End
    It 'takes UTF-8 text'
      When call ppp_answer 'pässwörd 日本'
      The status should be success
    End
    It 'refuses text that is not UTF-8'
      When call ppp_answer "$(printf 'p\351ss')"
      The status should be failure
    End
    It 'refuses a C1 control character'
      When call ppp_answer "$(printf 'a\302\205b')"
      The status should be failure
    End
    It 'refuses a newline'
      When call ppp_answer "$(printf 'a\nb')"
      The status should be failure
    End
    It 'refuses an empty user name'
      When call ppp_answer ''
      The status should be failure
    End
    It 'refuses a control character'
      When call ppp_answer "$(printf 'a\tb')"
      The status should be failure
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

  Describe 'IPv6 parsing'
    Parameters
      2001:db8::1 20010db8000000000000000000000001
      :: 00000000000000000000000000000000
      1:2:3:4:5:6:7:: 00010002000300040005000600070000
      ::ffff:1.2.3.4 00000000000000000000ffff01020304
      FD00:1::A fd00000100000000000000000000000a
    End
    It "expands $1"
      When call ip6_hex "$1"
      The output should equal "$2"
    End
  End

  Describe 'IPv6 answers'
    Parameters
      fd00:1::1/64 success
      2001:db8::1/128 success
      ::/64 failure
      ::1/128 failure
      ff02::1/64 failure
      ::ffff:1.2.3.4/96 failure
      fe80::1%eth0/64 failure
      1:2:3:4:5:6:7:8:9/64 failure
      1:2:3:4::5:6:7:8/64 failure
      1::2::3/64 failure
      12345::1/64 failure
      ::1.2.03.4/64 failure
      2001:db8::1/129 failure
      2001:db8::1/0 failure
    End
    It "holds $1 to the validator's rules"
      When call ip6_local "$1"
      The status should be "$2"
    End
  End

  Describe 'DNS servers'
    Parameters
      '203.0.113.53 2001:db8:1::53' success
      '169.254.1.1' failure
      'fe80::1' failure
      '2001:db8::1 2001:db8:0::1' failure
      '1.1.1.1 1.1.1.1' failure
      '1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 4.2.2.2' failure
      '' failure
    End
    It "checks '$1'"
      When call dns_servers "$1"
      The status should be "$2"
    End
  End

  Describe 'DUIDs'
    Parameters
      00:04:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99 success
      00:01:00:01:aa:bb:cc:dd:ee success
      00:03:00:01:aa success
      00:04:aa:bb failure
      00:05:01:02:03:04 failure
      00:02:aa:bb:cc:dd failure
      0004aabb failure
      00:02:00:00:00:01:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88 failure
    End
    It "checks $1"
      When call duid "$1"
      The status should be "$2"
    End
  End

  It 'refuses a DUID with a second line'
    When call duid "00:03:00:01:aa
zz"
    The status should be failure
  End

  Describe 'subnet IDs'
    Parameters
      0 56 success
      ff 56 success
      100 56 failure
      f 60 success
      10 60 failure
      0 64 success
      1 64 failure
      ffff 48 success
      12345 48 failure
      g 56 failure
      '' 56 failure
    End
    It "checks $1 within a /$2"
      When call subnet_id "$1" "$2"
      The status should be "$3"
    End
  End

  Describe 'SSH keys'
    It 'splits a key into type, blob and comment'
      When call use_key "$ed25519"
      The variable KEY_TYPE should equal ssh-ed25519
      The variable KEY_BLOB should equal AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa
      The variable KEY_COMMENT should equal admin@laptop
    End
    It 'takes a key with no comment'
      When call use_key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa'
      The variable KEY_COMMENT should equal ''
    End
    It 'keeps a comment that looks like an echo option'
      When call use_key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa -e'
      The variable KEY_COMMENT should equal '-e'
    End
    It 'trims the spaces around and inside a comment'
      When call use_key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa   two   words '
      The variable KEY_COMMENT should equal 'two words'
    End
    It 'takes an RSA key of 2048 bits'
      When call ssh_key "$(cat "$data/rsa-2048.pub")"
      The status should be success
    End
    It 'refuses an RSA key of 1024 bits'
      When call ssh_key "$(cat "$data/rsa-1024.pub")"
      The status should be failure
    End
    It 'refuses a private key'
      When call ssh_key '-----BEGIN OPENSSH PRIVATE KEY-----'
      The status should be failure
    End
    It 'refuses a key with options'
      When call ssh_key "no-pty $ed25519"
      The status should be failure
    End
    It 'refuses two keys'
      When call ssh_key "$ed25519
$ed25519"
      The status should be failure
    End
    It 'refuses control bytes in the comment'
      When call ssh_key "$ed25519$(printf '\033')[2J"
      The status should be failure
    End
    It 'refuses a blob ssh-keygen cannot read'
      When call ssh_key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA admin@laptop'
      The status should be failure
    End
  End

  Describe 'key files'
    setup() { work=$(mktemp -d); }
    cleanup() { rm -rf "$work"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'

    It 'reads a regular file'
      printf '%s\n' "$ed25519" >"$work/andaru-ssh.pub"
      When call read_key_file "$work/andaru-ssh.pub"
      The output should equal "$ed25519"
    End
    It 'drops a byte-order mark and CR line endings'
      printf '\357\273\277%s\r\n' "$ed25519" >"$work/andaru-ssh.pub"
      When call read_key_file "$work/andaru-ssh.pub"
      The output should equal "$ed25519"
    End
    It 'refuses a link'
      printf '%s\n' "$ed25519" >"$work/real"
      ln -s real "$work/andaru-ssh.pub"
      When call read_key_file "$work/andaru-ssh.pub"
      The status should be failure
    End
    It 'refuses a FIFO'
      mkfifo "$work/andaru-ssh.pub"
      When call read_key_file "$work/andaru-ssh.pub"
      The status should be failure
    End

    # The media are directories named after their devices; "mounting" one copies it.
    mount_ro() { echo "$1 $3" >>"$work/mounted"; [ -d "$work/media/${1##*/}" ] && cp -R "$work/media/${1##*/}/." "$2/"; }
    umount() { find "$1" -mindepth 1 -delete; }
    It 'finds the file on media other than the boot medium and the target'
      mkdir -p "$work/media/sde1" "$work/media/sdb2" "$work/out"
      printf '%s\n' "$ed25519" >"$work/media/sde1/andaru-ssh.pub"
      printf '%s\n' "$ed25519" >"$work/media/sdb2/andaru-ssh.pub"
      When call eval 'cd "$work/out" && key_files "$(cat "$data/lsblk-stick.json")" sdb sda'
      The output should equal /dev/sde1
      The contents of file "$work/out/key.0" should equal "$ed25519"
      The contents of file "$work/mounted" should equal '/dev/sde1 vfat
/dev/sr0 iso9660'
    End
    It 'never mounts the target'
      mkdir -p "$work/media/sdd4" "$work/out"
      printf '%s\n' "$ed25519" >"$work/media/sdd4/andaru-ssh.pub"
      When call eval 'cd "$work/out" && key_files "$(cat "$data/lsblk-stray-boot.json")" sdb sdd'
      The output should equal ''
      The contents of file "$work/mounted" should not include /dev/sdd
    End
    It 'reports every medium carrying one'
      mkdir -p "$work/media/sde1" "$work/media/sdd4" "$work/out"
      printf '%s\n' "$ed25519" >"$work/media/sde1/andaru-ssh.pub"
      printf '%s\n' "$ed25519" >"$work/media/sdd4/andaru-ssh.pub"
      When call eval 'cd "$work/out" && key_files "$(cat "$data/lsblk-stray-boot.json")" sdb sda'
      The line 1 of output should equal /dev/sde1
      The line 2 of output should equal /dev/sdd4
    End
  End

  Describe 'read-only mounts'
    mount() { printf '%s\n' "$*"; }
    Parameters
      ext4 'ro,nosuid,nodev,noexec,noload'
      xfs 'ro,nosuid,nodev,noexec,norecovery'
      btrfs 'ro,nosuid,nodev,noexec,nologreplay'
      vfat 'ro,nosuid,nodev,noexec'
    End
    It "never replays a $1 journal"
      When call mount_ro /dev/sde1 /mnt "$1"
      The output should equal "-t $1 -o $2 /dev/sde1 /mnt"
    End
  End
  It 'does not search a filesystem it cannot mount without replaying a journal'
    mount() { echo mounted; }
    When call mount_ro /dev/sde1 /mnt ntfs
    The status should be failure
    The output should equal ''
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
    BeforeEach reset_answers
    k() { KEY_TYPE=ssh-ed25519 KEY_BLOB=AAAAC3NzaC1lZDI1NTE5AAAAIO+VXyljs/lkyfnto5CqJDJaSFTQana6UuzepSCNrhwa KEY_COMMENT=admin@laptop; }
    mgmt_static() { M_MAC=52:54:00:aa:bb:01 M4_MODE=static M4_ADDR=192.168.1.1/24 M6_MODE=none; }
    serving() { DHCP_START=192.168.1.100 DHCP_END=192.168.1.199 SERVE_DNS=true; }
    wan_dhcp() { W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=none; }

    It 'matches static-management-serving.json'
      mgmt_static; serving; wan_dhcp; k
      When call eval 'seed_json | cmp - "$seeds/static-management-serving.json"'
      The status should be success
    End
    It 'matches dhcp-management.json'
      M_MAC=52:54:00:aa:bb:01 M4_MODE=dhcp M6_MODE=none; wan_dhcp; k
      When call eval 'seed_json | cmp - "$seeds/dhcp-management.json"'
      The status should be success
    End
    It 'matches ipv6-only-management.json'
      M_MAC=52:54:00:aa:bb:01 M4_MODE=none M6_MODE=static M6_ADDR=fd00:1::1/64 M6_RA=unmanaged
      W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=dhcp6; k
      When call eval 'seed_json | cmp - "$seeds/ipv6-only-management.json"'
      The status should be success
    End
    It 'matches delegated-management.json'
      mgmt_static; SERVE_DNS=true M6_MODE=delegated M6_SUBNET=0 M6_RA=unmanaged
      W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=dhcp6 W6_REQUEST=56; k
      When call eval 'seed_json | cmp - "$seeds/delegated-management.json"'
      The status should be success
    End
    It 'matches static-wan.json'
      mgmt_static; serving; k
      W_MAC=52:54:00:aa:bb:02 W4_MODE=static W4_ADDR=203.0.113.2/24 W4_GW=203.0.113.1
      W6_MODE=static W6_ADDR=2001:db8:1::2/64 W6_GW=2001:db8:1::1 W_DNS='203.0.113.53 2001:db8:1::53'
      When call eval 'seed_json | cmp - "$seeds/static-wan.json"'
      The status should be success
    End
    It 'matches slaac-wan.json'
      mgmt_static; SERVE_DNS=true; k
      W_MAC=52:54:00:aa:bb:02 W4_MODE=none W6_MODE=slaac
      When call eval 'seed_json | cmp - "$seeds/slaac-wan.json"'
      The status should be success
    End
    It 'matches dhcp6-advanced-wan.json'
      mgmt_static; SERVE_DNS=false; k
      W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=dhcp6 W6_REQUEST=60 W6_PREFIX_ONLY=true W6_WITHOUT_RA=true
      W6_SEND_RELEASE=false W6_DUID=00:04:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99
      When call eval 'seed_json | cmp - "$seeds/dhcp6-advanced-wan.json"'
      The status should be success
    End
    It 'matches pppoe-wan.json'
      mgmt_static; serving; M6_MODE=delegated M6_SUBNET=1 M6_RA=unmanaged; k
      W_MAC=52:54:00:aa:bb:02 W4_MODE=ppp W6_MODE=dhcp6 W6_REQUEST=56 W_PPP_USER=user@isp.example
      W_PPP_PASSWORD='TEST_ONLY "x" \ #'
      When call eval 'seed_json | cmp - "$seeds/pppoe-wan.json"'
      The status should be success
    End
    It 'matches no-wan.json'
      mgmt_static; serving; k
      When call eval 'seed_json | cmp - "$seeds/no-wan.json"'
      The status should be success
    End
    It 'matches no-key.json'
      mgmt_static; serving; wan_dhcp
      When call eval 'seed_json | cmp - "$seeds/no-key.json"'
      The status should be success
    End
    It "gives a management dhcp6 none of the WAN's DHCPv6 options"
      M_MAC=52:54:00:aa:bb:01 M4_MODE=none M6_MODE=dhcp6
      W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=dhcp6 W6_REQUEST=56 W6_PREFIX_ONLY=true
      When call eval 'seed_json | jq -c .management.addressing.ipv6'
      The output should equal '{"mode":"dhcp6"}'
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

    It 'collects static-management-serving.json'
      answers sda enp1s0 enp2s0 dhcp none static 192.168.1.1/24 yes 192.168.1.100 192.168.1.199 yes none \
        paste "$ed25519" yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/static-management-serving.json"'
      The status should be success
    End
    It 'collects delegated-management.json, asking again after a refused subnet ID'
      answers sda enp1s0 enp2s0 dhcp dhcp6 56 no static 192.168.1.1/24 no yes delegated 100 0 unmanaged \
        paste "$ed25519" yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/delegated-management.json"'
      The status should be success
      The contents of file "$work/said" should equal 'Enter 1 to 4 hex digits that fit the /56.'
    End
    It 'collects pppoe-wan.json, asking again for a password typed differently'
      answers sda enp1s0 enp2s0 ppp user@isp.example 'TEST_ONLY "x" \ #' 'TEST_ONLY "x" \' \
        'TEST_ONLY "x" \ #' 'TEST_ONLY "x" \ #' dhcp6 56 no static 192.168.1.1/24 yes 192.168.1.100 192.168.1.199 \
        yes delegated 1 unmanaged paste "$ed25519" yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/pppoe-wan.json"'
      The status should be success
      The contents of file "$work/said" should equal 'The passwords differ.'
      The contents of file "$work/ui.log" should include '--passwordbox|PPPoE password|'
      The contents of file "$work/ui.log" should include 'IPv4 ppp as user@isp.example, IPv6 dhcp6, prefix /56'
      The contents of file "$work/ui.log" should not include 'TEST_ONLY'
    End
    It 'asks again for a password it refuses'
      answers sda enp1s0 enp2s0 ppp user@isp.example "$(printf 'a\tb')" "$(printf 'a\tb')" '<cancel>'
      When call questions
      The status should equal 1
      The contents of file "$work/said" should start with 'Enter up to 255 bytes'
    End
    It 'gives jq the password in its environment, never as an argument'
      jq() { printf '%s\n' "$@" >>"$work/jq-args"; command jq "$@"; }
      reset_answers; M_MAC=52:54:00:aa:bb:01 M4_MODE=dhcp M6_MODE=none
      W_MAC=52:54:00:aa:bb:02 W4_MODE=ppp W6_MODE=none W_PPP_USER=u W_PPP_PASSWORD=TEST_ONLY_secret
      When call eval 'seed_json | jq -r .wan.pppoe.password'
      The output should equal TEST_ONLY_secret
      The contents of file "$work/jq-args" should not include 'TEST_ONLY'
    End
    It 'offers no static IPv6 over PPPoE'
      answers sda enp1s0 enp2s0 ppp user@isp.example secret secret '<cancel>'
      When call questions
      The status should equal 1
      The line 8 of contents of file "$work/ui.log" should equal \
        "--default-item|dhcp6|--menu|WAN IPv6|20|76|10|dhcp6|DHCPv6, and a delegated prefix if asked for|slaac|SLAAC from the ISP's router advertisements|none|No IPv6|"
    End
    It 'leaves the management port out of the WAN menu'
      answers sda enp1s0 none static 192.168.1.1/24 yes 192.168.1.100 192.168.1.199 yes none paste "$ed25519" yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/no-wan.json"'
      The status should be success
      The line 3 of contents of file "$work/ui.log" should start with '--menu|The WAN port'
      The line 3 of contents of file "$work/ui.log" should include '|enp2s0|'
      The line 3 of contents of file "$work/ui.log" should not include 'enp1s0'
    End
    It 'notes a disk under 20 GB'
      answers '<cancel>'
      When call questions
      The status should equal 1
      The line 1 of contents of file "$work/ui.log" should include '|vdb|12.9 GB, small: add-ons will need more room'
      The line 1 of contents of file "$work/ui.log" should not include 'sdb'
    End
    It 'offers delegated only when the WAN asks for a prefix'
      answers sda enp1s0 enp2s0 dhcp dhcp6 '' no none '<cancel>'
      When call questions
      The status should equal 1
      The contents of file "$work/ui.log" should include '--menu|Management IPv6|'
      The contents of file "$work/ui.log" should not include '|delegated|'
    End
    It 'asks the WAN for a family when both are none'
      answers sda enp1s0 enp2s0 none none dhcp none '<cancel>'
      When call questions
      The status should equal 1
      The line 1 of contents of file "$work/said" should equal 'The WAN needs IPv4 or IPv6, or choose "No WAN yet" for its port.'
    End
    It 'warns when management has no static address'
      answers sda enp1s0 none dhcp none no '<cancel>'
      When call questions
      The status should equal 1
      The contents of file "$work/ui.log" should include "With no static address"
    End
    It 'writes the DNS servers with single spaces'
      answers sda enp1s0 enp2s0 static 203.0.113.2/24 203.0.113.1 static 2001:db8:1::2/64 2001:db8:1::1 \
        ' 203.0.113.53   2001:db8:1::53 ' static 192.168.1.1/24 yes 192.168.1.100 192.168.1.199 yes none \
        paste "$ed25519" yes sda
      When call eval 'questions && seed_json | cmp - "$seeds/static-wan.json"'
      The status should be success
    End
    It 'refuses a management port whose MAC another port shares, even with no WAN'
      ip_links() { jq '.[2].address = "52:54:00:aa:bb:01"' "$data/ip-link.json"; }
      answers sda enp1s0 none
      When call questions
      The status should equal 1
      The contents of file "$work/said" should equal "Another port has enp1s0's MAC address (52:54:00:aa:bb:01), so Andaru could not tell them apart."
    End
    It 'cancels, rather than answering No, on Escape at a yes/no question'
      ui() { case " $* " in *" --yesno "*) return 255 ;; esac; sed -n 1p "$work/answers"; sed -i 1d "$work/answers"; }
      answers sda enp1s0 none static 192.168.1.1/24
      When call questions
      The status should equal 1
    End
    It 'does not offer an answer starting with "-" back to whiptail'
      answers sda enp1s0 none static --bad 192.168.1.1/24 no no none none yes sda
      When call questions
      The status should equal 0
      The contents of file "$work/ui.log" should include '--inputbox|Management IPv4 address and prefix length|12|76||'
    End
    It 'starts over when the typed disk name is wrong'
      answers sda enp1s0 none static 192.168.1.1/24 no no none none yes sdb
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
      answers enp1s0 none static 192.168.1.1/24 no no none none yes
      When call questions
      The status should equal 0
      The variable DISK should equal /dev/sda
    End
    It 'refuses management with neither family, then asks again'
      answers sda enp1s0 none none none static 192.168.1.1/24 no no none none yes sda
      When call questions
      The status should equal 0
      The contents of file "$work/said" should equal 'The management port needs IPv4 or IPv6, or Andaru cannot be reached.'
    End
    It 'leaves unmanaged RA out for a static address that is not a /64'
      answers sda enp1s0 none none static fd00:1::1/48 router none yes sda
      When call eval 'questions && seed_json | jq -c .management.addressing.ipv6'
      The output should equal '{"mode":"static","addresses":["fd00:1::1/48"],"ra":{"mode":"router"}}'
      The contents of file "$work/ui.log" should include '--menu|Router advertisements'
      The contents of file "$work/ui.log" should not include 'unmanaged'
    End
    It 'offers unmanaged RA for a /64'
      answers sda enp1s0 none none static fd00:1::1/64 unmanaged none yes sda
      When call eval 'questions && seed_json | jq -c .management.addressing.ipv6.ra'
      The output should equal '{"mode":"unmanaged"}'
      The contents of file "$work/ui.log" should include '|unmanaged|Devices take addresses by SLAAC|'
    End

    Describe 'the key from another medium'
      BOOT=sdb DISK_NAME=sda
      key_files() { [ -z "${KEYS:-}" ] || printf '%s\n' "$ed25519" >key.0; printf '%s' "${KEYS:-}"; }
      It 'reports when none is found'
        answers file '<cancel>'
        When call choose_key
        The status should equal 1
        The line 1 of contents of file "$work/said" should start with 'No andaru-ssh.pub was found at the root of another disk or stick.'
      End
      It 'refuses more than one'
        KEYS='/dev/sde1
/dev/sdf1'
        answers file '<cancel>'
        When call choose_key
        The status should equal 1
        The line 1 of contents of file "$work/said" should equal 'More than one andaru-ssh.pub was found: /dev/sde1 /dev/sdf1. Leave one.'
      End
      It 'refuses a file with a second, blank line'
        KEYS=/dev/sde1
        key_files() { printf '%s\n\n' "$ed25519" >key.0; printf '%s' "$KEYS"; }
        answers file '<cancel>'
        When call choose_key
        The status should equal 1
        The line 1 of contents of file "$work/said" should start with '/dev/sde1: andaru-ssh.pub must hold one public key'
      End
      It 'takes exactly one'
        KEYS=/dev/sde1
        answers file
        When call choose_key
        The status should equal 0
        The variable KEY_COMMENT should equal admin@laptop
      End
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
      M_MAC=52:54:00:aa:bb:01 M4_MODE=dhcp M6_MODE=none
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
    It 'refuses a boot label on a stick plugged in since the disk screen'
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

  Describe 'the console lock'
    setup() { work=$(mktemp -d); mkdir -p "$work/iso"; : >"$work/iso/andaru.oci"; ISO=$work/iso RUN=$work; }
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
  Describe 'the pool default'
    It 'offers .100 to .199 in a /24'
      When call pool_default 192.168.1.1/24
      The output should equal '192.168.1.100 192.168.1.199'
    End
    It "offers it in the address's /24 for a wider subnet"
      When call pool_default 10.0.0.1/16
      The output should equal '10.0.0.100 10.0.0.199'
    End
    It 'offers nothing for a subnet narrower than a /24'
      When call pool_default 192.168.1.1/25
      The output should equal ''
    End
    It 'offers nothing when the address is in that pool'
      When call pool_default 192.168.1.150/24
      The output should equal ''
    End
    Parameters
      192.168.1.99/24 '192.168.1.100 192.168.1.199'
      192.168.1.100/24 ''
      192.168.1.199/24 ''
      192.168.1.200/24 '192.168.1.100 192.168.1.199'
      192.168.1.1/32 ''
    End
    It "handles the pool's edges: $1"
      When call pool_default "$1"
      The output should equal "$2"
    End
  End

  Describe 'the pool check'
    Parameters
      192.168.1.1/24 192.168.1.100 192.168.1.199 success
      192.168.1.1/24 192.168.1.1 192.168.1.50 failure
      192.168.1.1/24 192.168.1.200 192.168.1.100 failure
      192.168.1.1/24 192.168.1.100 192.168.2.10 failure
      10.0.0.1/16 10.0.5.1 10.0.5.9 success
      192.168.1.1/32 192.168.1.2 192.168.1.3 failure
      192.168.1.1/24 192.168.1.0 192.168.1.50 failure
      192.168.1.1/24 192.168.1.100 192.168.1.255 failure
      192.168.1.1/24 192.168.1.2 192.168.1.254 success
    End
    It "takes $2 to $3 in $1: $4"
      When call pool_fits "$1" "$2" "$3"
      The status should be "$4"
    End
  End

  Describe 'the summary'
    BeforeEach reset_answers
    It 'leaves no space for an absent address and names DNS in words'
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M4_MODE=static M4_ADDR=192.168.1.1/24 M6_MODE=none SERVE_DNS=true
      W_NIC=enp2s0 W_MAC=52:54:00:aa:bb:02 W4_MODE=dhcp W6_MODE=slaac
      When call summary
      The output should include 'IPv4 static 192.168.1.1/24, IPv6 none'
      The output should include 'IPv4 dhcp, IPv6 slaac'
      The output should include '  DNS answered on this network'
      The output should include 'SSH key: none'
      The output should not include 'SSH key: none '
    End
    It 'says when DNS is not answered, and names the key with its comment'
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M4_MODE=static M4_ADDR=192.168.1.1/24 M6_MODE=none SERVE_DNS=false
      KEY_TYPE=ssh-ed25519 KEY_COMMENT=admin@laptop
      When call summary
      The output should include '  DNS not answered'
      The output should include 'WAN: none yet'
      The output should include 'SSH key: ssh-ed25519 admin@laptop'
    End
    It 'reviews in a tall box that keeps Enter on Yes'
      ui() { echo "$@" >"$SHELLSPEC_TMPBASE/review-args"; return 1; }
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M4_MODE=none M6_MODE=none
      When call review
      The status should equal 1
      The contents of file "$SHELLSPEC_TMPBASE/review-args" should start with '--yesno'
      The contents of file "$SHELLSPEC_TMPBASE/review-args" should end with '22 76'
    End
    It 'scrolls a summary longer than the box'
      ui() { echo "$@" >"$SHELLSPEC_TMPBASE/review-args"; return 1; }
      DISK=/dev/sda M_NIC=enp1s0 M_MAC=52:54:00:aa:bb:01 M4_MODE=none M6_MODE=static M6_ADDR=2001:db8:1111:2222:3333:4444:5555:6666/64
      W_NIC=enp2s0 W_MAC=52:54:00:aa:bb:02 W4_MODE=none W6_MODE=static W6_ADDR=2001:db8:aaaa:bbbb:cccc:dddd:eeee:1/64 W6_GW=2001:db8:aaaa:bbbb::1
      W_DNS='2001:db8:1111:2222:3333:4444:5555:6661 2001:db8:1111:2222:3333:4444:5555:6662 2001:db8:1111:2222:3333:4444:5555:6663 2001:db8:1111:2222:3333:4444:5555:6664 2001:db8:1111:2222:3333:4444:5555:6665 2001:db8:1111:2222:3333:4444:5555:6666 2001:db8:1111:2222:3333:4444:5555:6667 2001:db8:1111:2222:3333:4444:5555:6668'
      KEY_TYPE=ssh-ed25519 KEY_COMMENT=admin@laptop-with-a-rather-long-comment-to-check-wrapping-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
      When call review
      The status should equal 1
      The contents of file "$SHELLSPEC_TMPBASE/review-args" should start with '--scrolltext --yesno'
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

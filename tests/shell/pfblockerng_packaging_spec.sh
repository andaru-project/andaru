#shellcheck shell=sh

Describe 'pfBlockerNG packaging'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  core="$root/packaging/systemd/pfblockerng-core.service"
  outpost="$root/packaging/systemd/pfblockerng-outpost.service"

  It 'builds the newest devel unless a build or a release branch names a commit'
    When call grep -cEx 'ARG PFBLOCKERNG_COMMIT=(refs/heads/devel|[0-9a-f]{40})' "$root/image/Containerfile"
    The output should equal 1
  End

  It 'has each program admit the other by its number in sysusers.d'
    number() { sed -n "s/^u $1 \([0-9]*\) .*/\1/p" "$root/packaging/sysusers.d/andaru.conf"; }
    admits() {
      grep -qF -- "--allow-uid 0 --allow-uid $(number pfb-outpost) " "$core" &&
        grep -qF -- "--core-uid $(number pfb-core) " "$outpost"
    }
    When call admits
    The status should equal 0
  End

  It 'has Core run the hooks that andaru realize places'
    dir=$(sed -n 's/^const HookDir = "\(.*\)"$/\1/p' "$root/internal/pfblockerng/document.go")
    When call grep -cxF -- "    --rsync-bin /usr/bin/rsync --update-cmd outpost:apply --update-loop --hook-dir $dir" "$core"
    The output should equal 1
  End

  It 'has Core read the time zone where andaru realize places it'
    file=$(sed -n 's/^const ZoneFile = "\(.*\)"$/\1/p' "$root/internal/pfblockerng/platform.go")
    When call grep -cxF -- "    --zoneinfo $file \\" "$core"
    The output should equal 1
  End

  It 'has Core read the certificate of encrypted DNS where andaru realize places it'
    file=$(grep -rhoE 'DNSCertificateFile += ".*"' "$root/internal/pfblockerng" | cut -d '"' -f 2)
    When call grep -cxF -- "    --dns-tls-pem $file \\" "$core"
    The output should equal 1
  End

  It 'has Core serve DNS by the document that andaru realize places, and write to the DNS journal'
    file=$(sed -n 's/^const PlatformFile = "\(.*\)"$/\1/p' "$root/internal/pfblockerng/platform.go")
    When call grep -cxF -- "    --dns-host --dns-journal /run/systemd/journal.dns/socket --dns-platform-file $file \\" "$core"
    The output should equal 1
  End

  It 'has Core write what the lists log to the firewall log, from the group that their rules log to'
    logs() {
      grep -cxF -- '    --firewall-events --firewall-journal /run/systemd/journal.firewall/socket \' "$core" &&
        grep -cE -- " --log-group $(sed -n 's/.*log prefix %q group \([0-9]*\) .*/\1/p' "$root/internal/render/lists.go")( |\$)" "$outpost"
    }
    When call logs
    The line 1 of output should equal 1
    The line 2 of output should equal 1
  End

  It 'keeps both journals open for Core, with the limits of those journals alone'
    wants() { grep -cx 'Wants=systemd-journald@dns.socket systemd-journald@firewall.socket nss-lookup.target' "$core" && ! grep '^LogRateLimit' "$core"; }
    When call wants
    The output should equal 1
    The status should equal 0
  End

  It 'starts Core again however often it ends, as DNS is gone while it is'
    When call grep -E '^(Restart|RestartSec|StartLimitIntervalSec|Before)=' "$core"
    The line 1 of output should equal 'Before=nss-lookup.target'
    The line 2 of output should equal 'StartLimitIntervalSec=0'
    The line 3 of output should equal 'Restart=always'
    The line 4 of output should equal 'RestartSec=1s'
  End

  It 'lets Unbound bind, for TCP and UDP, the port that Core asks it on'
    port=$(sed -n 's/^\tUnboundProxyPort *= *\([0-9]*\).*/\1/p' "$root/internal/pfblockerng/platform.go")
    When call grep -cE "^\(portcon (tcp|udp) $port \(system_u object_r dns_port_t " "$root/image/files/usr/share/andaru/selinux/andaru.cil"
    The output should equal 2
  End

  It 'gives Core only the right to bind ports 53, 443 and 853 and the Outpost only CAP_NET_ADMIN'
    When call grep -hE '^(Capabilit|AmbientCapabilit|SocketBind)' "$core" "$outpost"
    The line 1 of output should equal 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE'
    The line 2 of output should equal 'AmbientCapabilities=CAP_NET_BIND_SERVICE'
    The line 3 of output should equal 'SocketBindDeny=1-52'
    The line 4 of output should equal 'SocketBindDeny=54-442'
    The line 5 of output should equal 'SocketBindDeny=444-852'
    The line 6 of output should equal 'SocketBindDeny=854-1023'
    The line 7 of output should equal 'CapabilityBoundingSet=CAP_NET_ADMIN'
    The line 8 of output should equal 'AmbientCapabilities=CAP_NET_ADMIN'
    The lines of output should equal 8
  End

  It 'makes the folder that the Outpost serves local feeds from'
    folder=$(sed -n 's/.*--feed-local-dir \([^ ]*\)$/\1/p' "$outpost")
    When call grep -cxF "d $folder 0755 root root -" "$root/packaging/tmpfiles.d/andaru.conf"
    The output should equal 1
  End

  It 'has Core open its SPOA socket to a group of its own, in a folder that stays when Core stops'
    spoa() {
      # Core takes the folder only as its own and with no bit beyond 0750, and gives the socket to a group that it is in.
      grep -cxF -- '    --spoa-socket /run/pfblockerng-spoa/spoa.sock --spoa-socket-group pfb-spoa \' "$core" &&
        grep -cx 'SupplementaryGroups=pfb-api pfb-spoa' "$core" &&
        grep -cx 'ReadWritePaths=-/run/pfblockerng-spoa' "$core" &&
        grep -cx 'g pfb-spoa -' "$root/packaging/sysusers.d/andaru.conf" &&
        grep -cx 'd /run/pfblockerng-spoa 0750 pfb-core pfb-spoa -' "$root/packaging/tmpfiles.d/andaru.conf" &&
        grep -cF '(filecon "/run/pfblockerng-spoa(/.*)?" any (system_u object_r container_file_t ((s0) (s0))))' \
          "$root/image/files/usr/share/andaru/selinux/andaru.cil"
    }
    When call spoa
    The output should equal "$(printf '1\n1\n1\n1\n1\n1')"
    The status should equal 0
  End

  It 'keeps Core from running a program it stores'
    When call grep -cx 'NoExecPaths=/var/lib/andaru/pfblockerng/core' "$core"
    The output should equal 1
  End
End

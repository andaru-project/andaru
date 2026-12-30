#shellcheck shell=sh

Describe 'andaru-netplane packaging'
  units="${SHELLSPEC_PROJECT_ROOT:-$PWD}/packaging/systemd"
  # has FILE LINE...: FILE has each LINE.
  has() {
    file=$1
    shift
    for line; do grep -qxF "$line" "$units/$file" || return; done
  }

  It 'lets the service onto the network, unprivileged, and keeps the engine off it'
    When call has andaru-netplane.service User=andaru-netplane CapabilityBoundingSet= NoNewPrivileges=yes ProtectSystem=strict \
      'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6'
    The status should equal 0
    Assert has andaru-engine.service 'RestrictAddressFamilies=AF_UNIX AF_NETLINK'
  End

  It 'gives its socket to root alone'
    When call has andaru-netplane.socket ListenStream=/run/andaru-netplane.sock SocketUser=root SocketMode=0600
    The status should equal 0
    Assert has andaru-netplane.service StartLimitIntervalSec=0 Restart=on-failure RestartSec=1s
  End

  # hardening FILE: the settings that confine FILE's service, but what it may write.
  hardening() {
    grep -E '^(NoNew|Capab|Ambient|Restrict|Protect|Private|Lock|Memory|SystemCall|ProcSubset|UMask)' "$units/$1" | sort
  }
  It 'confines the service as the outbound service is'
    When call hardening andaru-netplane.service
    The output should equal "$(hardening andaru-outbound.service)"
  End
End

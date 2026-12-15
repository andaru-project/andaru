#shellcheck shell=sh

Describe 'andaru-outbound packaging'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  It 'shares the relay socket with the engine alone'
    When call grep -qx 'd /run/andaru-relay    2750 andaru-outbound root -' "$root/packaging/tmpfiles.d/andaru.conf"
    The status should equal 0
  End

  It 'lets andaru-outbound write the relay socket and keeps the engine off the network'
    When call sh -c '
      grep -qx "ReadWritePaths=-/run/andaru-relay" "$1" &&
      grep -qx "User=andaru-outbound" "$1" &&
      grep -qx "CapabilityBoundingSet=" "$1" &&
      grep -qx "RestrictAddressFamilies=AF_UNIX AF_NETLINK" "$2"' sh \
      "$root/packaging/systemd/andaru-outbound.service" "$root/packaging/systemd/andaru-engine.service"
    The status should equal 0
  End
End

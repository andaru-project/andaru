#shellcheck shell=sh
# pppd runs packaging/ppp/ip-up.local through /etc/ppp/ip-up when a link gets its IPv4 address. It restarts
# miniupnpd when that link is its external interface.

Describe 'ip-up.local'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/packaging/ppp/ip-up.local"
  setup() {
    dir=$(mktemp -d)
    mkdir "$dir/bin"
    printf '#!/bin/sh\necho "$@" >> "%s/calls"\n' "$dir" > "$dir/bin/systemctl"
    chmod +x "$dir/bin/systemctl"
    printf 'ext_ifname=ppwan\nlistening_ip=lan0\n' > "$dir/miniupnpd.conf"
  }
  cleanup() { rm -rf "$dir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'restarts miniupnpd when its external interface comes up'
    When run env PATH="$dir/bin:$PATH" ANDARU_UPNP_CONF="$dir/miniupnpd.conf" sh "$script" ppwan /dev/ppp 0 100.64.0.2 100.64.0.1 ''
    The status should equal 0
    The contents of file "$dir/calls" should equal "try-restart --no-block andaru-upnp.service"
  End

  It 'leaves miniupnpd alone for another link'
    When run env PATH="$dir/bin:$PATH" ANDARU_UPNP_CONF="$dir/miniupnpd.conf" sh "$script" ppw /dev/ppp 0 100.64.0.2 100.64.0.1 ''
    The status should equal 0
    The path "$dir/calls" should not be exist
  End

  It 'does nothing when UPnP is off'
    When run env PATH="$dir/bin:$PATH" ANDARU_UPNP_CONF="$dir/none.conf" sh "$script" ppwan /dev/ppp 0 100.64.0.2 100.64.0.1 ''
    The status should equal 0
    The path "$dir/calls" should not be exist
  End
End

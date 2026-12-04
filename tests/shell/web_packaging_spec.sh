#shellcheck shell=sh

Describe 'andaru web packaging'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  It 'creates a static non-login service account without a fixed numeric id'
    When call grep -Eq '^u[[:space:]]+andaru-web[[:space:]]+-[[:space:]]+"Andaru web service"[[:space:]]+/nonexistent[[:space:]]+/usr/sbin/nologin$' "$root/packaging/sysusers.d/andaru.conf"
    The status should equal 0
  End

  It 'declares the root-owned web socket parent and group traversal mode'
    When call grep -Eq '^d[[:space:]]+/run/andaru-web[[:space:]]+0710[[:space:]]+root[[:space:]]+andaru-web[[:space:]]+-$' "$root/packaging/tmpfiles.d/andaru.conf"
    The status should equal 0
  End

  It 'runs the TLS web service only on the configuration Andaru renders'
    unit="$root/packaging/systemd/andaru-web.service"
    When call sh -c '
      grep -qx "User=andaru-web" "$1" &&
      grep -qx "Group=andaru-web" "$1" &&
      grep -qx "EnvironmentFile=/run/andaru-web/web.conf" "$1" &&
      grep -qx "ConditionPathExists=/run/andaru-web/engine-web.conf" "$1" &&
      [ "$(grep "^EnvironmentFile=" "$1" | tr "\n" " ")" = "EnvironmentFile=/run/andaru-web/web.conf EnvironmentFile=-/run/andaru-web/dynamic.env EnvironmentFile=-/run/andaru-web/recovery.env " ] &&
      grep -qx "ExecCondition=/usr/bin/test -n [$]{ANDARU_WEB_ARGS}" "$1" &&
      grep -q -- "[$]ANDARU_WEB_ARGS --tls-cert.*--tls-key.*--backend-socket /run/andaru-web/engine.sock.*--assets-dir /usr/share/andaru/web" "$1" &&
      grep -qx "NoNewPrivileges=yes" "$1" &&
      grep -qx "PrivateTmp=yes" "$1" &&
      grep -qx "ProtectHome=yes" "$1" &&
      grep -qx "ProtectSystem=strict" "$1" &&
      grep -qx "CapabilityBoundingSet=" "$1" &&
      [ "$(grep -c "^CapabilityBoundingSet" "$2")" = 1 ] && grep -qx "CapabilityBoundingSet=" "$2" &&
      grep -qx "SupplementaryGroups=andaru-web andaru-services andaru-metrics" "$2" &&
      grep -qx "ReadWritePaths=-/run/andaru-web -/run/andaru-services -/run/andaru-outbound -/run/andaru-addons/bus-socket -/run/andaru-metrics" "$2" &&
      [ "$(grep "^EnvironmentFile=" "$2" | tr "\n" " ")" = "EnvironmentFile=-/run/andaru-web/engine-web.conf EnvironmentFile=-/run/andaru-web/dynamic.env " ] &&
      grep -qx "ExecStart=/usr/bin/andaru engine [$]ANDARU_ENGINE_WEB_ARGS" "$2"' sh "$unit" "$root/packaging/systemd/andaru-engine.service"
    The status should equal 0
  End
End

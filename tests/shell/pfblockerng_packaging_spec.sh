#shellcheck shell=sh

Describe 'pfBlockerNG packaging'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  core="$root/packaging/systemd/pfblockerng-core.service"
  outpost="$root/packaging/systemd/pfblockerng-outpost.service"

  It 'builds the newest devel unless a build names a commit'
    When call grep -cx 'ARG PFBLOCKERNG_COMMIT=refs/heads/devel' "$root/image/Containerfile"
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

  It 'gives Core no capability and the Outpost only CAP_NET_ADMIN'
    When call grep -h 'Capabilit' "$core" "$outpost"
    The line 1 of output should equal 'CapabilityBoundingSet='
    The line 2 of output should equal 'AmbientCapabilities='
    The line 3 of output should equal 'CapabilityBoundingSet=CAP_NET_ADMIN'
    The line 4 of output should equal 'AmbientCapabilities=CAP_NET_ADMIN'
    The lines of output should equal 4
  End

  It 'makes the folder that the Outpost serves local feeds from'
    folder=$(sed -n 's/.*--feed-local-dir \([^ ]*\)$/\1/p' "$outpost")
    When call grep -cxF "d $folder 0755 root root -" "$root/packaging/tmpfiles.d/andaru.conf"
    The output should equal 1
  End

  It 'keeps Core from running a program it stores'
    When call grep -cx 'NoExecPaths=/var/lib/andaru/pfblockerng/core' "$core"
    The output should equal 1
  End
End

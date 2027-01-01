#shellcheck shell=sh
# A job that unpacks another job's files over its checkout would run or sign what that job put there.

Describe 'the files of another job'
  root=${SHELLSPEC_PROJECT_ROOT:-$PWD}

  # Prints each step that downloads into the checkout (no path of the runner's temporary folder), or several jobs' files
  # into one folder, where one job's could take the place of another's.
  loose() {
    awk '
      function done() { if (step && (!apart || merged)) print step; step = "" }
      /^ *- (name|uses): / { done() }
      /uses: actions\/download-artifact@/ { step = FILENAME ":" FNR; apart = merged = 0; seen++ }
      step && /^ *path: \$\{\{ runner\.temp \}\}\/[a-z]/ { apart = 1 }
      step && /merge-multiple: true/ { merged = 1 }
      END { done(); if (!seen) print "no step seen" }
    ' "$root"/.github/workflows/*.yml
  }

  It 'are unpacked outside the checkout, in a folder per job'
    When call loose
    The output should equal ''
  End
End

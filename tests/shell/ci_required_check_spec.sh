# The merge queue requires one check, "All checks passed": the last job of ci.yml.
Describe 'the required check of the merge queue'
  ci=.github/workflows/ci.yml

  # The job names, or the script of the job `passed` with its indentation removed.
  jobs() { awk '/^jobs:/{on=1;next} on&&/^  [^ #]/{sub(/:.*/,"");gsub(/ /,"");print}' "$ci"; }
  needs() { awk '/^  passed:$/{on=1} on&&/^    needs:/{gsub(/.*\[|\].*|,/,"");print}' "$ci" | tr ' ' '\n'; }
  script() { awk '/^  passed:$/{on=1} on&&/^        run: \|$/{run=1;next} run{print}' "$ci"; }
  settings() { grep -xE '  (pull_request|merge_group):' "$ci"; awk '/^  passed:$/{on=1} on&&/^    (name|if):/' "$ci"; }
  passed() { RESULTS="$1" sh -c "$(script)"; }
  others() { jobs | grep -vx passed | sort; }

  It 'waits for every other job'
    When call needs
    The output should equal "$(needs | sort)"
    The output should equal "$(others)"
    The output should include image
  End

  It 'runs for a pull request, for the queue and after a failed job'
    When call settings
    The line 1 of output should equal '  pull_request:'
    The line 2 of output should equal '  merge_group:'
    The line 3 of output should equal '    name: All checks passed'
    The line 4 of output should equal '    if: always()'
  End

  It 'passes when every job succeeded'
    When call passed 'success success'
    The status should equal 0
    The output should equal 'success success'
  End

  Parameters
    'success failure'
    'cancelled success'
    'skipped success'
    ''
  End

  It "fails on '$1'"
    When run passed "$1"
    The status should equal 1
    The output should include 'not every job succeeded'
  End
End

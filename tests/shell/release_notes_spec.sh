#shellcheck shell=sh
# The release workflow publishes a version's section of the release notes, and stops before it builds without one.

Describe 'scripts/ci/release-notes.sh'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/release-notes.sh"
  file="$SHELLSPEC_TMPBASE/release-notes.md"

  notes() {
    printf '%s\n' '# Release notes' '' '## Next release' '' 'Later.' '' '## 1.2.0-rc.1' '' '**First.**' '' '### More' '' 'Last.' '' \
      '## 1.2.0' '' ' ' '## 1x3x0' 'Mistyped.' '' '## 1.1.0' 'Old.' >"$file"
  }
  Before notes

  It 'prints the section of the version alone, without its heading'
    When run sh "$script" 1.2.0-rc.1 "$file"
    The output should equal "**First.**

### More

Last."
  End

  It 'prints the last section'
    When run sh "$script" 1.1.0 "$file"
    The output should equal 'Old.'
  End

  It 'reads the notes of the repository when no file is given'
    When run sh "$script" none
    The status should equal 1
    The stderr should include '/RELEASE-NOTES.md'
    The stderr should not include 'cannot open'
  End

  Parameters
    1.2.0
    1.2.0-rc.10
    1.2
    1.3.0 # the file has 1x3x0
  End

  It "refuses $1, whose section is empty or missing"
    When run sh "$script" "$1" "$file"
    The status should equal 1
    The stderr should include "no notes under \"## $1\""
  End
End

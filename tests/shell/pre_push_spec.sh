# .githooks/pre-push: only the owner pushes to main and the release branches. Agents use the owner's account, so GitHub cannot tell them apart.
Describe 'an agent does not push to main or a release branch'
  hook=$PWD/.githooks/pre-push rules=$PWD/AGENTS.md

  as() { # MARKER COMMAND...: run as the agent that sets MARKER, or as the owner (OWNER=1).
    marker=$1; shift
    env -u CLAUDECODE -u CODEX_THREAD_ID -u COPILOT_CLI -u COPILOT_AGENT_PROMPT -u GROK_SESSION_ID -u GROK_AGENT \
      -u OMP_CLI -u PI_CLI GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null "$marker" "$@"
  }

  # A clone with the hook, set up with the command of AGENTS.md, which an agent runs in its worktree.
  prepare() {
    # Without a directory, git would work in the checkout the spec runs in.
    dir=$(mktemp -d) || return 1
    clone="$dir/my clone"
    for owner in andaru-project someone; do as OWNER=1 git init -q --bare "$dir/$owner/andaru"; done
    as OWNER=1 git init -q "$clone"
    mkdir "$clone/.githooks" && cp -p "$hook" "$clone/.githooks/" 2>/dev/null
    as OWNER=1 git -C "$clone" -c user.name=a -c user.email=a@example.com commit -q --allow-empty -m one
    as OWNER=1 git -C "$clone" worktree add -q "$dir/worktree"
    command=$(sed -n 's/^ *`\(git config core.hooksPath .*\)`\.*$/\1/p' "$rules")
    (cd "$dir/worktree" && as OWNER=1 sh -c "$command")
  }
  cleanup() { rm -rf "$dir"; }
  BeforeEach prepare
  AfterEach cleanup

  # The branch comes second, after one that is always free.
  push() { as "$1" git -C "$dir/worktree" push -q "$dir/$2/andaru" HEAD:refs/heads/topic "HEAD:refs/heads/$3"; }
  address() { echo "refs/heads/x 1 refs/heads/main 2" | as CLAUDECODE=1 "$hook" origin "$1"; }

  Context 'refused with the rule and the merge command'
    Parameters:value CLAUDECODE=1 CODEX_THREAD_ID=x COPILOT_CLI=1 COPILOT_AGENT_PROMPT=x GROK_AGENT=1 GROK_SESSION_ID=x OMP_CLI=1 PI_CLI=1

    It "a push by $1"
      When call push "$1" andaru-project main
      The status should not equal 0
      The error should include "agents never push to 'main' (AGENTS.md, \"Landing\")"
      The error should include 'gh pr merge N --squash --match-head-commit'
    End
  End

  It 'refuses a push to a release branch'
    When call push CLAUDECODE=1 andaru-project release/0.6
    The status should not equal 0
    The error should include "agents never push to 'release/0.6'"
    The error should include "pull request to 'release/0.6'"
  End

  Context 'allowed'
    Parameters
      "the owner's push to main"     OWNER=1      andaru-project main
      "the owner's push to a branch" OWNER=1      andaru-project release/0.6
      "an agent's own branch"        CLAUDECODE=1 andaru-project fix/release/main
      "an agent's release-notes"     CLAUDECODE=1 andaru-project release-notes
      "an agent's push to a fork"    CLAUDECODE=1 someone        main
    End

    It "$1"
      When call push "$2" "$3" "$4"
      The status should equal 0
    End
  End

  Context 'every address of the repository'
    Parameters:value https://github.com/andaru-project/andaru https://github.com/Andaru-Project/andaru.git git@github.com:andaru-project/andaru.git

    It "$1"
      When call address "$1"
      The status should equal 1
      The error should include 'agents never push'
    End
  End
End

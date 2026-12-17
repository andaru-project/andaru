package gitsync

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/msg"
)

// lsTree answers ls-tree -r -z -l with entries, each a path and its size, and ls-tree --name-only with the folder
// asked for when an entry is in it.
func lsTree(entries map[string]int64) func(args ...string) (string, error) {
	return func(args ...string) (string, error) {
		if args[0] != "ls-tree" {
			return "", errors.New("unexpected git " + strings.Join(args, " "))
		}
		if args[1] == "--name-only" {
			folder := args[len(args)-1]
			for p := range entries {
				if strings.HasPrefix(p, folder+"/") {
					return folder + "\n", nil
				}
			}
			return "", nil
		}
		var out strings.Builder
		for p, size := range entries {
			fmt.Fprintf(&out, "100644 blob 0123456789012345678901234567890123456789 %d\t%s\x00", size, p)
		}
		return out.String(), nil
	}
}

// The documents together are held to DocumentsMax, each within DocumentMax.
func TestDocumentsTotalLimit(t *testing.T) {
	entries := map[string]int64{"shared/manifest.json": 2, "nodes/a/manifest.json": 2}
	for i := range DocumentsMax/DocumentMax + 1 {
		entries[fmt.Sprintf("shared/d%d.json", i)] = DocumentMax
	}
	if _, err := Documents(lsTree(entries), "c", "a", false); err == nil || !isKey(err, verifyDocumentsTooLarge) {
		t.Fatalf("Documents over the total = %v, want %s", err, verifyDocumentsTooLarge)
	}
	delete(entries, "shared/d0.json")
	if paths, err := Documents(lsTree(entries), "c", "a", false); err != nil || len(paths) != len(entries) {
		t.Fatalf("Documents within the total = %d paths, %v", len(paths), err)
	}
}

func isKey(err error, key msg.Key) bool {
	var m *msg.Error
	return errors.As(err, &m) && m.Key == key
}

// Too many signers are refused at the line past MaxSigners, none at line 1.
func TestParseSignersCount(t *testing.T) {
	if _, bad := ParseSigners(nil); bad != 1 {
		t.Errorf("no signers: line %d, want 1", bad)
	}
	if _, bad := ParseSigners(make([]string, MaxSigners+5)); bad != MaxSigners+1 {
		t.Errorf("%d signers: line %d, want %d", MaxSigners+5, bad, MaxSigners+1)
	}
}

// A key repeated under any principal is refused at its second line: one key never carries two principals.
func TestParseSignersRepeatedKey(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	if _, bad := ParseSigners([]string{"node:a " + key, "admin:x " + key + " comment"}); bad != 2 {
		t.Errorf("a repeated key: line %d, want 2", bad)
	}
}

// Only a key of a type the image's OpenSSH verifies is an allowed signer: not ssh-mldsa44-ed25519.
func TestParseSignerKeyType(t *testing.T) {
	if _, err := ParseSigner("node:a ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"); err != nil {
		t.Errorf("ed25519: %v", err)
	}
	sk, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(sk.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSigner("node:a " + string(ssh.MarshalAuthorizedKey(pk))); err == nil {
		t.Error("ssh-mldsa44-ed25519 taken")
	}
}

// History warns of each commit below the head that fails a check, once, and passes the others.
func TestHistoryWarnings(t *testing.T) {
	rec := func(hash, state, signer, parents string, paths ...string) string {
		out := "\x01" + hash + "\x00" + state + "\x00" + signer + "\x00" + "2026-12-06T00:00:00Z" + "\x00" + parents + "\x00\n"
		for _, p := range paths {
			out += p + "\x00"
		}
		return out
	}
	h := func(c string) string { return strings.Repeat(c, 40) }
	out := rec(h("1"), "G", "node:a", h("2"), "shared/x", "nodes/a/y") + // fine
		rec(h("2"), "G", "node:a", h("3"), "nodes/b/x", "nodes/c/x") + // another node's folder, warned of once
		rec(h("3"), "G", "admin:ops", h("4")+" "+h("5")) + // a merge
		rec(h("4"), "U", "", h("5"), "shared/x") + // not an allowed signer
		rec(h("5"), "N", "", h("6")) + // unsigned and empty: it names no paths
		rec(h("6"), "N", "", "", "shared/x") // unsigned root
	warnings, err := History(func(...string) (string, error) { return out, nil }, "", h("0"), "signers")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		key    msg.Key
		commit string
	}{{historyUnauthorizedPaths, h("2")[:12]}, {historyMerge, h("3")[:12]}, {historyUnknownSignerPaths, h("4")[:12]}, {historyUnsigned, h("5")[:12]},
		{historyUnsignedPaths, h("6")[:12]}}
	if len(warnings) != len(want) {
		t.Fatalf("warnings = %v", warnings)
	}
	for i, w := range want {
		if warnings[i].Key != w.key || warnings[i].Params["commit"] != w.commit {
			t.Errorf("warning %d = %v %v, want %s of %s", i, warnings[i].Key, warnings[i].Params, w.key, w.commit)
		}
	}
	if p := warnings[0].Params["path"]; p != "nodes/b/x" {
		t.Errorf("unauthorized path = %v", p)
	}
	// Each warning names the paths its commit changed, under a key of its own, but a merge, whose changes git lists
	// none of, and a commit that changes nothing: their keys' texts name no paths.
	for i, paths := range []any{"nodes/b/x, nodes/c/x", nil, "shared/x", nil, "shared/x"} {
		if got := warnings[i].Params["paths"]; got != paths {
			t.Errorf("warning %d paths = %v, want %v", i, got, paths)
		}
	}
	many := make([]string, historyPaths+2)
	for i := range many {
		many[i] = fmt.Sprintf("shared/d%d", i)
	}
	warnings, err = History(func(...string) (string, error) { return rec(h("1"), "N", "", "", many...), nil }, "", h("0"), "signers")
	if err != nil || len(warnings) != 1 || warnings[0].Params["paths"] != strings.Join(many[:historyPaths], ", ")+", …" {
		t.Fatalf("a commit of many paths: %v %v", warnings, err)
	}
}

// A join takes the shared folder alone, and refuses a node name whose folder the repository holds.
func TestDocumentsJoin(t *testing.T) {
	shared := map[string]int64{"shared/manifest.json": 2, "shared/config.json": 2}
	if paths, err := Documents(lsTree(shared), "c", "a", true); err != nil || len(paths) != 2 {
		t.Fatalf("join of the shared folder = %v, %v", paths, err)
	}
	if _, err := Documents(lsTree(shared), "c", "a", false); !isKey(err, verifyManifestMissing) {
		t.Fatalf("a node's own folder missing = %v, want %s", err, verifyManifestMissing)
	}
	taken := map[string]int64{"shared/manifest.json": 2, "nodes/a/manifest.json": 2}
	if _, err := Documents(lsTree(taken), "c", "a", true); !isKey(err, verifyNodeExists) {
		t.Fatalf("join under a taken name = %v, want %s", err, verifyNodeExists)
	}
	if _, err := Documents(lsTree(map[string]int64{"nodes/a/manifest.json": 2}), "c", "a", true); !isKey(err, verifyNodeExists) {
		t.Fatalf("join under a taken name, no shared folder = %v", err)
	}
}

// A join refuses a node name whose folder is an empty tree, which a recursive listing does not show.
func TestDocumentsJoinRefusesAnEmptyNodeFolder(t *testing.T) {
	dir := t.TempDir()
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(cmd.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("", "init", "-q")
	empty := git("", "mktree")
	blob := git("{}\n", "hash-object", "-w", "--stdin")
	shared := git("100644 blob "+blob+"\tmanifest.json\n", "mktree")
	nodes := git("040000 tree "+empty+"\ta\n", "mktree")
	root := git("040000 tree "+nodes+"\tnodes\n040000 tree "+shared+"\tshared\n", "mktree")
	commit := git("", "commit-tree", "-m", "an empty folder", root)
	run := func(args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
		return string(out), err
	}
	if _, err := Documents(run, commit, "a", true); !isKey(err, verifyNodeExists) {
		t.Fatalf("join under an empty folder = %v, want %s", err, verifyNodeExists)
	}
	if _, err := Documents(run, commit, "b", true); err != nil {
		t.Fatalf("join under a free name = %v", err)
	}
}

// Range calls a head diverged only when since is not its ancestor, or not in the repository at all: any other
// failure of git is no rewritten history.
func TestRangeDivergedOnlyWhenNotAnAncestor(t *testing.T) {
	exit := func(code string) error { return exec.Command("sh", "-c", "exit "+code).Run() }
	for _, tc := range []struct {
		name            string
		present, before error
		want            msg.Key
	}{
		{"not an ancestor", nil, exit("1"), Diverged},
		{"not in the repository", exit("1"), nil, Diverged},
		{"git failed", nil, exit("128"), verifyFailed},
		{"git failed checking since", exit("128"), nil, verifyFailed},
	} {
		git := func(args ...string) (string, error) {
			switch args[0] {
			case "rev-parse":
				return "", tc.present
			case "merge-base":
				return "", tc.before
			}
			return "", errors.New("unexpected git " + strings.Join(args, " "))
		}
		if _, err := Range(git, "since", "head", "a", "signers"); !isKey(err, tc.want) {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.want)
		}
	}
}

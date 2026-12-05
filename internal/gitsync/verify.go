package gitsync

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of a fetched head's verification.
const (
	verifyUnsigned          msg.Key = "gitsync.unsigned"
	verifyUnknownSigner     msg.Key = "gitsync.unknownSigner"
	verifyMerge             msg.Key = "gitsync.merge"
	verifyUnauthorized      msg.Key = "gitsync.unauthorized"
	verifyNotADocument      msg.Key = "gitsync.notADocument"
	verifyTooLarge          msg.Key = "gitsync.tooLarge"
	verifyDocumentsTooLarge msg.Key = "gitsync.documentsTooLarge"
	verifyManifestMissing   msg.Key = "gitsync.manifestMissing"
	verifyFailed            msg.Key = "gitsync.verifyFailed"

	historyUnsigned      msg.Key = "gitsync.history.unsigned"
	historyUnknownSigner msg.Key = "gitsync.history.unknownSigner"
	historyMerge         msg.Key = "gitsync.history.merge"
	historyUnauthorized  msg.Key = "gitsync.history.unauthorized"
)

// MaxSigners bounds the allowed signers a node keeps.
const MaxSigners = 64

// principal is an allowed signer's principal: node:<hostname label> or admin:<label>. Neither may hold a comma or a
// wildcard, which allowed_signers reads as a list or a pattern.
var principal = regexp.MustCompile(`^(node:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|admin:[A-Za-z0-9._@+-]{1,64})$`)

// ValidNode says node is a node's name: a hostname label, in lower case.
func ValidNode(node string) bool { return principal.MatchString("node:" + node) }

// ParseSigner reads one allowed signer, "<principal> <key type> <base64 key> [comment]", and returns it as an
// allowed_signers line without options or comment.
func ParseSigner(line string) (string, error) {
	who, key, _ := strings.Cut(strings.TrimSpace(line), " ")
	if !principal.MatchString(who) {
		return "", errors.New("not a node:<name> or admin:<label> principal")
	}
	parsed, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(key)))
	switch {
	case err != nil:
		return "", errors.New("not an SSH public key")
	case len(options) > 0 || len(rest) > 0:
		return "", errors.New("options or a second key")
	}
	return who + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(parsed))), nil
}

// ParseSigners reads allowed signers, one per line, as ParseSigner does; the 1-based number of the first that is not
// one, of the first that repeats an earlier line's key (one key never carries two principals), or of the line past
// MaxSigners.
func ParseSigners(lines []string) ([]string, int) {
	if len(lines) == 0 || len(lines) > MaxSigners {
		return nil, min(max(len(lines), 1), MaxSigners+1)
	}
	out := make([]string, 0, len(lines))
	keys := make(map[string]bool, len(lines))
	for i, line := range lines {
		parsed, err := ParseSigner(line)
		_, key, _ := strings.Cut(parsed, " ")
		if err != nil || keys[key] {
			return nil, i + 1
		}
		keys[key] = true
		out = append(out, parsed)
	}
	return out, 0
}

// Verified is a head that passed Verify: its signer's principal, its committer date, and the documents of the
// shared folder and the node's.
type Verified struct {
	Principal string
	Date      string
	Documents []string
}

// Verify checks commit for a node taking it over, as the first fetch of the design's trust steps 2 and 3: signed by
// an allowed signer (git's gpg.ssh.allowedSignersFile is signers), not a merge, its diff against its parent (or the
// empty tree) within what its signer's principal may change, and its documents (Documents). git runs git in the
// repository holding commit.
func Verify(git func(args ...string) (string, error), commit, node, signers string) (Verified, error) {
	params := map[string]any{"commit": short(commit)}
	out, err := git("-c", "gpg.ssh.allowedSignersFile="+signers, "log", "-1", "--format=%G?%x00%GS%x00%cI%x00%P", commit)
	if err != nil {
		return Verified{}, msg.Wrap(verifyFailed, err)
	}
	fields := strings.Split(strings.TrimSuffix(out, "\n"), "\x00")
	if len(fields) != 4 {
		return Verified{}, msg.Wrap(verifyFailed, errors.New("unexpected git log output"))
	}
	switch {
	case fields[0] == "N":
		return Verified{}, msg.New(verifyUnsigned).With(params)
	case fields[0] != "G" || !principal.MatchString(fields[1]):
		return Verified{}, msg.New(verifyUnknownSigner).With(params)
	case len(strings.Fields(fields[3])) > 1:
		return Verified{}, msg.New(verifyMerge).With(params)
	}
	v := Verified{Principal: fields[1], Date: fields[2]}
	out, err = git("diff-tree", "-r", "-z", "--name-only", "--no-commit-id", "--root", commit)
	if err != nil {
		return Verified{}, msg.Wrap(verifyFailed, err)
	}
	for _, p := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if p != "" && !May(v.Principal, p) {
			return Verified{}, msg.New(verifyUnauthorized).With(map[string]any{"principal": v.Principal, "path": p})
		}
	}
	v.Documents, err = Documents(git, commit, node)
	return v, err
}

// History checks the commits below head as Verify checks a head, but without refusing: each that fails is a
// warning, as an administrator who keeps the repository accepting signed commits only never sees one. A merge's
// changes are not checked: it is a warning of its own. With since, the commit the node is on, it checks only the
// commits after since when head descends from it; otherwise, and with since "", every commit below head.
func History(git func(args ...string) (string, error), since, head, signers string) ([]*msg.Error, error) {
	commits := head
	if since != "" {
		// Any failure, not only "not an ancestor", checks the whole history: more warnings, never fewer.
		if _, err := git("merge-base", "--is-ancestor", since, head); err == nil {
			commits = since + ".." + head
		}
	}
	// Each commit: \x01, its hash, signature state, signer and parents, each ended by NUL, a newline, then the paths
	// it changes, each ended by NUL (none for a merge). The walk starts at head, so --skip=1 leaves out head alone.
	out, err := git("-c", "gpg.ssh.allowedSignersFile="+signers, "log", "-z", "--no-renames", "--name-only", "--skip=1",
		"--format=%x01%H%x00%G?%x00%GS%x00%P", commits)
	if err != nil {
		return nil, msg.Wrap(verifyFailed, err)
	}
	var warnings []*msg.Error
	for _, rec := range strings.Split(out, "\x01")[1:] {
		header, names, _ := strings.Cut(rec, "\n")
		f := strings.Split(header, "\x00")
		if len(f) < 4 {
			return nil, msg.Wrap(verifyFailed, errors.New("unexpected git log output"))
		}
		params := map[string]any{"commit": short(f[0])}
		switch {
		case f[1] == "N":
			warnings = append(warnings, msg.New(historyUnsigned).With(params))
			continue
		case f[1] != "G" || !principal.MatchString(f[2]):
			warnings = append(warnings, msg.New(historyUnknownSigner).With(params))
			continue
		case len(strings.Fields(f[3])) > 1:
			warnings = append(warnings, msg.New(historyMerge).With(params))
			continue
		}
		for _, p := range strings.Split(names, "\x00") {
			if p != "" && !May(f[2], p) {
				warnings = append(warnings, msg.New(historyUnauthorized).With(map[string]any{"commit": short(f[0]), "principal": f[2], "path": p}))
				break
			}
		}
	}
	return warnings, nil
}

// May says principal may change the repository's path: an administrator anything, a node only the shared folder and
// its own.
func May(principal, path string) bool {
	if strings.HasPrefix(principal, "admin:") {
		return true
	}
	node, ok := strings.CutPrefix(principal, "node:")
	return ok && (strings.HasPrefix(path, "shared/") || strings.HasPrefix(path, "nodes/"+node+"/"))
}

// Documents are the paths of commit's shared folder and node's, each a regular file (mode 100644, never a link or
// an executable) of at most DocumentMax bytes, DocumentsMax together; both folders' manifests must be there.
func Documents(git func(args ...string) (string, error), commit, node string) ([]string, error) {
	out, err := git("ls-tree", "-r", "-z", "-l", commit, "--", "shared", "nodes/"+node)
	if err != nil {
		return nil, msg.Wrap(verifyFailed, err)
	}
	var paths []string
	var total int64
	for _, entry := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if entry == "" {
			continue
		}
		meta, p, _ := strings.Cut(entry, "\t")
		f := strings.Fields(meta)
		if len(f) != 4 || f[0] != "100644" || f[1] != "blob" {
			return nil, msg.New(verifyNotADocument).With(map[string]any{"path": p})
		}
		size, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil || size > DocumentMax {
			return nil, msg.New(verifyTooLarge).With(map[string]any{"path": p, "max": DocumentMax})
		}
		if total += size; total > DocumentsMax {
			return nil, msg.New(verifyDocumentsTooLarge).With(map[string]any{"max": DocumentsMax})
		}
		paths = append(paths, p)
	}
	for _, manifest := range []string{"shared/manifest.json", "nodes/" + node + "/manifest.json"} {
		if !slices.Contains(paths, manifest) {
			return nil, msg.New(verifyManifestMissing).With(map[string]any{"path": manifest})
		}
	}
	return paths, nil
}

func short(commit string) string { return commit[:min(len(commit), 12)] }

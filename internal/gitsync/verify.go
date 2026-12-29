package gitsync

import (
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/sshkey"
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
	verifyNodeExists        msg.Key = "gitsync.nodeExists"
	verifyFailed            msg.Key = "gitsync.verifyFailed"

	historyUnsigned      msg.Key = "gitsync.history.unsigned"
	historyUnknownSigner msg.Key = "gitsync.history.unknownSigner"
	historyMerge         msg.Key = "gitsync.history.merge"
	historyUnauthorized  msg.Key = "gitsync.history.unauthorized"

	// A history warning that names the paths its commit changed.
	historyUnsignedPaths      msg.Key = "gitsync.history.unsignedPaths"
	historyUnknownSignerPaths msg.Key = "gitsync.history.unknownSignerPaths"
	historyUnauthorizedPaths  msg.Key = "gitsync.history.unauthorizedPaths"

	rangeUnsigned      msg.Key = "gitsync.range.unsigned"
	rangeUnknownSigner msg.Key = "gitsync.range.unknownSigner"
	rangeMerge         msg.Key = "gitsync.range.merge"
	rangeUnauthorized  msg.Key = "gitsync.range.unauthorized"

	// Diverged and Unrelated refuse a pulled head that does not descend from the commit the node took, and one of
	// another history: the first an administrator may confirm, the second never.
	Diverged  msg.Key = "gitsync.diverged"
	Unrelated msg.Key = "gitsync.unrelated"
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
	case !sshkey.Supported(parsed):
		return "", errors.New("a key type OpenSSH does not take")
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

// SignatureState is the state git gives a commit's signature (%G?).
type SignatureState string

const (
	SignatureGood SignatureState = "G"
	SignatureNone SignatureState = "N"
)

// Verify checks commit for a node taking it over, as the first fetch of the design's trust steps 2 and 3: signed by
// an allowed signer (git's gpg.ssh.allowedSignersFile is signers), not a merge, its diff against its parent (or the
// empty tree) within what its signer's principal may change, and its documents (Documents, join as it takes it). git
// runs git in the repository holding commit.
func Verify(git func(args ...string) (string, error), commit, node, signers string, join bool) (Verified, error) {
	params := map[string]any{"commit": short(commit)}
	out, err := git("-c", "gpg.ssh.allowedSignersFile="+signers, "log", "-1", "--format=%G?%x00%GS%x00%cI%x00%P", commit)
	if err != nil {
		return Verified{}, msg.Wrap(verifyFailed, err)
	}
	fields := strings.Split(strings.TrimSuffix(out, "\n"), "\x00")
	if len(fields) != 4 {
		return Verified{}, msg.Wrap(verifyFailed, errors.New("unexpected git log output"))
	}
	state, signer, date, parents := SignatureState(fields[0]), fields[1], fields[2], fields[3]
	switch {
	case state == SignatureNone:
		return Verified{}, msg.New(verifyUnsigned).With(params)
	case state != SignatureGood || !principal.MatchString(signer):
		return Verified{}, msg.New(verifyUnknownSigner).With(params)
	case len(strings.Fields(parents)) > 1:
		return Verified{}, msg.New(verifyMerge).With(params)
	}
	v := Verified{Principal: signer, Date: date}
	out, err = git("diff-tree", "-r", "-z", "--name-only", "--no-commit-id", "--root", commit)
	if err != nil {
		return Verified{}, msg.Wrap(verifyFailed, err)
	}
	for _, p := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if p != "" && !May(v.Principal, p) {
			return Verified{}, msg.New(verifyUnauthorized).With(map[string]any{"principal": v.Principal, "path": p})
		}
	}
	v.Documents, err = Documents(git, commit, node, join)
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
	// The walk starts at head, so --skip=1 leaves out head alone.
	warnings, _, err := walk(git, signers, false, "--skip=1", commits)
	return warnings, err
}

// Range checks a pulled head strictly, as the design's trust steps 1 to 3 do: head descends from since (else
// Diverged, with no fall-back to the whole history), every commit after since, oldest first, passes Verify's checks
// of a commit, the first that fails refusing the range, and head's documents are the node's (Documents; the shared
// folder's alone when neither since nor head holds the node's folder, as after a join). It returns head's signer and
// date, and its documents.
func Range(git func(args ...string) (string, error), since, head, node, signers string) (Verified, error) {
	// A since the repository lacks is not in head's history: outbound's clone holds the remote's whole history. Only
	// exit status 1 says so (a missing commit, then not an ancestor); any other failure is git's, never a rewrite.
	_, err := git("rev-parse", "-q", "--verify", since+"^{commit}")
	if err == nil {
		_, err = git("merge-base", "--is-ancestor", since, head)
	}
	if exit := (*exec.ExitError)(nil); err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		return Verified{}, msg.Wrap(verifyFailed, err)
	}
	if err != nil {
		return Verified{}, msg.New(Diverged).With(map[string]any{"commit": short(head), "accepted": short(since)})
	}
	failed, v, err := walk(git, signers, true, "--reverse", since+".."+head)
	switch {
	case err != nil:
		return Verified{}, err
	case len(failed) > 0:
		return Verified{}, failed[0]
	case v.Principal == "":
		return Verified{}, msg.Wrap(verifyFailed, errors.New("no commit after the one the node took"))
	}
	// A node that joined takes heads without its folder until its first push lands, as its join took since.
	join, err := NodeFolderAbsent(git, node, since, head)
	if err != nil {
		return Verified{}, err
	}
	v.Documents, err = Documents(git, head, node, join)
	return v, err
}

// NodeFolderAbsent says none of commits holds node's folder, as the commits a joined node takes before its first push
// lands do not.
func NodeFolderAbsent(git func(args ...string) (string, error), node string, commits ...string) (bool, error) {
	for _, commit := range commits {
		out, err := git("ls-tree", "--name-only", commit, "--", "nodes/"+node)
		if err != nil {
			return false, msg.Wrap(verifyFailed, err)
		}
		if strings.TrimSpace(out) != "" {
			return false, nil
		}
	}
	return true, nil
}

// Describe is commit's subject, within SubjectMax bytes, and the saved version its Trailer names, "" without one that
// is a number: another node's or an administrator's commit names none.
func Describe(git func(args ...string) (string, error), commit string) (subject, version string, err error) {
	out, err := git("log", "-1", "--format=%s%x00%(trailers:key="+Trailer+",valueonly=true)", commit)
	if err != nil {
		return "", "", msg.Wrap(verifyFailed, err)
	}
	subject, version, _ = strings.Cut(out, "\x00")
	if len(subject) > SubjectMax {
		subject = strings.ToValidUTF8(subject[:SubjectMax], "")
	}
	if version = strings.TrimSpace(version); version != "" {
		if _, err := strconv.ParseInt(version, 10, 64); err != nil {
			version = ""
		}
	}
	return subject, version, nil
}

// Related refuses a head whose history does not hold root, the local branch's root commit, as Unrelated.
func Related(git func(args ...string) (string, error), root, head string) error {
	out, err := git("rev-list", "--max-parents=0", head)
	if err != nil {
		return msg.Wrap(verifyFailed, err)
	}
	if !slices.Contains(strings.Fields(out), root) {
		return msg.New(Unrelated).With(map[string]any{"commit": short(head)})
	}
	return nil
}

// Pulled verifies a pulled head for node: of the local branch's history (Related, against root), then with since
// the range after it (Range), without it the head alone, as a first fetch (Verify): the shared folder's documents
// alone when neither root nor head holds node's folder, as for a joined node whose first push has not landed.
func Pulled(git func(args ...string) (string, error), root, since, head, node, signers string) (Verified, error) {
	if err := Related(git, root, head); err != nil {
		return Verified{}, err
	}
	if since != "" {
		return Range(git, since, head, node, signers)
	}
	join, err := NodeFolderAbsent(git, node, root, head)
	if err != nil {
		return Verified{}, err
	}
	return Verify(git, head, node, signers, join)
}

// walk checks the commits git log lists for args as Verify checks a commit, in the order it lists them, and returns
// a message for each that fails, naming it: a history warning, or with strict a range's refusal, which ends the walk.
// A merge's changes are not checked. It returns the last commit's signer and date too.
func walk(git func(args ...string) (string, error), signers string, strict bool, args ...string) ([]*msg.Error, Verified, error) {
	// Each commit: \x01, its hash, signature state, signer, committer date and parents, each ended by NUL, a newline,
	// then the paths it changes, each ended by NUL (none for a merge).
	out, err := git(append([]string{"-c", "gpg.ssh.allowedSignersFile=" + signers, "log", "-z", "--no-renames", "--name-only",
		"--format=%x01%H%x00%G?%x00%GS%x00%cI%x00%P"}, args...)...)
	if err != nil {
		return nil, Verified{}, msg.Wrap(verifyFailed, err)
	}
	var failed []*msg.Error
	var last Verified
	for _, rec := range strings.Split(out, "\x01")[1:] {
		header, names, _ := strings.Cut(rec, "\n")
		f := strings.Split(header, "\x00")
		if len(f) < 5 {
			return nil, Verified{}, msg.Wrap(verifyFailed, errors.New("unexpected git log output"))
		}
		hash, state, signer, date, parents := f[0], SignatureState(f[1]), f[2], f[3], f[4]
		params := map[string]any{"commit": short(hash)}
		var bad *msg.Error
		switch {
		case state == SignatureNone:
			bad = pick(strict, msg.New(rangeUnsigned).With(params), msg.New(historyUnsigned).With(params))
		case state != SignatureGood || !principal.MatchString(signer):
			bad = pick(strict, msg.New(rangeUnknownSigner).With(params), msg.New(historyUnknownSigner).With(params))
		case len(strings.Fields(parents)) > 1:
			bad = pick(strict, msg.New(rangeMerge).With(params), msg.New(historyMerge).With(params))
		}
		for _, p := range strings.Split(names, "\x00") {
			if bad == nil && p != "" && !May(signer, p) {
				params := map[string]any{"commit": short(hash), "principal": signer, "path": p}
				bad = pick(strict, msg.New(rangeUnauthorized).With(params), msg.New(historyUnauthorized).With(params))
				break
			}
		}
		// A warning names what its commit changed, when git lists anything: never for a merge.
		if paths := changedPaths(names); bad != nil && !strict && paths != "" {
			switch bad.Key {
			case historyUnsigned:
				bad = msg.New(historyUnsignedPaths).With(bad.Params)
			case historyUnknownSigner:
				bad = msg.New(historyUnknownSignerPaths).With(bad.Params)
			case historyUnauthorized:
				bad = msg.New(historyUnauthorizedPaths).With(bad.Params)
			}
			bad.Params["paths"] = paths
		}
		if bad != nil {
			failed = append(failed, bad)
			if strict {
				break
			}
		}
		last = Verified{Principal: signer, Date: date}
	}
	return failed, last, nil
}

// historyPaths bounds the paths a history warning names.
const historyPaths = 10

// changedPaths are a commit's paths, as git log -z --name-only lists them, as a history warning names them.
func changedPaths(names string) string {
	paths := slices.DeleteFunc(strings.Split(names, "\x00"), func(p string) bool { return p == "" })
	if len(paths) > historyPaths {
		paths = append(paths[:historyPaths], "…")
	}
	return strings.Join(paths, ", ")
}

// pick is a range's refusal when strict, else a history's warning.
func pick(strict bool, refusal, warning *msg.Error) *msg.Error {
	if strict {
		return refusal
	}
	return warning
}

// Refused is the refusal err holds when the repository's content failed a check of this package's, as opposed to a
// check that could not run (git failing): what a pull records as a refused head.
func Refused(err error) (*msg.Error, bool) {
	var m *msg.Error
	ok := errors.As(err, &m) && m != nil && strings.HasPrefix(string(m.Key), "gitsync.") && m.Key != verifyFailed
	return m, ok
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
// an executable) of at most DocumentMax bytes, DocumentsMax together; both folders' manifests must be there. With
// join, for a node joining the repository under the name node, the shared folder's alone: node's folder must not
// exist, as another node's settings would be taken over.
func Documents(git func(args ...string) (string, error), commit, node string, join bool) ([]string, error) {
	if join {
		// Not from the recursive listing below, which shows no empty tree.
		absent, err := NodeFolderAbsent(git, node, commit)
		if err != nil {
			return nil, err
		}
		if !absent {
			return nil, msg.New(verifyNodeExists).With(map[string]any{"node": node})
		}
	}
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
		if len(f) != 4 {
			return nil, msg.New(verifyNotADocument).With(map[string]any{"path": p})
		}
		mode, kind, length := f[0], f[1], f[3]
		if mode != "100644" || kind != "blob" {
			return nil, msg.New(verifyNotADocument).With(map[string]any{"path": p})
		}
		size, err := strconv.ParseInt(length, 10, 64)
		if err != nil || size > DocumentMax {
			return nil, msg.New(verifyTooLarge).With(map[string]any{"path": p, "max": DocumentMax})
		}
		if total += size; total > DocumentsMax {
			return nil, msg.New(verifyDocumentsTooLarge).With(map[string]any{"max": DocumentsMax})
		}
		paths = append(paths, p)
	}
	manifests := []string{"shared/manifest.json", "nodes/" + node + "/manifest.json"}
	if join {
		manifests = manifests[:1]
	}
	for _, manifest := range manifests {
		if !slices.Contains(paths, manifest) {
			return nil, msg.New(verifyManifestMissing).With(map[string]any{"path": manifest})
		}
	}
	return paths, nil
}

func short(commit string) string { return commit[:min(len(commit), 12)] }

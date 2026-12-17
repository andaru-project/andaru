// Package gitsync is what the engine and andaru-outbound tell each other about the settings repository: the jobs the
// engine publishes and the results outbound answers with. Jobs carry the deploy key, so every topic is published
// non-durable and never reaches the bus's log.
package gitsync

import (
	"encoding/json"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// The topics, from the engine to outbound and back.
const (
	PushTopic        = "sync-push"
	ProbeTopic       = "sync-probe"
	FetchTopic       = "sync-fetch"
	ResultTopic      = "sync-result"
	ProbeResultTopic = "sync-probe-result"
	FetchResultTopic = "sync-fetch-result"
	PushType         = "sync.push.v1"
	ProbeType        = "sync.probe.v1"
	ResultType       = "sync.result.v1"
	ProbeResultType  = "sync.probe.result.v1"
	FetchType        = "sync.fetch.v1"
	FetchResultType  = "sync.fetch.result.v1"
	LocalRepository  = "/var/lib/andaru-sync/repo"
	// Inbox is where outbound leaves a fetch's bundle, InboxBundle, for the engine, which treats it as hostile.
	Inbox       = "/var/lib/andaru-sync/in"
	InboxBundle = "restore.bundle"
	// PullBundle is where a pull's bundle goes, beside a restore's, so a pull never overwrites it.
	PullBundle = "pull.bundle"
	// BundleRef is the ref a fetch's bundle holds its verified head under.
	BundleRef = "refs/andaru/fetched"
	// BundleMax bounds a fetch's bundle: the repository's whole history, which Git stores as small deltas.
	BundleMax = 256 << 20
	// DocumentMax bounds one document of a folder as the repository holds it: config's syncReadLimit, eight times
	// the parent backup spec's document limit, as indenting and encrypting secret values grow a document, and a
	// password hash sealed for each of 10,000 accounts takes about 27 MB.
	DocumentMax = 32 << 20
	// DocumentsMax bounds a node's documents together, the shared folder's and its own: four times the archive's
	// expanded limit (backup.MaxExpandedSize), as indenting and encrypting grow its documents, and the 16 MiB more
	// that DocumentMax allows user-credentials.json for its sealed password hashes.
	DocumentsMax     = 4*(17<<20) + 16<<20
	StatePushed      = "pushed"
	StateUnreachable = "unreachable"
	StateRejected    = "rejected"
)

// Remote is the repository and what reaching it takes: the remote's URL, its pinned ed25519 host key as an
// authorized_keys line (empty before it is pinned), and the deploy key, an OpenSSH private key.
type Remote struct {
	Repository string `json:"repository"`
	HostKey    string `json:"hostKey,omitempty"`
	DeployKey  Key    `json:"deployKey"`
}

// Key is the deploy key. A job carries its value on the bus; anywhere else it prints, logs and formats as ***.
type Key struct{ secret.SecretValue }

func (k Key) MarshalJSON() ([]byte, error) { return json.Marshal(string(k.SecretValue)) }

func (k *Key) UnmarshalJSON(raw []byte) error {
	var s string
	err := json.Unmarshal(raw, &s)
	k.SecretValue = secret.SecretValue(s)
	return err
}

// Push asks outbound to fetch Commit from the local repository and push it, fast-forward only. ID names the ask; the
// engine keeps it while the commit and the remote stay the same.
type Push struct {
	Remote
	ID     string `json:"id"`
	Commit string `json:"commit"`
}

// Result is a push's outcome: StatePushed, StateUnreachable or StateRejected, with the error of the last two. ID
// echoes the Push's, so the engine drops a result of an ask it replaced.
type Result struct {
	ID     string     `json:"id"`
	Commit string     `json:"commit"`
	State  string     `json:"state"`
	Error  *msg.Error `json:"error,omitempty"`
	// Behind marks a rejected push the remote refused as not a fast-forward: it holds commits this node lacks. Any
	// other rejected push was refused by a rule or hook.
	Behind bool `json:"behind,omitempty"`
}

// Probe asks outbound for the remote's host key and, once it is pinned, whether the repository is empty.
type Probe struct {
	Remote
	ID string `json:"id"`
}

// ProbeResult is a probe's answer: the host key the remote offered, and Empty (no main branch) once a pinned key
// let outbound list the repository; Error when it could not.
type ProbeResult struct {
	ID      string     `json:"id"`
	HostKey string     `json:"hostKey,omitempty"`
	Empty   *bool      `json:"empty,omitempty"`
	Error   *msg.Error `json:"error,omitempty"`
}

// Fetch asks outbound to fetch the remote's main branch for a restore, or with Join for a node joining it, verify its
// head for Node against AllowedSigners (allowed_signers lines, as ParseSigner writes them), and write a bundle of it
// to the inbox. A pull
// (Root set) verifies the head as Pulled does and writes its bundle to PullBundle instead: since..head with Since,
// the head's whole history without.
type Fetch struct {
	Remote
	ID             string   `json:"id"`
	Node           string   `json:"node"`
	AllowedSigners []string `json:"allowedSigners"`
	// Root is the local branch's root commit, which a pulled head's history must hold.
	Root string `json:"root,omitempty"`
	// Since is the commit a pull verifies from, the last the node took: the head must descend from it.
	Since string `json:"since,omitempty"`
	// Head is the head an administrator confirmed: a remote that moved on from it is refused.
	Head string `json:"head,omitempty"`
	// Join verifies the head for a node joining the repository: Verify's join mode.
	Join bool `json:"join,omitempty"`
}

// FetchResult is a fetch's answer: the verified head, its signer's principal and its committer date (RFC 3339), with
// the bundle in the inbox; Error when there is none. A pull's head equal to its Since has no bundle; a pull's head
// refused by its verification (an error of this package's) is the remote's head, with no bundle either. A restore's
// or a join's fetch adds the head's subject and the saved version its trailer names, so the administrator sees what
// the head is, not only who signed it.
type FetchResult struct {
	ID        string     `json:"id"`
	Head      string     `json:"head,omitempty"`
	Principal string     `json:"principal,omitempty"`
	Date      string     `json:"date,omitempty"`
	Subject   string     `json:"subject,omitempty"`
	Version   string     `json:"version,omitempty"`
	Error     *msg.Error `json:"error,omitempty"`
}

// Trailer names the saved version a node's commit holds, ending its message.
const Trailer = "Andaru-Saved-Version"

// SubjectMax bounds the subject a fetch's answer carries, in bytes.
const SubjectMax = 200

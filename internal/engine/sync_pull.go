package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

// Message keys of a pull.
const (
	syncPullFailed         msg.Key = "sync.pullFailed"
	syncHistoryNotDiverged msg.Key = "api.sync.historyNotDiverged"
	syncHistoryUnrelated   msg.Key = "api.sync.historyUnrelated"
	syncDisabled           msg.Key = "api.sync.disabled"
	noticeSyncPullSubject  msg.Key = "notify.sync.pullRefused.subject"
	noticeSyncPullDetail   msg.Key = "notify.sync.pullRefused.detail"
	syncRefusedNotice              = "sync/refused"
	outboundSyncFetchEmpty msg.Key = "outbound.sync.fetchEmpty"
	syncPulledRef                  = "refs/andaru/pulled"
	syncHeldRef                    = "refs/andaru/held"
	syncPullAllowedSigners         = "pull_allowed_signers"
	syncPullEvery                  = 5 * time.Minute
)

// syncCommitID is a commit's full hash, SHA-1 or SHA-256.
var syncCommitID = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

var (
	errSyncDisabled           = errors.New("settings sync is disabled")
	errSyncHistoryNotDiverged = errors.New("no diverged head to confirm")
	errSyncHistoryUnrelated   = errors.New("the head belongs to another history")
)

// syncHead is a head a pull did not take: held (verified, waiting) or refused (with its reason).
type syncHead struct {
	Head      string `json:"head"`
	Principal string `json:"principal,omitempty"`
	Date      string `json:"date,omitempty"`
	// Confirmed says an administrator confirmed this head over a diverged history, or one it descends from: pulls
	// verify from it, not from Accepted.
	Confirmed bool `json:"confirmed,omitempty"`
	// History is up to syncHistoryShown of the warnings of a confirmed head's earlier commits (gitsync.History).
	History []*msg.Error `json:"history,omitempty"`
	Reason  *msg.Error   `json:"reason,omitempty"`
	At      time.Time    `json:"at"`
	// Kind is a held head's: import, or conflict while the branch holds commits the remote does not.
	Kind string `json:"kind,omitempty"`
	// Reservation is the Accept saving a held head (sync_import.go).
	Reservation *syncReservation `json:"reservation,omitempty"`
}

// syncPullState is the last pull this engine asked for, and its outcome once its result came.
type syncPullState struct {
	ID      string     `json:"id"`
	Pending bool       `json:"pending"`
	At      time.Time  `json:"at"`
	Head    string     `json:"head,omitempty"`
	Error   *msg.Error `json:"error,omitempty"`
	since   string     // the commit the head is verified from, "" for a first fetch or a confirmation
	root    string     // the local branch's root commit
	confirm string     // the diverged head an administrator confirmed
}

// blocked says a refusal stops the periodic pull: a diverged or unrelated head waits for an administrator.
func (st syncSettings) blocked() bool {
	return st.Refused != nil && st.Refused.Reason != nil && (st.Refused.Reason.Key == gitsync.Diverged || st.Refused.Reason.Key == gitsync.Unrelated)
}

// pullSince is the commit pulls verify from: a confirmed held head, else Accepted.
func (st syncSettings) pullSince() string {
	if st.Held != nil && st.Held.Confirmed {
		return st.Held.Head
	}
	return st.Accepted
}

// adoptLastPush gives a node from before Accepted its last push's commit, when that push landed on this branch;
// without one, its next pull is a first fetch. c.mu is held.
func (c *syncCoordinator) adoptLastPush(ctx context.Context, st *syncSettings) {
	if st.Accepted != "" || st.LastPush == nil || st.LastPush.State != gitsync.StatePushed || !c.ancestor(ctx, st.LastPush.Commit, "refs/heads/main") {
		return
	}
	st.Accepted = st.LastPush.Commit
	if err := c.save(*st); err != nil {
		c.log.Warn("record the last push as accepted", "error", err)
	}
}

// pullDue says the run loop asks for a pull: on request, else every syncPullEvery unless a refusal blocks it.
func (c *syncCoordinator) pullDue(st syncSettings) (bool, time.Duration) {
	if c.pull != nil && c.pull.Pending && c.pull.confirm != "" && time.Since(c.pull.At) < syncPullEvery {
		return false, syncPullEvery // a confirmation's fetch is answered first: another pull would drop its answer
	}
	if c.pullNow {
		return true, 0
	}
	if st.blocked() {
		return false, syncIdle
	}
	next := time.Until(c.pulledAt.Add(syncPullEvery))
	return c.pulledAt.IsZero() || next <= 0, max(next, time.Second)
}

// askPull asks outbound to fetch the remote's head and verify it for this node: from st.pullSince(), or with confirm,
// the diverged head an administrator confirmed, in full. c.mu is held.
func (c *syncCoordinator) askPull(ctx context.Context, st syncSettings, head, confirm string) error {
	c.pullNow, c.pulledAt = false, time.Now()
	roots, err := c.git(ctx, "", "rev-list", "--max-parents=0", head)
	if err != nil {
		return err
	}
	since := st.pullSince()
	if confirm != "" {
		since = ""
	}
	remote, err := c.remote(st)
	if err != nil {
		return err
	}
	p := &syncPullState{ID: uuid.NewString(), Pending: true, At: time.Now().UTC(), since: since, root: strings.Fields(roots)[0], confirm: confirm}
	if err = c.ask(gitsync.FetchTopic, gitsync.FetchType, gitsync.Fetch{Remote: remote, ID: p.ID, Node: st.NodeName, AllowedSigners: st.AllowedSigners,
		Root: p.root, Since: since, Head: confirm}); err != nil {
		return err
	}
	c.pull = p
	return nil
}

// requestPull asks for a pull at the next run: Sync now, a changed list of allowed signers.
func (c *syncCoordinator) requestPull() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	switch {
	case err != nil:
		return err
	case !st.Enabled:
		return errSyncDisabled
	}
	c.pullNow = true
	c.nudge()
	return nil
}

// confirmHistory asks for the full fetch of head, the diverged head the last pull refused, which an administrator
// confirmed: its result is verified as a first fetch and held, or taken when its tree is this node's.
func (c *syncCoordinator) confirmHistory(ctx context.Context, head string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	local, err := c.head(ctx)
	switch {
	case err != nil:
		return err
	case !st.Enabled || local == "":
		return errSyncDisabled
	case st.Refused == nil || st.Refused.Head != head || st.Refused.Reason == nil:
		return errSyncHistoryNotDiverged
	case st.Refused.Reason.Key == gitsync.Unrelated:
		return errSyncHistoryUnrelated // its secrets are encrypted to another identity
	case st.Refused.Reason.Key != gitsync.Diverged:
		return errSyncHistoryNotDiverged
	}
	return c.askPull(ctx, st, local, head)
}

// pullResult settles the answer to the last pull: a refusal is recorded, a head equal to the one verified from
// clears what a pull left, and any other is fetched from its bundle, verified again here, and taken or held.
func (c *syncCoordinator) pullResult(ctx context.Context, r gitsync.FetchResult) {
	p := c.pull
	done := *p
	done.Pending, done.At, done.Head, done.Error = false, time.Now().UTC(), r.Head, r.Error
	c.pull = &done
	st, err := c.load()
	if err == nil && st.Enabled {
		err = c.settle(ctx, &st, p, r)
	}
	if err != nil && ctx.Err() == nil {
		c.pull.Error = msg.Keep(syncPullFailed, err)
		c.log.Warn("settings repository pull not settled", "head", r.Head, "error", err)
	}
	if c.pullNow {
		c.nudge() // a Sync now that waited for a confirmation's answer
	}
}

func (c *syncCoordinator) settle(ctx context.Context, st *syncSettings, p *syncPullState, r gitsync.FetchResult) error {
	if st.reserved() {
		// An Accept is saving the held head: the next pull after it finishes takes a newer one.
		c.log.Info("settings repository pull left for after the accepted import", "head", r.Head)
		return nil
	}
	if p.confirm == "" && p.since != st.pullSince() {
		// A push result or a pull moved the commit pulls verify from since this one was asked for: ask again.
		c.pullNow = true
		c.nudge()
		return nil
	}
	switch refusal, refused := gitsync.Refused(r.Error); {
	case refused && refusal.Key == gitsync.Diverged && p.since != st.Accepted:
		// Diverged from a confirmed held head, such as a remote put back on Accepted: pull again from Accepted, which
		// takes nothing new, clears the hold, or refuses against what the node took.
		st.Held, c.pullNow = nil, true
		c.nudge()
		if err := c.save(*st); err != nil { // not savePull: a push rejected as behind waits for that pull
			return err
		}
		c.tellPull(*st)
		return nil
	case p.confirm != "" && r.Error == nil && r.Head != p.confirm:
		return msg.New(syncFetchChanged) // not the head the administrator confirmed
	case refused && syncCommitID.MatchString(r.Head):
		return c.refuse(st, r.Head, r.Error)
	case r.Error != nil:
		if r.Error.Key != outboundSyncFetchEmpty {
			c.log.Warn("settings repository not pulled", "error", r.Error)
		}
		return nil // an empty repository holds nothing to take; the pushes fill it
	case !syncCommitID.MatchString(r.Head):
		return errors.New("the pull's result names no commit")
	case r.Head == p.since:
		// The remote is at the commit pulls verify from: nothing to take, and nothing refused or held after it.
		if st.Held != nil && !st.Held.Confirmed {
			st.Held = nil
		}
		st.Refused = nil
		return c.savePull(*st)
	}
	if err := c.fetchBundle(ctx, gitsync.PullBundle, syncPulledRef); err != nil {
		return err
	}
	if got, err := c.git(ctx, "", "rev-parse", "-q", "--verify", syncPulledRef+"^{commit}"); err != nil || strings.TrimSpace(got) != r.Head {
		return msg.New(syncFetchChanged)
	}
	signers := filepath.Join(c.dir, syncPullAllowedSigners)
	if err := os.WriteFile(signers, []byte(strings.Join(st.AllowedSigners, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(signers)
	// The root engine trusts outbound's verification no more than the repository: it checks the head again.
	v, err := gitsync.Pulled(c.gitFunc(ctx), p.root, p.since, r.Head, st.NodeName, signers)
	if refusal, ok := gitsync.Refused(err); ok {
		return c.refuse(st, r.Head, refusal)
	}
	if err != nil {
		return err
	}
	held := &syncHead{Head: r.Head, Principal: v.Principal, Date: v.Date, At: time.Now().UTC(),
		Confirmed: p.confirm != "" || (st.Held != nil && st.Held.Confirmed && p.since == st.Held.Head)}
	local, err := c.head(ctx)
	if err != nil {
		return err
	}
	switch {
	case p.confirm != "":
		// Checked as a first fetch: the head strictly, the commits below it as warnings.
		history, err := gitsync.History(c.gitFunc(ctx), local, r.Head, signers)
		if err != nil {
			return err
		}
		held.History = history[:min(len(history), syncHistoryShown)]
	case p.since == "":
		// A node without Accepted: every commit after the newest one of its own the head holds is checked strictly,
		// so a head it takes never brings an unchecked commit in.
		out, err := c.git(ctx, "", "merge-base", local, r.Head)
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) != r.Head {
			_, err = gitsync.Range(c.gitFunc(ctx), strings.TrimSpace(out), r.Head, st.NodeName, signers)
			if refusal, ok := gitsync.Refused(err); ok {
				return c.refuse(st, r.Head, refusal)
			} else if err != nil {
				return err
			}
		}
	}
	return c.reconcile(ctx, st, local, held)
}

// reconcile takes a verified head, h.Head, against the local branch at local, under the write order: it first
// acknowledges the local commits the head holds (a push whose result was lost), then takes a head whose tree is
// local's, then a head that changes only other nodes' folders over no unpushed commits, and holds any other.
func (c *syncCoordinator) reconcile(ctx context.Context, st *syncSettings, local string, h *syncHead) error {
	if out, err := c.git(ctx, "", "merge-base", local, h.Head); err == nil {
		// The newest local commit the head holds: the local history is linear, so it is the merge base.
		if base := strings.TrimSpace(out); base != st.Accepted && (st.Accepted == "" || c.ancestor(ctx, st.Accepted, base)) {
			st.Accepted = base
		}
	}
	if h.Head == st.Accepted {
		st.Held, st.Refused = nil, nil
		return c.savePull(*st)
	}
	same, err := c.sameTree(ctx, local, h.Head)
	if err != nil {
		return err
	}
	take, others := same, false
	if !take && !h.Confirmed && st.Accepted != "" && c.ancestor(ctx, st.Accepted, h.Head) {
		if others, err = c.othersOnly(ctx, st.Accepted, h.Head, st.NodeName); err != nil {
			return err
		}
		take = others && local == st.Accepted
	}
	if others && !take {
		// Unpushed commits over another node's folder change: rebuilt on the head, they are pushed as they were.
		rebuilt, err := c.replay(ctx, *st, local, h.Head)
		if err == nil {
			err = c.moveBranch(ctx, local, rebuilt)
		}
		if err != nil {
			if _, e := c.git(ctx, "", "read-tree", local); e != nil {
				c.log.Warn("restore the index after a failed replay", "error", e)
			}
			return err
		}
		st.Accepted, st.Held, st.Refused = h.Head, nil, nil
		return c.savePull(*st)
	}
	if take {
		// Processed does not change, so the branch moves first, then Accepted.
		if err = c.moveBranch(ctx, local, h.Head); err != nil {
			return err
		}
		st.Accepted, st.Held, st.Refused = h.Head, nil, nil
		return c.savePull(*st)
	}
	if _, err = c.git(ctx, "", "update-ref", syncHeldRef, h.Head); err != nil {
		return err
	}
	h.Kind = kindOf(*st, local)
	st.Held, st.Refused = h, nil
	return c.savePull(*st)
}

// refuse records head as refused for reason, nothing taken; a held head stays.
func (c *syncCoordinator) refuse(st *syncSettings, head string, reason *msg.Error) error {
	st.Refused = &syncHead{Head: head, Reason: reason, At: time.Now().UTC()}
	return c.savePull(*st)
}

// savePull saves st and raises or clears the notifications of a held and a refused head. With neither, a push the
// remote rejected for commits this node lacked is forgotten: the pull settled them, so the push is asked for again.
func (c *syncCoordinator) savePull(st syncSettings) error {
	if st.Held == nil && st.Refused == nil && st.LastPush != nil && st.LastPush.State == gitsync.StateRejected && st.LastPush.Behind {
		c.forgetPush(&st)
	}
	if err := c.save(st); err != nil {
		return err
	}
	c.tellPull(st)
	return nil
}

// tellPull raises the notification of a held head and of a refused one, with its reason, or clears them, unless
// this run already cleared them.
func (c *syncCoordinator) tellPull(st syncSettings) {
	c.tellHeld(st.Held)
	h := st.Refused
	if was, ok := c.told[syncRefusedNotice]; ok && !was && h == nil {
		return
	}
	n := notify.Raise{Key: syncRefusedNotice}
	if h != nil {
		n.Severity, n.Link, n.Requires = notify.Warning, syncPage, string(authz.BackupsCreate)
		n.Subject, n.Detail = msg.New(noticeSyncPullSubject).With(map[string]any{"commit": h.Head[:12]}), msg.New(noticeSyncPullDetail)
		n.Lines = []*msg.Error{notify.Clip(h.Reason)}
	}
	c.notify(n, h != nil)
}

// finishConfirmed finishes a confirmed head's move a restart interrupted: the branch is on the refused head, which
// only a move of the engine's own put it on, but Accepted was not written. c.mu is held.
func (c *syncCoordinator) finishConfirmed(st *syncSettings, head string) {
	if st.Refused == nil || head != st.Refused.Head || st.Refused.Reason == nil || st.Refused.Reason.Key != gitsync.Diverged {
		return // only a confirmed diverged head is ever moved to while refused
	}
	st.Accepted, st.Held, st.Refused = head, nil, nil
	if err := c.savePull(*st); err != nil {
		c.log.Warn("record the confirmed head as accepted", "error", err)
	}
}

// forgetPull drops a held and a refused head, and the pull asked for: they were of another repository or node.
func (c *syncCoordinator) forgetPull(st *syncSettings) {
	st.Held, st.Refused = nil, nil
	c.pull, c.pullNow = nil, false
	c.tellPull(*st)
}

// moveBranch moves the local branch from from to to, and the index with it: the next commit starts from to's tree.
func (c *syncCoordinator) moveBranch(ctx context.Context, from, to string) error {
	if _, err := c.git(ctx, "", "update-ref", "refs/heads/main", to, from); err != nil {
		return err
	}
	_, err := c.git(ctx, "", "read-tree", to)
	return err
}

// ancestor says a is b or an ancestor of it.
func (c *syncCoordinator) ancestor(ctx context.Context, a, b string) bool {
	_, err := c.git(ctx, "", "merge-base", "--is-ancestor", a, b)
	return err == nil
}

// sameTree says commits a and b hold the same tree.
func (c *syncCoordinator) sameTree(ctx context.Context, a, b string) (bool, error) {
	out, err := c.git(ctx, "", "rev-parse", a+"^{tree}", b+"^{tree}")
	if err != nil {
		return false, err
	}
	trees := strings.Fields(out)
	return len(trees) == 2 && trees[0] == trees[1], nil
}

// othersOnly says from..to changes only other nodes' folders: neither the shared folder nor node's.
func (c *syncCoordinator) othersOnly(ctx context.Context, from, to, node string) (bool, error) {
	out, err := c.git(ctx, "", "diff", "--name-only", "-z", "--no-renames", from, to)
	if err != nil {
		return false, err
	}
	for _, p := range strings.Split(out, "\x00") {
		if strings.HasPrefix(p, "shared/") || strings.HasPrefix(p, "nodes/"+node+"/") {
			return false, nil
		}
	}
	return true, nil
}

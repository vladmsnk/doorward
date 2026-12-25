// Package rules keeps the rule set in force: it rebuilds it from the
// journal's verified patch records, accepts signed patches and stores
// proposals (spec/patch.md).
package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Proposal struct {
	Digest   string
	Created  time.Time
	Payload  []byte
	Proposer string
	Status   string
	Problems []string
}

const (
	StatusPending  = "pending"
	StatusRefused  = "refused"
	StatusAccepted = "accepted"
)

// Proposals stores proposals; they are not evidence and may change status.
type Proposals interface {
	Save(ctx context.Context, p Proposal) error
	Get(ctx context.Context, digest string) (Proposal, error)
	List(ctx context.Context) ([]Proposal, error)
	SetStatus(ctx context.Context, digest, status string) error
}

type Config struct {
	Trust       []record.TrustKey
	Servers     []string
	ProposalTTL time.Duration
	// RequireVerified: an issuer is configured; evidence must be verified.
	RequireVerified bool
	// Decisions is where past decisions are read, which may take long. Nil
	// means where the patches are.
	Decisions *journal.Journal
}

type Rules struct {
	j     *journal.Journal
	cat   *catalog.Catalog
	props Proposals
	now   func() time.Time
	cfg   Config

	mu        sync.Mutex
	state     atomic.Pointer[policy.State]
	keys      map[string]patch.Key
	trust     []record.TrustKey
	haveTrust bool
	accepted  map[string]string
	revoked   map[string]bool
	lastSeq   int64
	servers   map[string]bool
	failed    atomic.Pointer[error]
	// asked is when a refresh under way began, 0 when none is.
	asked atomic.Int64

	// tellMu keeps the announcements in the order of the patches.
	tellMu  sync.Mutex
	changed func([]policy.Change)
	untold  []policy.Change
}

var ErrJournal = errors.New("rules: a patch record does not verify")

// Load rebuilds the rule set from the journal and records the configured
// trust keys when they changed.
func Load(ctx context.Context, j *journal.Journal, cat *catalog.Catalog, props Proposals, cfg Config, now func() time.Time) (*Rules, error) {
	r := &Rules{j: j, cat: cat, props: props, now: now, cfg: cfg,
		keys: map[string]patch.Key{}, accepted: map[string]string{}, revoked: map[string]bool{}, servers: map[string]bool{}}
	if cfg.Decisions == nil {
		r.cfg.Decisions = j
	}
	for _, s := range cfg.Servers {
		r.servers[s] = true
	}
	r.state.Store(policy.Genesis())
	keys, err := patch.KeysOf(cfg.Trust)
	if err != nil {
		return nil, err
	}
	r.keys = keys
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	if !r.haveTrust || !sameTrust(r.trust, cfg.Trust) {
		if err := j.Append(ctx, &record.Trust{Keys: append([]record.TrustKey{}, cfg.Trust...)}); err != nil {
			return nil, err
		}
		if err := r.refresh(ctx); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func sameTrust(a, b []record.TrustKey) bool {
	x, _ := json.Marshal(append([]record.TrustKey{}, a...))
	y, _ := json.Marshal(append([]record.TrustKey{}, b...))
	return string(x) == string(y)
}

// OnChange sets what is told about every accepted patch from now on, in
// order; patches read at once are told at once. fn runs before Submit or
// Refresh returns but with no lock of the rule set held: a patch may stop
// the very call that submits it.
func (r *Rules) OnChange(fn func([]policy.Change)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.changed, r.untold = fn, nil
}

func (r *Rules) tell() {
	r.tellMu.Lock()
	defer r.tellMu.Unlock()
	r.mu.Lock()
	changes, fn := r.untold, r.changed
	r.untold = nil
	r.mu.Unlock()
	if fn != nil && len(changes) > 0 {
		fn(changes)
	}
}

func (r *Rules) Current() *policy.State { return r.state.Load() }

// Refresh reads patch and trust records another instance appended. Until
// a refresh succeeds again, Err returns its error.
func (r *Rules) Refresh(ctx context.Context) error {
	defer r.tell()
	r.asked.CompareAndSwap(0, r.now().UnixNano())
	defer r.asked.Store(0)
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.refresh(ctx)
	if err != nil {
		r.failed.Store(&err)
	} else {
		r.failed.Store(nil)
	}
	return err
}

// Err is the error of the last failed refresh: the rule set in force may
// be missing patches, so enforce mode refuses calls (F-13).
func (r *Rules) Err() error {
	if p := r.failed.Load(); p != nil {
		return *p
	}
	if at := r.asked.Load(); at != 0 && r.now().Sub(time.Unix(0, at)) > tooSlow {
		return ErrSlow
	}
	return nil
}

// tooSlow is when a refresh that has not ended counts as failed (F-13).
const tooSlow = 3 * time.Second

var ErrSlow = errors.New("rules: the rule set refresh takes too long")

func (r *Rules) refresh(ctx context.Context) error {
	return r.j.Scan(ctx, r.lastSeq, []string{record.KindTrust, record.KindPatch}, func(line []byte) error {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		if h.Kind == record.KindTrust {
			// A trust record documents the keys an instance was configured
			// with; it grants nothing. Patches are verified with the keys of
			// this instance's configuration only (T-6).
			var t record.Trust
			if err := record.DecodeAs(line, &t); err != nil {
				return err
			}
			r.trust, r.haveTrust = t.Keys, true
		} else {
			var pr record.Patch
			if err := record.DecodeAs(line, &pr); err != nil {
				return err
			}
			if err := r.replayRecord(ctx, pr); errors.Is(err, errUnread) {
				return err
			} else if err != nil {
				return fmt.Errorf("%w: record %d: %w", ErrJournal, h.Seq, err)
			}
		}
		r.lastSeq = h.Seq
		return nil
	})
}

func (r *Rules) replayRecord(ctx context.Context, pr record.Patch) error {
	payload, kid, err := patch.Open(pr.JWS, r.keys)
	if err != nil {
		return fmt.Errorf("%w: signed by %q, not a configured key", err, pr.KID)
	}
	p, err := patch.Parse(payload)
	if err != nil {
		return err
	}
	at, err := time.Parse(record.TimeLayout, pr.TS)
	if err != nil {
		return errors.New("ts is not a record time")
	}
	found, err := evidence(ctx, r.j, p, r.keys[kid].Role)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnread, err)
	}
	before := func(seq int64) (record.Decision, bool) {
		d, ok := found[seq]
		return d, ok && seq < pr.Seq
	}
	if codes := patch.Recheck(p, r.keys[kid], pr.Seq, at, before); len(codes) > 0 {
		return fmt.Errorf("key %s may not have signed it: %s", kid, strings.Join(codes, ", "))
	}
	s := r.Current()
	if patch.Digest(payload) != pr.Digest || kid != pr.KID || p.Class != pr.Class || s.Version != pr.RulesBefore {
		return errors.New("fields differ from the signed patch")
	}
	next := patch.Apply(s, p, pr.Digest)
	if next.Version != pr.RulesAfter {
		return errors.New("rules_after is not the recomputed version")
	}
	r.accept(p, pr.Digest, next, at)
	return nil
}

func (r *Rules) accept(p patch.Patch, digest string, next *policy.State, at time.Time) {
	r.accepted[digest] = p.Class
	if p.Class == patch.Revoke {
		r.revoked[p.Revoke] = true
	}
	r.state.Store(next)
	r.untold = append(r.untold, policy.Change{State: next, Patch: digest, At: at})
}

// Tier gives an operation's tier under a rule set.
func (r *Rules) Tier(s *policy.State, server, op string) string {
	tier, _ := domcat.TierOf(r.cat.Tool(server, op), s.Confirmation(server, op))
	return tier
}

func (r *Rules) context(found map[int64]record.Decision) patch.Context {
	return patch.Context{
		State: r.Current(), Accepted: maps.Clone(r.accepted), Revoked: maps.Clone(r.revoked), Servers: r.servers,
		Evidence: func(seq int64) (record.Decision, bool) { d, ok := found[seq]; return d, ok },
		Tier:     r.Tier, ProposalTTL: r.cfg.ProposalTTL, Now: r.now(), RequireVerified: r.cfg.RequireVerified,
	}
}

var errUnread = errors.New("rules: the evidence of a patch could not be read")

// evidence reads the decisions a patch names, once each, if the role of
// its key needs them.
func evidence(ctx context.Context, j *journal.Journal, p patch.Patch, role string) (map[int64]record.Decision, error) {
	found := map[int64]record.Decision{}
	if role != patch.RoleGuardian {
		return found, nil
	}
	asked := map[int64]bool{}
	for _, seq := range p.Evidence {
		if asked[seq] {
			continue
		}
		asked[seq] = true
		line, err := j.Get(ctx, seq)
		if errors.Is(err, journal.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var d record.Decision
		if record.DecodeAs(line, &d) == nil {
			found[seq] = d
		}
	}
	return found, nil
}

// evidenceOf reads the evidence of a patch that is still to be checked.
// Records do not change, so this needs no lock, and a withdrawal does not
// wait for it.
func (r *Rules) evidenceOf(ctx context.Context, jws string) (map[int64]record.Decision, error) {
	payload, kid, err := patch.Open(jws, r.keys)
	if err != nil {
		return nil, nil //nolint:nilerr // submit says why it is refused
	}
	p, err := patch.Parse(payload)
	if err != nil || len(p.Evidence) > patch.MaxEvidence {
		return nil, nil //nolint:nilerr // as above
	}
	return evidence(ctx, r.cfg.Decisions, p, r.keys[kid].Role)
}

type Result struct {
	Status   string   `json:"status"`
	Digest   string   `json:"digest,omitempty"`
	Problems []string `json:"problems,omitempty"`
	Seq      int64    `json:"seq,omitempty"`
}

func refused(digest string, codes ...string) Result {
	return Result{Status: StatusRefused, Digest: digest, Problems: codes}
}

var openCodes = map[error]string{patch.ErrSignature: patch.CodeBadSignature, patch.ErrUnknownKey: patch.CodeUnknownKey, patch.ErrNotCanonical: patch.CodeNotCanonical}

// Submit checks a signed patch and, when it passes, records and applies it.
func (r *Rules) Submit(ctx context.Context, jws string) (Result, error) {
	// No refresh can begin while this holds the lock.
	ctx, cancel := context.WithTimeout(ctx, submitTime)
	defer cancel()
	found, err := r.evidenceOf(ctx, jws)
	if err != nil {
		return Result{}, err
	}
	res, err := r.accepting(ctx, jws, found)
	// The proposal waits: requests run on until this was told (W-3).
	r.tell()
	if err == nil && res.Status == StatusAccepted && r.props != nil {
		if _, err := r.props.Get(ctx, res.Digest); err == nil {
			_ = r.props.SetStatus(ctx, res.Digest, StatusAccepted)
		}
	}
	return res, err
}

func (r *Rules) accepting(ctx context.Context, jws string, found map[int64]record.Decision) (Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for attempt := 0; ; attempt++ {
		if err := r.refresh(ctx); err != nil {
			return Result{}, err
		}
		res, err := r.submit(ctx, jws, found)
		if !errors.Is(err, journal.ErrConflict) || attempt == submitAttempts-1 {
			return res, err
		}
		if err := backoff(ctx, attempt); err != nil {
			return Result{}, err
		}
	}
}

const (
	submitAttempts = 8
	submitTime     = 10 * time.Second
)

// backoff waits a random time up to 10 ms doubled per attempt, so that
// instances racing to append a patch do not retry in step.
func backoff(ctx context.Context, attempt int) error {
	wait := time.Duration(rand.Int64N(int64(10*time.Millisecond) << attempt)) //nolint:gosec // jitter, not a secret
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// submit appends the patch record only if no patch or trust record was
// appended since the last refresh, so rules_before is the version in
// force for every instance (R-6).
func (r *Rules) submit(ctx context.Context, jws string, found map[int64]record.Decision) (Result, error) {
	payload, kid, err := patch.Open(jws, r.keys)
	if err != nil {
		for e, code := range openCodes {
			if errors.Is(err, e) {
				return refused("", code), nil
			}
		}
		return refused("", patch.CodeBadSignature), nil
	}
	digest := patch.Digest(payload)
	p, err := patch.Parse(payload)
	if err != nil {
		return refused(digest, parseCode(err)), nil
	}
	if _, ok := r.accepted[digest]; ok {
		return refused(digest, CodeAlreadyAccepted), nil
	}
	key := r.keys[kid]
	if codes := patch.Check(p, digest, &key, r.context(found)); len(codes) > 0 {
		return refused(digest, codes...), nil
	}
	before := r.Current()
	next := patch.Apply(before, p, digest)
	rec := &record.Patch{Digest: digest, JWS: jws, KID: kid, Class: p.Class, RulesBefore: before.Version, RulesAfter: next.Version}
	if err := r.j.AppendUnless(ctx, []string{record.KindPatch, record.KindTrust}, r.lastSeq, rec); err != nil {
		return Result{}, err
	}
	at, _ := time.Parse(record.TimeLayout, rec.TS)
	r.accept(p, digest, next, at)
	r.lastSeq = rec.Seq
	return Result{Status: StatusAccepted, Digest: digest, Seq: rec.Seq}, nil
}

// CodeAlreadyAccepted refuses a patch that was accepted before.
const CodeAlreadyAccepted = "already_accepted"

func parseCode(err error) string {
	if errors.Is(err, patch.ErrEmpty) {
		return patch.CodeEmpty
	}
	return patch.CodeMalformed
}

// Propose checks an unsigned patch as a guardian's and stores it for a
// person to sign.
func (r *Rules) Propose(ctx context.Context, payload []byte, proposer string) (Result, error) {
	canon, err := canonical.Transform(payload)
	if err != nil {
		return refused("", patch.CodeMalformed), nil
	}
	digest := patch.Digest(canon)
	p, err := patch.Parse(canon)
	if err != nil {
		return refused(digest, parseCode(err)), nil
	}
	var found map[int64]record.Decision
	if len(p.Evidence) <= patch.MaxEvidence {
		limited, cancel := context.WithTimeout(ctx, submitTime)
		defer cancel()
		if found, err = evidence(limited, r.cfg.Decisions, p, patch.RoleGuardian); err != nil {
			return Result{}, err
		}
	}
	r.mu.Lock()
	codes := patch.Check(p, digest, nil, r.context(found))
	if _, ok := r.accepted[digest]; ok {
		codes = append(codes, CodeAlreadyAccepted)
	}
	r.mu.Unlock()
	status := StatusPending
	if len(codes) > 0 {
		status = StatusRefused
	}
	prop := Proposal{Digest: digest, Created: r.now(), Payload: canon, Proposer: proposer, Status: status, Problems: codes}
	if r.props == nil {
		return Result{}, errors.New("rules: no proposal store")
	}
	if err := r.props.Save(ctx, prop); err != nil {
		return Result{}, err
	}
	return Result{Status: status, Digest: digest, Problems: codes}, nil
}

// Replay shows what a candidate patch would change over the decisions
// recorded since a time.
func (r *Rules) Replay(ctx context.Context, payload []byte, since time.Time) ([]patch.Change, error) {
	p, err := patch.Parse(payload)
	if err != nil {
		return nil, err
	}
	before := r.Current()
	after := patch.Apply(before, p, patch.Digest(payload))
	var recs []record.Decision
	err = r.cfg.Decisions.Scan(ctx, 0, []string{record.KindDecision}, func(line []byte) error {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		if d.TS >= record.Time(since) {
			recs = append(recs, d)
		}
		return nil
	})
	return patch.Replay(before, after, recs, r.Tier), err
}

// Active lists the rules in force at now, newest first.
func (r *Rules) Active() []policy.Active {
	now := r.now()
	out := slices.DeleteFunc(slices.Clone(r.Current().Rules), func(a policy.Active) bool {
		return !a.Expires.IsZero() && !now.Before(a.Expires)
	})
	slices.Reverse(out)
	return out
}

// Keys returns the trust keys in force.
func (r *Rules) Keys() []record.TrustKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.trust)
}

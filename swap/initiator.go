// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

const (
	// DefaultPeriod is how long an initiator leaves its own lock to the responder
	// after its claim closed the swap, when no period is set.
	DefaultPeriod = 30 * 24 * time.Hour
	// MinPeriod is the shortest period an initiator runs under.
	MinPeriod = 24 * time.Hour
)

// InitiatorMachine runs swaps in the first role: it draws the secret, funds lock I
// first and claims lock R, which shows the secret. A maker that answers a
// request is an initiator.
//
// One rule is above the others. The secret is handed to a claim for the first
// time only when every check passes on readings of that pass: both nodes
// answer, lock R passes its audit with the depth and the inclusion left before
// its height, and lock I stands unspent at its depth as the one output of its
// script. A claim with a secret a chain already showed goes whenever it may be
// valid, and so does a refund, until a claim of lock R is signed (mayRefund).
type InitiatorMachine struct {
	Party
	// Period is how long after the swap closed complete the party sends no
	// refund of lock I, so that a responder that was away can still claim it.
	// Zero is DefaultPeriod; less than MinPeriod is refused.
	Period time.Duration
}

func (m *InitiatorMachine) check() error {
	if m.Period != 0 && m.Period < MinPeriod {
		return fmt.Errorf("%w: a period of %v, want %v or more", ErrSettings, m.Period, MinPeriod)
	}
	return m.Party.check()
}

// Take answers a request for an offer of the party's own with the terms of a
// swap. It plans the two lock heights from both tips (lockpair.Plan) for the
// end of the taker's wait, draws the secret and the key of the other chain,
// and returns the terms only once the store holds the record: the hash leaves
// the process after its secret is on disk. The store refuses a second swap of
// an offer that has one open (ErrHeld).
func (m *InitiatorMachine) Take(ctx context.Context, o Offer, req Request) (Terms, error) {
	at := m.now()
	if err := errors.Join(m.check(), CheckRequest(o, req, at)); err != nil {
		return Terms{}, err
	}
	tipI, errI := m.I.Tip(ctx, o.Gives)
	tipR, errR := m.R.Tip(ctx, o.Wants)
	offer, errID := o.ID()
	if err := errors.Join(errI, errR, errID); err != nil {
		return Terms{}, err
	}
	t := Terms{Version: Version, Initiator: Lock{Side: o.Gives, ClaimKeyHash: req.ClaimKeyHash},
		Responder: Lock{Side: o.Wants, RefundKeyHash: req.RefundKeyHash}}
	li, lr := m.pair(t.Initiator, t.Responder, tipI, tipR, at)
	wait := time.Duration(req.AnswerBy-at.Unix())*time.Second + lockpair.Hold(li.Chain, lr.Chain)
	var err error
	if t.Initiator.LockHeight, t.Responder.LockHeight, err = lockpair.Plan(li, lr, at.Add(wait)); err != nil {
		return Terms{}, err
	}
	secret, raw := otherchain.NewSecret(), make([]byte, 32)
	key, err := otherchain.NewKey(raw)
	for err != nil { // all but a few of 2^128 draws are a key
		_, _ = rand.Read(raw)
		key, err = otherchain.NewKey(raw)
	}
	// The party's key on Soqucoin is its leg's; on the other chain it is this one.
	other, soq := key.KeyHash(), []byte(nil)
	if t.Hash = sha256.Sum256(secret[:]); o.Gives.Chain == lockpair.Soqucoin {
		soq, err = m.I.KeyHash(ctx)
		t.Initiator.RefundKeyHash, t.Responder.ClaimKeyHash = soq, other[:]
	} else {
		soq, err = m.R.KeyHash(ctx)
		t.Initiator.RefundKeyHash, t.Responder.ClaimKeyHash = other[:], soq
	}
	id, errID := t.ID()
	if err := errors.Join(err, errID); err != nil {
		return Terms{}, err
	}
	r := &Record{ID: id, OfferID: offer, Role: Initiator, Terms: t, TipI: tipI, TipR: tipR, Secret: &secret, Key: raw}
	if err := m.Store.Create(r); err != nil {
		return Terms{}, err
	}
	return t, nil
}

// Withdraw gives a swap up and closes it clean, once: a swap closed clean is
// given up already, and one closed any other way is refused. The store refuses
// it once the record holds the intent to fund.
func (m *InitiatorMachine) Withdraw(id ID) error {
	r, err := m.own(id)
	if err != nil {
		return err
	}
	if c := r.last(0, EntryClosed); c != nil && c.Outcome == OutcomeClean {
		return nil
	} else if c != nil {
		return fmt.Errorf("%w %s: closed %s, and not to be given up", ErrRecord, id, c.Outcome)
	}
	return m.add(r, "", Entry{Kind: EntryWithdrawn}, Entry{Kind: EntryClosed, Outcome: OutcomeClean})
}

// own reads an initiator's record, for a machine whose settings pass check.
func (m *InitiatorMachine) own(id ID) (*Record, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	r, err := m.Store.Get(id)
	if err == nil && r.Role != Initiator {
		return nil, fmt.Errorf("%w %s: not an initiator's", ErrRecord, id)
	}
	return r, err
}

// mayRefund is the one place that decides a refund of lock I. None before its
// height. After a swap that closed complete, none before the period has also
// passed, by the party's clock, since the entry that closed it. In every other
// swap, closed lost or refunded or not closed, none once the record holds a
// signed claim of lock R, until another's spend took lock R at its depth
// (gone): a signed claim can still confirm. The store holds a claim before a
// leg sends it, so an intent alone holds no refund.
func (m *InitiatorMachine) mayRefund(r *Record, tipI Tip, closed *Entry, gone bool) bool {
	period := cmp.Or(m.Period, DefaultPeriod)
	if tipI.Height < r.Terms.Initiator.LockHeight {
		return false
	}
	if closed != nil && closed.Outcome == OutcomeComplete {
		return m.now().Unix() >= closed.Time+int64(period/time.Second)
	}
	return gone || r.last(LockR, EntryClaim) == nil
}

// Step makes one pass over a swap. It reads the record and the chains, signs
// at most one transaction, writes the record before that transaction is sent,
// and returns the state. Bytes the record holds may go to a node again on the
// pass. An error means the pass ended early: nothing is inferred from it, and
// the next pass reads everything again (after ErrMoved too).
func (m *InitiatorMachine) Step(ctx context.Context, id ID) (State, error) {
	r, err := m.own(id)
	if err != nil {
		return "", err
	}
	// A swap closed clean funded nothing. Any other closed swap is read again: an
	// output of lock I that stands, or stands again, is taken back once mayRefund
	// allows it.
	closed := r.last(0, EntryClosed)
	if closed != nil && closed.Outcome == OutcomeClean {
		return State("closed-" + closed.Outcome), nil
	}
	// The depths and inclusions are held to lockpair's floors for the record's chains.
	at := m.now()
	li, lr := m.pair(r.Terms.Initiator, r.Terms.Responder, r.TipI, r.TipR, at)
	if err := lockpair.Room(li, lr, at); errors.Is(err, lockpair.ErrPair) {
		return "", fmt.Errorf("%w: %v", ErrSettings, err)
	}
	tipI, err := m.I.Tip(ctx, r.Terms.Initiator.Side)
	if err != nil {
		return m.press(ctx, r, closed, err)
	}
	// The party's own lock is found by its script: on Dogecoin a funding can
	// confirm under another identifier than the one signed.
	ci, funded := Contract{Terms: r.Terms, Lock: LockI, Key: r.Key}, r.last(LockI, EntryFunded)
	own, err := m.I.Find(ctx, ci, r.TipI.Height-m.I.Depth)
	if err != nil && !errors.Is(err, ErrNoLock) {
		return m.press(ctx, r, closed, err)
	}
	if len(own) == 0 || funded == nil {
		// A closed swap funds nothing, nor does a pass that could not read lock R.
		if state, err := m.press(ctx, r, closed, nil); state != "" || err != nil {
			return state, err
		}
		return m.fund(ctx, r, ci, funded, len(own) > 0, tipI, at)
	}
	// Two outputs of lock I open with one secret: none is shown, and each is taken
	// back in turn, the next once a refund (after a swap closed, any spend) took
	// the one before at its depth.
	attention := len(own) > 1
	sI, unspentI, err := m.I.spend(ctx, ci, own[0])
	var passed Spent // the first spend with the secret among the outputs the pass leaves behind
	for ; err == nil && len(own) > 1 && !unspentI && (sI.Branch == BranchRefund || closed != nil) && m.I.deep(tipI, sI.Height); own = own[1:] {
		if passed.Secret == nil {
			passed = sI
		}
		sI, unspentI, err = m.I.spend(ctx, ci, own[1])
	}
	// The secret such a spend showed is public: the record holds it before the
	// pass reads or answers anything more.
	if passed.Secret != nil && closed == nil && !r.public() {
		if err := m.add(r, "", Entry{Kind: EntrySecretSeen, Lock: LockI, TxID: passed.TxID}); err != nil {
			return "", err
		}
	}
	if err != nil {
		return m.press(ctx, r, closed, err)
	}
	// A spend of lock I by the claim branch is the responder's claim, and one by
	// the refund branch the party's own, whether or not it carries the secret.
	// open: no block spends lock I and no claim of it waits.
	takenI := !unspentI && sI.Branch == BranchClaim
	open := unspentI || (!takenI && sI.Height == 0)
	refund := func(state State) (State, error) {
		// The refund before is the one the record holds of this output: its bytes
		// name the output a leg spends again, and are none of another's.
		last, raw := r.refundOf(own[0]), ""
		if last != nil && last.Height >= tipI.Height {
			return state, nil // once a block an output
		} else if last != nil {
			raw = last.Raw
		}
		return state, m.I.Refund(ctx, ci, own[0], raw, func(txid string, _ uint32, rawHex string) error {
			return m.add(r, "", Entry{Kind: EntryRefund, Lock: LockI, TxID: txid, Spends: own[0].TxID, Index: own[0].Index, Height: tipI.Height, Raw: rawHex})
		})
	}
	if closed != nil {
		// A signed claim holds the refund after a closing entry as before one:
		// lock R is read, and no answer of its node is no refund.
		state, gone := State("closed-"+closed.Outcome), false
		if open && closed.Outcome != OutcomeComplete && r.last(LockR, EntryClaim) != nil {
			gone, err = m.goneR(ctx, r)
		}
		if open && m.mayRefund(r, tipI, closed, gone) {
			return refund(state)
		}
		return state, err
	}

	// A secret any output of lock I shows is public, whichever output the pass is on.
	shownI := sI
	for _, other := range own[1:] {
		if s, _, err := m.I.spend(ctx, ci, other); err == nil && s.Secret != nil && shownI.Secret == nil {
			shownI = s
		}
	}
	cr := Contract{Terms: r.Terms, Lock: LockR, Key: r.Key}
	if err := pinnedR(r); err != nil {
		return "", err
	}
	tipR, errR := m.R.Tip(ctx, r.Terms.Responder.Side)
	lockR, errR := m.lockR(ctx, r, cr, errR)
	var sR Spent
	unspentR := false
	if lockR != nil && errR == nil {
		sR, unspentR, errR = m.R.spend(ctx, cr, *lockR)
	}
	spentR := errR == nil && lockR != nil && !unspentR
	// A spend of lock R by the claim branch is the party's claim: no other key
	// claims it. A refund is the responder's, and can carry a public secret.
	claimedR := spentR && sR.Branch == BranchClaim
	gone := spentR && !claimedR && m.R.deep(tipR, sR.Height) // another's spend took lock R
	closing := Entry{Kind: EntryClosed}
	switch {
	case claimedR && m.R.deep(tipR, sR.Height):
		closing.Outcome, closing.Height, closing.Block = OutcomeComplete, sR.Height, sR.Block
	case !open && !takenI && m.I.deep(tipI, sI.Height):
		closing.Outcome, closing.Height, closing.Block = OutcomeRefunded, sI.Height, sI.Block
	case takenI && m.I.deep(tipI, sI.Height) && errR == nil && (lockR == nil || gone):
		closing.Outcome, closing.Height, closing.Block = OutcomeLost, sI.Height, sI.Block
	}
	if closing.Outcome != "" {
		if err := m.add(r, "", closing); err != nil {
			return "", err
		}
		return State("closed-" + closing.Outcome), nil
	}
	// A secret a chain showed stays public when its spend leaves the node: the
	// record holds that spend from the pass that read it. A spend of either
	// branch shows it.
	public := r.public()
	if seen := (Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: sR.TxID}); !public && (shownI.Secret != nil || (spentR && sR.Secret != nil)) {
		if shownI.Secret != nil {
			seen.Lock, seen.TxID = LockI, shownI.TxID
		}
		if err := m.add(r, "", seen); err != nil {
			return "", err
		}
		public = true
	}
	if claimedR {
		return m.raise(ctx, r, cr, *lockR, tipR, sR)
	}
	if lockR != nil && errR == nil && (unspentR || sR.Height == 0) {
		switch {
		case public: // the record holds the secret as shown: no margin applies
			return StateClaiming, m.claim(ctx, r, cr, *lockR, tipR, true)
		case !attention && unspentI && unspentR && m.I.deep(tipI, own[0].Height) && m.R.deep(tipR, lockR.Height) &&
			r.last(LockI, EntryRefund) == nil && m.stands(ctx, r, cr, *lockR) &&
			m.I.Audit(ctx, ci, own[0], 1) == nil && m.R.Audit(ctx, cr, *lockR, m.R.Depth+m.R.Inclusion) == nil:
			// The first show: both nodes answered, both locks are unspent, lock I
			// is the one output of its script at its depth with no refund of it
			// signed, and lock R passes with its depth and inclusion left. A
			// refusal shows nothing.
			return StateClaiming, m.claim(ctx, r, cr, *lockR, tipR, false)
		}
	}
	if open && m.mayRefund(r, tipI, nil, gone) {
		return refund(StateRefunding)
	}
	switch {
	case attention || (open && tipI.Height >= r.Terms.Initiator.LockHeight):
		return StateAttention, errR // also a refund that waits on a signed claim's lock R
	case !unspentI && !takenI:
		return StateRefunding, errR
	case public || r.last(LockR, EntryClaimIntent) != nil:
		return StateClaiming, errR
	}
	return StateLocked, errR
}

// raise raises the fee of the party's claim that waits, once a block of chain
// R. On Bitcoin a raise is a new claim.
func (m *InitiatorMachine) raise(ctx context.Context, r *Record, cr Contract, lockR Found, tipR Tip, sR Spent) (State, error) {
	newest, held := r.last(LockR, EntryClaim, EntryRaise), r.claimOf(LockR, sR.TxID)
	if sR.Height > 0 || len(held) == 0 || newest.Height >= tipR.Height {
		return StateClaimed, nil
	}
	// Recorded, and perhaps never sent: the claim the node holds and its raises
	// go, in order, before a raise names the last of them.
	for _, e := range held {
		if err := m.R.Send(ctx, e.Raw+r.Claims[e.TxID]); err != nil {
			return StateClaimed, err
		}
	}
	return StateClaimed, m.R.Raise(ctx, cr, lockR, held[len(held)-1].TxID, func(txid string, _ uint32, raw string) error {
		if e := (Entry{Kind: EntryClaim, Lock: LockR, TxID: txid, Height: tipR.Height}); r.Terms.Responder.Chain == lockpair.Bitcoin {
			return m.add(r, raw, e)
		}
		return m.add(r, "", Entry{Kind: EntryRaise, Lock: LockR, TxID: txid, Spends: r.raiseOf(LockR, held), Height: tipR.Height, Raw: raw})
	})
}

// pinnedR refuses, with ErrRecord, a record whose intent names another output
// of lock R than the one noted last. The intent pins one output for the whole
// swap: a claim is signed for it, and lock R is read at the output noted last,
// so nothing is decided on a record where the two differ. A record holds no
// intent before a note of the output it names.
func pinnedR(r *Record) error {
	noted, intent := r.last(LockR, EntryLockSeen), r.last(LockR, EntryClaimIntent)
	if intent != nil && (intent.TxID != noted.TxID || intent.Index != noted.Index) {
		return fmt.Errorf("%w %s: the intent names another output of lock R than the one noted last", ErrRecord, r.ID)
	}
	return nil
}

// lockR returns lock R: the one output the record noted, else the first the
// chain holds, and nil when it holds none. errR is what the tip's reading gave.
func (m *InitiatorMachine) lockR(ctx context.Context, r *Record, cr Contract, errR error) (*Found, error) {
	if noted := r.last(LockR, EntryLockSeen); noted != nil {
		return &Found{TxID: noted.TxID, Index: noted.Index, Value: noted.Value, Height: noted.Height, Block: noted.Block, Raw: noted.Raw}, errR
	} else if errR != nil {
		return nil, errR
	}
	found, err := m.R.Find(ctx, cr, r.TipR.Height-m.R.Depth)
	if errors.Is(err, ErrNoLock) || (err == nil && len(found) == 0) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return &found[0], nil
}

// stands holds a lock R the record noted on an earlier pass to the chain as
// it is now: an output of its script in the block and at the height noted.
// The first show counts the depth from that height.
func (m *InitiatorMachine) stands(ctx context.Context, r *Record, cr Contract, at Found) bool {
	if r.last(LockR, EntryLockSeen) == nil {
		return true // found on this pass
	}
	found, err := m.R.Find(ctx, cr, r.TipR.Height-m.R.Depth)
	return err == nil && slices.Contains(found, at)
}

// goneR reads lock R for a closed swap: another's spend took it at its depth,
// so the signed claim of it can no longer confirm. The spend of an output the
// claim does not name says nothing of the claim (pinnedR).
func (m *InitiatorMachine) goneR(ctx context.Context, r *Record) (bool, error) {
	if err := pinnedR(r); err != nil {
		return false, err
	}
	cr := Contract{Terms: r.Terms, Lock: LockR, Key: r.Key}
	tipR, err := m.R.Tip(ctx, r.Terms.Responder.Side)
	lockR, err := m.lockR(ctx, r, cr, err)
	if lockR == nil || err != nil {
		return false, err
	}
	sR, unspentR, err := m.R.spend(ctx, cr, *lockR)
	return err == nil && !unspentR && sR.Branch == BranchRefund && m.R.deep(tipR, sR.Height), err
}

// press is the pass of a machine that cannot see lock I: its node gave errI, or
// holds no output of the script. A closed swap answers its closed state. A
// secret the record holds as public rests on nothing of chain I, so the claim
// of lock R is closed, raised or sent on node R's readings alone, its lock
// noted and its intent written first where the record holds none. Step asks
// node I before it calls press, so that claim stands behind those calls: by
// the contract of Leg a call that gets no answer ends in the leg's own time
// with an error, early enough to leave the pass time for the claim. A signed
// claim the record does not hold as public is public once node R shows it.
// The state is empty when none applies. A record pinnedR refuses is refused
// here as in Step.
func (m *InitiatorMachine) press(ctx context.Context, r *Record, closed *Entry, errI error) (State, error) {
	if closed != nil {
		return State("closed-" + closed.Outcome), errI
	}
	if err := pinnedR(r); err != nil {
		return "", errors.Join(errI, err)
	}
	if !r.public() && r.last(LockR, EntryClaim) == nil {
		return "", errI
	}
	cr := Contract{Terms: r.Terms, Lock: LockR, Key: r.Key}
	tipR, err := m.R.Tip(ctx, r.Terms.Responder.Side)
	found, err := m.lockR(ctx, r, cr, err)
	if found == nil {
		return "", errors.Join(errI, err)
	}
	lockR, state, unspentR := *found, StateClaiming, false
	var sR Spent
	if err == nil {
		sR, unspentR, err = m.R.spend(ctx, cr, lockR)
	}
	if err == nil && !unspentR && sR.Secret != nil && !r.public() {
		err = m.add(r, "", Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: sR.TxID})
	}
	if err == nil && !r.public() {
		return "", errI // signed, and no node shows it: nothing goes without the checks of the first show
	}
	switch {
	case err != nil || (!unspentR && sR.Branch == BranchRefund && sR.Height > 0): // no reading, or another's spend in a block
	case !unspentR && sR.Branch == BranchClaim && m.R.deep(tipR, sR.Height):
		state, err = ClosedComplete, m.add(r, "", Entry{Kind: EntryClosed, Outcome: OutcomeComplete, Height: sR.Height, Block: sR.Block})
	case !unspentR && sR.Branch == BranchClaim:
		state, err = m.raise(ctx, r, cr, lockR, tipR, sR)
	default:
		err = m.claim(ctx, r, cr, lockR, tipR, true)
	}
	return state, errors.Join(errI, err)
}

// fund takes lock I from the terms into a block. It is the one place that
// decides a funding, the first time or again: none for a record that holds
// the secret as shown or a signed claim of lock R, whatever node R answers.
// The responder may hold the secret then, and a lock I that stood again would
// be theirs to take. A funding is signed once. A lock the chain already holds
// means nothing is signed and nothing is sent, since two outputs of one script
// open with one secret; recorded bytes go again only while the node holds no
// such output, its mempool counted. Before either send the pair of lock
// heights is held to lockpair.Room and lockpair.Check at the live tips, as the
// responder will hold it. tipI is the tip Step read before it searched for
// the lock: the leg is handed it, and signs only if its node still stands
// there once it has read what waits.
func (m *InitiatorMachine) fund(ctx context.Context, r *Record, c Contract, funded *Entry, found bool, tipI Tip, at time.Time) (State, error) {
	if r.public() || r.last(LockR, EntryClaim) != nil {
		return StateAttention, nil
	}
	if found {
		return StateAttention, nil // a lock of the script, and no funding in the record
	}
	if funded != nil {
		if held, err := m.I.Holds(ctx, funded.TxID, funded.Index); err != nil || held {
			return StateFunding, err
		}
	}
	tipR, err := m.R.Tip(ctx, r.Terms.Responder.Side)
	if err != nil {
		return "", err
	}
	li, lr := m.pair(r.Terms.Initiator, r.Terms.Responder, tipI, tipR, at)
	if err := errors.Join(lockpair.Room(li, lr, m.now()), lockpair.Check(li, lr, m.now())); err != nil {
		if funded != nil {
			return StateFunding, nil // signed, and too late to send again: it waits
		}
		if err := m.add(r, "", Entry{Kind: EntryClosed, Outcome: OutcomeClean}); err != nil {
			return "", err
		}
		return ClosedClean, nil
	}
	if funded != nil {
		return StateFunding, m.I.Send(ctx, funded.Raw)
	}
	if r.last(LockI, EntryFundIntent) == nil {
		if err := m.add(r, "", Entry{Kind: EntryFundIntent, Lock: LockI}); err != nil {
			return "", err
		}
	}
	return StateFunding, m.I.Fund(ctx, c, nil, tipI, func(txid string, index uint32, raw string) error {
		return m.add(r, "", Entry{Kind: EntryFunded, Lock: LockI, TxID: txid, Index: index, Raw: raw})
	})
}

// claim notes lock R and the intent to claim it, then claims. It is the one
// place the secret leaves the record. public says that the record holds the
// secret as shown already; otherwise the caller's pass made every check of the first
// show. A claim is signed once under an identifier, so one the record holds
// is sent again as recorded, under the same condition as the first. Once a
// send of the claim answered anything but ErrUnsent, an error too, a node may
// hold the claim and the secret counts as public: the record says so (sent),
// and every later pass claims with no margin, whatever that node still holds.
func (m *InitiatorMachine) claim(ctx context.Context, r *Record, c Contract, at Found, tipR Tip, public bool) error {
	if r.last(LockR, EntryLockSeen) == nil {
		seen := Entry{Kind: EntryLockSeen, Lock: LockR, TxID: at.TxID, Index: at.Index, Value: at.Value, Height: at.Height, Block: at.Block, Raw: at.Raw}
		if err := m.add(r, "", seen); err != nil {
			return err
		}
	}
	if r.last(LockR, EntryClaimIntent) == nil { // one that exists names at: Step holds it
		if err := m.add(r, "", Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: at.TxID, Index: at.Index}); err != nil {
			return err
		}
	}
	note := func(txid string, _ uint32, raw string) error {
		return m.add(r, raw, Entry{Kind: EntryClaim, Lock: LockR, TxID: txid, Height: tipR.Height})
	}
	sent := func(err error) error {
		if e := r.last(LockR, EntryClaim); !public && e != nil && !errors.Is(err, ErrUnsent) {
			return errors.Join(err, m.add(r, "", Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: e.TxID}))
		}
		return err
	}
	if signed := r.last(LockR, EntryClaim); signed != nil {
		// Another is signed only for a public secret, and at most once a block.
		if err := m.R.Send(ctx, r.Claims[signed.TxID]); err == nil || !public || signed.Height >= tipR.Height {
			return sent(err)
		}
	}
	if public {
		return m.R.ClaimPublic(ctx, c, at, *r.Secret, note)
	}
	return sent(m.R.Claim(ctx, c, at, *r.Secret, m.R.Inclusion, note))
}

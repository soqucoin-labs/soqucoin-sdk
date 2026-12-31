// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// ResponderMachine runs swaps in the second role: it funds lock R once lock I
// stands, reads the secret from the initiator's claim of lock R, and claims
// lock I with it. A taker that answers an offer is a responder.
//
// One rule is above the others. The party's coin is sent, the first time or
// again, only on a pass whose readings show lock I as the first output of its
// script, at the party's depth and passed by its leg's audit, with the pair of
// lock heights holding at the live tips, and only for a record that holds no
// secret and no refund (fund). The secret is public from the moment the party
// reads it: its claim of lock I keeps no margin and waits for nothing of chain
// R (take).
type ResponderMachine struct {
	Party
}

// Accept takes the terms an initiator answered a request with, and stores the
// swap. key is the private key of the chain that is not Soqucoin, 32 bytes,
// whose hash the request carried. It refuses terms that are not the offer's
// and the request's (CheckTerms), terms that name another key on Soqucoin than
// the leg's, a depth or an inclusion below lockpair's floor for its chain
// (ErrSettings), and a pair of lock heights that does not hold at the tips of
// the party's own nodes. The store refuses a key that is not the terms', a
// hash it has held, and a second swap of an offer that has one open (ErrHeld).
func (m *ResponderMachine) Accept(ctx context.Context, o Offer, req Request, t Terms, key []byte) (ID, error) {
	if err := errors.Join(m.check(), CheckTerms(o, req, t)); err != nil {
		return ID{}, err
	}
	tipI, errI := m.I.Tip(ctx, t.Initiator.Side)
	tipR, errR := m.R.Tip(ctx, t.Responder.Side)
	// On Soqucoin the party claims lock I or takes lock R back with its leg's key.
	soq, named := m.R, t.Responder.RefundKeyHash
	if t.Initiator.Chain == lockpair.Soqucoin {
		soq, named = m.I, t.Initiator.ClaimKeyHash
	}
	held, errKey := soq.KeyHash(ctx)
	offer, errOffer := o.ID()
	id, errID := t.ID()
	if err := errors.Join(errI, errR, errKey, errOffer, errID); err != nil {
		return ID{}, err
	}
	if !bytes.Equal(held, named) {
		return ID{}, refuse("the terms name a key on Soqucoin that is not the party's")
	}
	if err := m.floors(t, tipI, tipR); err != nil {
		return ID{}, err
	}
	if _, err := m.holds(t, tipI, tipR); err != nil {
		return ID{}, err
	}
	r := &Record{ID: id, OfferID: offer, Role: Responder, Terms: t, TipI: tipI, TipR: tipR, Key: key}
	if err := m.Store.Create(r); err != nil {
		return ID{}, err
	}
	return id, nil
}

// Withdraw gives a swap up and closes it clean, once: a swap closed clean is
// given up already, and one closed any other way is refused. The store refuses
// it once the record holds the intent to fund.
func (m *ResponderMachine) Withdraw(id ID) error {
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

// own reads a responder's record, for a machine whose settings pass check.
func (m *ResponderMachine) own(id ID) (*Record, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	r, err := m.Store.Get(id)
	if err == nil && r.Role != Responder {
		return nil, fmt.Errorf("%w %s: not a responder's", ErrRecord, id)
	}
	return r, err
}

// floors holds the party's depths and inclusions to lockpair's floors for the
// chains of the terms: a machine with a figure below one runs no swap.
func (m *ResponderMachine) floors(t Terms, tipI, tipR Tip) error {
	at := m.now()
	li, lr := m.pair(t.Initiator, t.Responder, tipI, tipR, at)
	if err := lockpair.Room(li, lr, at); errors.Is(err, lockpair.ErrPair) {
		return fmt.Errorf("%w: %v", ErrSettings, err)
	}
	return nil
}

// holds passes a pair of lock heights the party may send its coin under, at
// the tips of a pass: lockpair.Check, and twice the depth and the inclusion
// left before lock R's height, the second term of lockpair.Room. The funding
// gets into a block and gains its depth, and the initiator's first show asks
// the depth and the inclusion again: with less left no claim of it lands
// before the refund. It returns lock I as read, for the leg that funds.
func (m *ResponderMachine) holds(t Terms, tipI, tipR Tip) (lockpair.Lock, error) {
	at := m.now()
	li, lr := m.pair(t.Initiator, t.Responder, tipI, tipR, at)
	if left, want := t.Responder.LockHeight-tipR.Height, 2*(m.R.Depth+m.R.Inclusion); left < want {
		return li, fmt.Errorf("%w: %d blocks before lock R's height, want %d or more", lockpair.ErrPair, left, want)
	}
	return li, lockpair.Check(li, lr, at)
}

// Step makes one pass over a swap. It reads the record and the chains, signs
// at most one transaction, writes the record before that transaction is sent,
// and returns the state. Bytes the record holds may go to a node again on the
// pass. An error means the pass ended early: nothing is inferred from it, and
// the next pass reads everything again (after ErrMoved too).
func (m *ResponderMachine) Step(ctx context.Context, id ID) (State, error) {
	r, err := m.own(id)
	if err != nil {
		return "", err
	}
	// A swap closed clean funded nothing, and one closed complete holds the
	// initiator's coin: neither reads a node. A swap closed lost or refunded is
	// read again, and an output of lock R that stands is taken back.
	closed := r.last(0, EntryClosed)
	if closed != nil && (closed.Outcome == OutcomeClean || closed.Outcome == OutcomeComplete) {
		return State("closed-" + closed.Outcome), nil
	}
	if err := m.floors(r.Terms, r.TipI, r.TipR); err != nil {
		return "", err
	}
	ci, cr := Contract{Terms: r.Terms, Lock: LockI, Key: r.Key}, Contract{Terms: r.Terms, Lock: LockR, Key: r.Key}
	funded := r.last(LockR, EntryFunded)
	// With the secret the party takes lock I before it asks node R anything: a
	// node R that gives no answer holds no claim back. A pass that could not
	// read chain I sends no refund: its claim may confirm.
	known := r.Secret != nil && funded != nil && closed == nil
	if known {
		if state, err := m.take(ctx, r, ci); state != "" || err != nil {
			return state, err
		}
	}
	// Chain R. The party's own lock is found by its script, and every output of
	// it is read: the secret is taken from a spend of either branch that shows
	// it. lockR is the first output no spend took at the depth, and settled the
	// last spend that did.
	tipR, errR := m.R.Tip(ctx, r.Terms.Responder.Side)
	var own []Found
	if errR == nil {
		if own, errR = m.R.Find(ctx, cr, r.TipR.Height-m.R.Depth); errors.Is(errR, ErrNoLock) {
			errR = nil
		}
	}
	var lockR *Found
	var sR, settled Spent
	unspentR := false
	for i := 0; errR == nil && i < len(own); i++ {
		s, unspent, err := m.R.spend(ctx, cr, own[i])
		if errR = err; err != nil {
			break
		}
		if s.Secret != nil && r.Secret == nil && closed == nil {
			if err := m.learn(r, LockR, s); err != nil {
				return "", err
			}
		}
		if !unspent && m.R.deep(tipR, s.Height) {
			settled = s
		} else if lockR == nil {
			lockR, sR, unspentR = &own[i], s, unspent
		}
	}
	// A record put back as it stood before the secret was read holds none: the
	// party's own claim of lock I shows it again. An error from node I holds
	// nothing here, and the refund of lock R goes on node R's readings alone.
	// That refund stands behind this read. By the contract of Leg a read that
	// gets no answer ends in the leg's own time with an error, early enough to
	// leave the pass time for the refund; a leg that waited on node I until the
	// time of the pass was over would leave none.
	if n := r.last(LockI, EntryLockSeen); r.Secret == nil && funded != nil && closed == nil && n != nil {
		if s, _, err := m.I.spend(ctx, ci, n.found()); err == nil && s.Secret != nil {
			if err := m.learn(r, LockI, s); err != nil {
				return "", err
			}
		}
	}
	// A secret read on this pass takes lock I at once, whatever node R answered.
	if !known && r.Secret != nil && funded != nil && closed == nil {
		if state, err := m.take(ctx, r, ci); state != "" || err != nil {
			return state, errors.Join(err, errR)
		}
	}
	if errR != nil {
		return "", errR
	}
	state := StateLocked
	if closed != nil {
		state = State("closed-" + closed.Outcome)
	} else if r.Secret != nil {
		state = StateClaiming
	}
	if len(own) == 0 || funded == nil {
		if closed != nil {
			return state, nil // a closed swap funds nothing
		}
		return m.fund(ctx, r, ci, cr, funded, len(own) > 0, tipR)
	}
	if lockR == nil {
		// Every output of lock R is spent at the depth. With no secret shown the
		// party's refunds took them all.
		if closed != nil || r.Secret != nil {
			return state, nil
		}
		return m.close(r, OutcomeRefunded, settled)
	}
	// The refund of lock R, from its height: of an output that is unspent, or
	// whose refund waits in no block. None while the record holds a signed
	// claim of lock I, until another's spend took lock I at its depth (lost):
	// a signed claim can still confirm.
	open := unspentR || (sR.Branch == BranchRefund && sR.Height == 0)
	lost := closed != nil && closed.Outcome == OutcomeLost
	if !open || tipR.Height < r.Terms.Responder.LockHeight {
		if closed == nil && r.Secret == nil && !open {
			state = StateRefunding
		}
		return state, nil
	}
	if !lost && r.last(LockI, EntryClaim) != nil {
		return StateAttention, nil
	}
	if closed == nil {
		state = StateRefunding
	}
	last, raw := r.refundOf(*lockR), ""
	if last != nil && last.Height >= tipR.Height {
		return state, nil // once a block an output
	} else if last != nil {
		raw = last.Raw
	}
	return state, m.R.Refund(ctx, cr, *lockR, raw, func(txid string, _ uint32, rawHex string) error {
		return m.add(r, "", Entry{Kind: EntryRefund, Lock: LockR, TxID: txid, Spends: lockR.TxID, Index: lockR.Index, Height: tipR.Height, Raw: rawHex})
	})
}

// learn writes the secret a spend showed, with the entry that names the spend.
// Chain.spend held it to the terms' hash.
func (m *ResponderMachine) learn(r *Record, lock Which, s Spent) error {
	next := *r
	next.Secret = s.Secret
	if err := m.add(&next, "", Entry{Kind: EntrySecretSeen, Lock: lock, TxID: s.TxID}); err != nil {
		return err
	}
	*r = next
	return nil
}

// close writes the entry that closes a swap, with the block of its last
// spend, and answers the closed state only once the store holds it.
func (m *ResponderMachine) close(r *Record, outcome string, last Spent) (State, error) {
	if err := m.add(r, "", Entry{Kind: EntryClosed, Outcome: outcome, Height: last.Height, Block: last.Block}); err != nil {
		return "", err
	}
	return State("closed-" + outcome), nil
}

// see notes lock I as a pass found it, unless the note the record holds last
// names that output.
func (m *ResponderMachine) see(r *Record, at Found) error {
	if n := r.last(LockI, EntryLockSeen); n != nil && n.TxID == at.TxID && n.Index == at.Index {
		return nil
	}
	return m.add(r, "", Entry{Kind: EntryLockSeen, Lock: LockI, TxID: at.TxID, Index: at.Index, Value: at.Value, Height: at.Height, Block: at.Block, Raw: at.Raw})
}

// fund takes lock R from the terms into a block. It is the one place that
// decides a funding, the first time or again: none for a record that holds the
// secret or a refund, and none while the chain holds an output of the script,
// since two outputs open with one secret. A funding is signed once; recorded
// bytes go again only while the node holds no such output, its mempool
// counted. Before either send lock I and the pair of lock heights are read
// again on the pass. tipR is the tip Step read before it searched for lock R:
// the leg is handed it, and signs only if its node still stands there once it
// has read what waits.
func (m *ResponderMachine) fund(ctx context.Context, r *Record, ci, cr Contract, funded *Entry, found bool, tipR Tip) (State, error) {
	if found || r.Secret != nil || r.last(LockR, EntryRefund) != nil {
		return StateAttention, nil // also a lock of the script with no funding in the record
	}
	state := StateWatching
	if funded != nil {
		state = StateFunding
		if held, err := m.R.Holds(ctx, funded.TxID, funded.Index); err != nil || held {
			return state, err
		}
	}
	tipI, err := m.I.Tip(ctx, r.Terms.Initiator.Side)
	if err != nil {
		return "", err
	}
	// A pair that no longer holds closes a swap with nothing signed, and leaves
	// a signed funding unsent.
	li, err := m.holds(r.Terms, tipI, tipR)
	if err != nil && funded == nil {
		return m.close(r, OutcomeClean, Spent{})
	} else if err != nil {
		return state, nil
	}
	// Lock I is the first output of its script, at the party's depth, and passes
	// its leg's audit with the depth and the inclusion left before its height.
	// A refusal sends nothing.
	theirs, err := m.I.Find(ctx, ci, r.TipI.Height-m.I.Depth)
	if errors.Is(err, ErrNoLock) || (err == nil && len(theirs) == 0) {
		return state, nil
	} else if err != nil {
		return "", err
	}
	if !m.I.deep(tipI, theirs[0].Height) || m.I.Audit(ctx, ci, theirs[0], m.I.Depth+m.I.Inclusion) != nil {
		return state, nil
	}
	if err := m.see(r, theirs[0]); err != nil {
		return "", err
	}
	if funded != nil {
		return state, m.R.Send(ctx, funded.Raw)
	}
	if r.last(LockR, EntryFundIntent) == nil {
		if err := m.add(r, "", Entry{Kind: EntryFundIntent, Lock: LockR}); err != nil {
			return "", err
		}
	}
	return StateFunding, m.R.Fund(ctx, cr, &li, tipR, func(txid string, index uint32, raw string) error {
		return m.add(r, "", Entry{Kind: EntryFunded, Lock: LockR, TxID: txid, Index: index, Raw: raw})
	})
}

// found returns the output a note of a lock holds.
func (e *Entry) found() Found {
	return Found{TxID: e.TxID, Index: e.Index, Value: e.Value, Height: e.Height, Block: e.Block, Raw: e.Raw}
}

// pinned returns the output of lock I the record's intent names, as the record
// noted it, and nil for a record with no intent.
func pinned(r *Record) *Found {
	at := r.last(LockI, EntryClaimIntent)
	for i := len(r.Entries) - 1; at != nil && i >= 0; i-- {
		if e := &r.Entries[i]; e.Kind == EntryLockSeen && e.TxID == at.TxID && e.Index == at.Index {
			f := e.found()
			return &f
		}
	}
	return nil
}

// take is the claim of lock I with a secret the record holds, on node I's
// readings alone. Lock I is the output the intent names, and before an intent
// the first the chain holds on the pass. With no output on the chain and no
// claim signed the pass has nothing to claim. The swap closes complete once a spend
// by the claim branch took it at the depth, and lost once a refund did,
// whether or not it carries the secret: a claim of lock I is the party's,
// since no other key claims it. A claim that waits is raised once a block. While the output
// stands, or a refund of it waits in no block, the claim goes. The state is
// empty when the pass has nothing to do on chain I.
func (m *ResponderMachine) take(ctx context.Context, r *Record, ci Contract) (State, error) {
	tipI, err := m.I.Tip(ctx, r.Terms.Initiator.Side)
	if err != nil {
		return StateClaiming, err
	}
	// No output of lock I and no claim signed: nothing of chain I can land.
	lockI := pinned(r)
	found, err := m.I.Find(ctx, ci, r.TipI.Height-m.I.Depth)
	if err == nil && len(found) == 0 {
		err = ErrNoLock // a search that answers no output and no error
	}
	if errors.Is(err, ErrNoLock) && r.last(LockI, EntryClaim) == nil {
		return "", nil
	} else if lockI == nil && err != nil {
		return StateClaiming, err
	} else if lockI == nil {
		lockI = &found[0]
	}
	sI, unspentI, err := m.I.spend(ctx, ci, *lockI)
	switch {
	case err != nil:
		return StateClaiming, err
	case !unspentI && sI.Branch == BranchRefund && m.I.deep(tipI, sI.Height):
		return m.close(r, OutcomeLost, sI)
	case !unspentI && sI.Branch == BranchRefund && sI.Height > 0:
		return "", nil // another's spend in a block below the depth: it may leave again
	case !unspentI && sI.Branch == BranchClaim && m.I.deep(tipI, sI.Height):
		return m.close(r, OutcomeComplete, sI)
	case !unspentI && sI.Branch == BranchClaim:
		return m.raise(ctx, r, ci, *lockI, tipI, sI)
	}
	if err := m.see(r, *lockI); err != nil {
		return "", err
	}
	if r.last(LockI, EntryClaimIntent) == nil {
		if err := m.add(r, "", Entry{Kind: EntryClaimIntent, Lock: LockI, TxID: lockI.TxID, Index: lockI.Index}); err != nil {
			return "", err
		}
	}
	// A claim is signed once under an identifier, so one the record holds goes
	// again as recorded. Another is signed only when the node refuses those
	// bytes, and at most once a block of chain I.
	if signed := r.last(LockI, EntryClaim); signed != nil {
		if err := m.I.Send(ctx, r.Claims[signed.TxID]); err == nil || signed.Height >= tipI.Height {
			return StateClaiming, err
		}
	}
	return StateClaiming, m.I.ClaimPublic(ctx, ci, *lockI, *r.Secret, func(txid string, _ uint32, raw string) error {
		return m.add(r, raw, Entry{Kind: EntryClaim, Lock: LockI, TxID: txid, Height: tipI.Height})
	})
}

// raise raises the fee of the party's claim of lock I that waits, once a block
// of chain I: the claim the node holds, which is not always the newest the
// record holds. On Bitcoin a raise is a new claim.
func (m *ResponderMachine) raise(ctx context.Context, r *Record, ci Contract, lockI Found, tipI Tip, sI Spent) (State, error) {
	newest, held := r.last(LockI, EntryClaim, EntryRaise), r.claimOf(LockI, sI.TxID)
	if sI.Height > 0 || len(held) == 0 || newest.Height >= tipI.Height {
		return StateClaimed, nil
	}
	// Recorded, and perhaps never sent: the claim the node holds and its raises
	// go, in order, before a raise names the last of them.
	for _, e := range held {
		if err := m.I.Send(ctx, e.Raw+r.Claims[e.TxID]); err != nil {
			return StateClaimed, err
		}
	}
	return StateClaimed, m.I.Raise(ctx, ci, lockI, held[len(held)-1].TxID, func(txid string, _ uint32, raw string) error {
		if e := (Entry{Kind: EntryClaim, Lock: LockI, TxID: txid, Height: tipI.Height}); r.Terms.Initiator.Chain == lockpair.Bitcoin {
			return m.add(r, raw, e)
		}
		return m.add(r, "", Entry{Kind: EntryRaise, Lock: LockI, TxID: txid, Spends: r.raiseOf(LockI, held), Height: tipI.Height, Raw: raw})
	})
}

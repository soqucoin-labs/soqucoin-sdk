// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

var (
	// ErrNoLock is a leg's answer when no block holds an output of the lock's
	// script with the amount.
	ErrNoLock = errors.New("swap: no block holds an output of the lock with the amount")
	// ErrNoSpend is a leg's answer when its node, synchronised, holds the output
	// unspent and nothing in its mempool spends it.
	ErrNoSpend = errors.New("swap: the output is unspent and no spend of it waits")
	// ErrUnsent is a leg's answer when nothing of a signed transaction left the
	// process. Every other error of a send leaves open whether a node took it.
	ErrUnsent = errors.New("swap: nothing of the transaction left the process")
	// ErrLeg reports an answer of a leg that cannot be true of the swap.
	ErrLeg = errors.New("swap: a leg's answer is refused")
	// ErrSettings reports a machine no swap can run under.
	ErrSettings = errors.New("swap: the machine's settings are refused")
)

// State is where a swap stands after a pass. A machine derives it from the
// record and both chains each time, and never stores it.
type State string

const (
	StateWatching  State = "watching"  // a responder waits for lock I before it sends its coin
	StateFunding   State = "funding"   // the funding of the party's lock is in no block yet
	StateLocked    State = "locked"    // the party's lock is funded and it waits for the other side
	StateClaiming  State = "claiming"  // a claim is intended or signed, and no node holds it
	StateClaimed   State = "claimed"   // the party's claim waits, or is in a block below its depth
	StateRefunding State = "refunding" // the party takes its own lock back
	// StateAttention: an operator must choose. No secret is shown for the first time.
	StateAttention State = "attention"
	ClosedClean    State = "closed-" + OutcomeClean
	ClosedComplete State = "closed-" + OutcomeComplete
	ClosedRefunded State = "closed-" + OutcomeRefunded
	ClosedLost     State = "closed-" + OutcomeLost
)

// Contract names one lock of a swap to a leg: the terms, which of the two locks,
// and the party's private key on the chain that is not Soqucoin. It holds no
// secret of the swap, and prints as the lock's number alone.
type Contract struct {
	Terms Terms
	Lock  Which
	Key   []byte
}

// Format prints which lock under every verb, and nothing of the key.
func (c Contract) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "the contract of lock %d", c.Lock)
}

// Found is an output that pays a lock's script, as a block holds it. Raw is its
// funding transaction in lowercase hex.
type Found struct {
	TxID   string
	Index  uint32
	Value  int64
	Height int64
	Block  string
	Raw    string
}

// Branch names the branch of a lock's script that a spend took. The zero value
// names none.
type Branch int

const (
	// BranchClaim is the branch of the claimer's key, which opens with the secret.
	BranchClaim Branch = iota + 1
	// BranchRefund is the branch of the funder's key, from the lock height on.
	BranchRefund
)

// Spent is the spend of a lock's output. Height and Block name its block, and
// are zero and empty for a spend that waits in a mempool. Branch is the branch
// it took, by the key it names where the script reads one. Secret is the
// secret the spend shows, and nil for one that shows none. A claim shows it. A
// refund can carry it too, where no signature covers it, so the secret says
// that it is public and never which branch a spend took.
type Spent struct {
	TxID   string
	Height int64
	Block  string
	Branch Branch
	Secret *[32]byte
}

// Note receives a signed transaction before a leg sends it: its identifier, the
// index of the lock's output in a funding, and its bytes in lowercase hex. An
// error means the record does not hold it, and the leg sends nothing.
type Note func(txid string, index uint32, rawHex string) error

// Leg is one chain as a machine drives it. The legs of the SDK lie over packages
// htlc and otherchain, whose functions make every check of one contract; a leg
// adds none and skips none. Every error but ErrNoLock and ErrNoSpend says
// nothing about the chain: the machine reads nothing of the chain from one.
// After a note, an error of a method that sends says that the node may hold
// the transaction, unless it is ErrUnsent.
//
// A leg ends every call in its own time, with an error when its node has not
// answered by then, and early enough that the pass has time left to send its
// claim or its refund. The machines set no limit on a call, and a send to one
// node can stand behind a call to the other.
type Leg interface {
	// Tip reads the node's tip, the hash as 32 bytes in lowercase hex. It refuses
	// a node that is not of the side's chain and network, and one not synchronised.
	Tip(ctx context.Context, of Side) (Tip, error)
	// KeyHash returns the hash of the party's key on Soqucoin. A leg of another
	// chain is not asked: there the key is the record's.
	KeyHash(ctx context.Context) ([]byte, error)
	// Find reads the blocks from a height for the outputs that pay the lock's
	// script with the amount or more, in the order of the chain. The first is the
	// lock. With none the answer is ErrNoLock.
	Find(ctx context.Context, c Contract, from int64) ([]Found, error)
	// Holds reports whether the node holds the output unspent, its mempool counted.
	Holds(ctx context.Context, txid string, index uint32) (bool, error)
	// Audit passes an output that is unspent with no spend waiting, pays the
	// lock's script with the amount or more at the depth its package audits at,
	// and leaves toLock blocks or more before the lock height.
	Audit(ctx context.Context, c Contract, at Found, toLock int64) error
	// Fund builds and signs the funding of the party's own lock, hands it to
	// note and sends it. It takes no secret: the contract holds the hash. pair is
	// lock I as a responder read it, and nil for an initiator. read is the tip
	// the machine read before it searched the blocks for the lock (Find) on the
	// pass. The leg reads what waits at its node, and signs nothing unless the
	// node's tip is read's after that: a funding that a block took between the
	// search and that read is in neither. A leg of the SDK reads a mempool of
	// more entries than one call reads over several calls: a call that left
	// entries unread answers ErrFundingWaits with otherchain.ErrMempoolUnread,
	// and the next call reads on, so call again at once. A call that an error
	// of the node or its own time ended answers that error, and the next call
	// reads on all the same.
	Fund(ctx context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error
	// Send sends recorded bytes again. A node that holds them already is no error.
	Send(ctx context.Context, rawHex string) error
	// Claim takes a lock with a secret no chain shows yet. It audits again and
	// refuses unless the tip leaves the depth and inclusion before the lock height.
	Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error
	// ClaimPublic takes a lock with a secret a chain already shows. It keeps no
	// margin and sends while no block spends the output.
	ClaimPublic(ctx context.Context, c Contract, at Found, secret [32]byte, note Note) error
	// Raise raises the fee of the party's claim that waits, named by its newest
	// transaction. On Bitcoin it signs the claim again. Elsewhere it sends a
	// child: on Litecoin and Dogecoin one that spends waiting, and on Soqucoin
	// one that spends the claim and takes the place of the child before.
	Raise(ctx context.Context, c Contract, at Found, waiting string, note Note) error
	// Refund takes the party's own lock back from its height on. last is the
	// refund sent before, or empty; a later one takes its place.
	Refund(ctx context.Context, c Contract, at Found, last string, note Note) error
	// Spend returns the spend of an output: the one a block holds, else the one
	// that waits. A spend that shows the secret is taken by the hash alone and
	// returned from any node; its Height and Block are set only when a
	// synchronised node holds that block at that height. A spend that shows none
	// is answered only by such a node. An unspent output is ErrNoSpend. Every
	// spend names its branch, and one whose branch the leg cannot read is an error.
	Spend(ctx context.Context, c Contract, at Found) (Spent, error)
}

// Chain is a leg with the party's own figures for its chain: the confirmations
// it waits for, and the blocks it allows a spend to get into a block.
type Chain struct {
	Leg
	Depth, Inclusion int64
}

// deep reports whether a block at height lies at the chain's depth below tip.
// Zero is the height of what is in no block.
func (c Chain) deep(tip Tip, height int64) bool {
	return height > 0 && tip.Height-height+1 >= c.Depth
}

// spend reads the spend of a lock's output; unspent is the leg's ErrNoSpend. A
// machine acts on a secret a spend shows, so one that is not the secret of the
// terms' hash is refused here, whatever the leg checked. It acts on the branch
// too: a spend that names neither branch is refused, and so is a claim that
// shows no secret, which no chain holds.
func (c Chain) spend(ctx context.Context, k Contract, at Found) (s Spent, unspent bool, err error) {
	if s, err = c.Spend(ctx, k, at); errors.Is(err, ErrNoSpend) {
		return Spent{}, true, nil
	}
	switch {
	case err != nil:
	case s.Secret != nil && sha256.Sum256(s.Secret[:]) != k.Terms.Hash:
		err = fmt.Errorf("%w: a spend of lock %d shows a secret that is not the swap's", ErrLeg, k.Lock)
	case s.Branch != BranchRefund && (s.Branch != BranchClaim || s.Secret == nil):
		err = fmt.Errorf("%w: a spend of lock %d names no branch, or is a claim that shows no secret", ErrLeg, k.Lock)
	}
	return s, false, err
}

// Party is what a machine of either role holds: I is the chain of lock I and R
// the chain of lock R, whichever the party funds. Now is its clock, time.Now
// when nil.
type Party struct {
	I, R  Chain
	Store *Store
	Now   func() time.Time
}

func (p *Party) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// check refuses a party with no store, a leg missing, or a figure below 1.
func (p *Party) check() error {
	if p.Store == nil || p.I.Leg == nil || p.R.Leg == nil || min(p.I.Depth, p.I.Inclusion, p.R.Depth, p.R.Inclusion) < 1 {
		return fmt.Errorf("%w: want a store, two legs, and a depth and an inclusion of 1 or more on each", ErrSettings)
	}
	return nil
}

// pair returns the two locks as package lockpair reads them, with tips read at
// the moment at and the party's depths and inclusions.
func (p *Party) pair(i, r Lock, tipI, tipR Tip, at time.Time) (lockpair.Lock, lockpair.Lock) {
	return lockpair.Lock{Chain: i.Chain, LockHeight: i.LockHeight, Tip: tipI.Height, ReadAt: at, Depth: p.I.Depth, Inclusion: p.I.Inclusion},
		lockpair.Lock{Chain: r.Chain, LockHeight: r.LockHeight, Tip: tipR.Height, ReadAt: at, Depth: p.R.Depth, Inclusion: p.R.Inclusion}
}

// add writes the record with entries added, each stamped with the party's clock,
// and with the bytes of a claim sealed under the first entry's identifier. An
// error means the write is not known to be on disk: r is left as it was, and the
// step that was to follow does not run. A claim's identifier that the record
// holds with other bytes is such an error, so a claim is signed once under one.
func (p *Party) add(r *Record, claim string, entries ...Entry) error {
	next := *r
	next.Entries = slices.Clone(r.Entries)
	for _, e := range entries {
		e.Time = p.now().Unix()
		next.Entries = append(next.Entries, e)
	}
	if claim != "" {
		if next.Claims = maps.Clone(r.Claims); next.Claims == nil {
			next.Claims = map[string]string{}
		}
		next.Claims[entries[0].TxID] = claim
	}
	if err := p.Store.Put(&next); err != nil {
		return err
	}
	*r = next
	return nil
}

// public reports whether the record holds the secret as shown: in a spend a
// chain showed, or in a claim of the party's own that may have reached a node.
func (r *Record) public() bool {
	return r.last(LockI, EntrySecretSeen) != nil || r.last(LockR, EntrySecretSeen) != nil
}

// last returns the newest entry of one of the kinds that names the lock, or nil.
func (r *Record) last(lock Which, kinds ...string) *Entry {
	for i := len(r.Entries) - 1; i >= 0; i-- {
		if e := &r.Entries[i]; e.Lock == lock && slices.Contains(kinds, e.Kind) {
			return e
		}
	}
	return nil
}

// claimOf returns what a node is to hold before a raise: the claim of a lock
// that the record holds under an identifier, with the raises of it, in order.
// A raise names the transaction it spends, so the raises of another claim of
// the lock, recorded before or after, are none of this one's. A raise that
// spends the newest follows it: on Litecoin and Dogecoin each raise spends the
// one before, and a node takes none whose parent it does not hold. A raise
// that spends what the newest spends takes its place: on Soqucoin each raise
// spends the claim, so the newest alone follows the claim. On Bitcoin a raise
// is a claim. An identifier the record holds twice is one claim: the raises
// recorded before its second entry stay its own.
func (r *Record) claimOf(lock Which, txid string) []Entry {
	var out []Entry
	for _, e := range r.Entries {
		switch {
		case e.Lock != lock:
		case e.Kind == EntryClaim && e.TxID == txid && out == nil:
			out = []Entry{e}
		case e.Kind != EntryRaise || out == nil:
		case e.Spends == out[len(out)-1].TxID:
			out = append(out, e)
		case e.Spends == out[len(out)-1].Spends:
			out[len(out)-1] = e
		}
	}
	return out
}

// raiseOf returns the transaction a raise of held spends, held being a claim
// with its raises as claimOf returns them: the claim on Soqucoin, and on
// Litecoin and Dogecoin the newest of held, by the contract of Leg.
func (r *Record) raiseOf(lock Which, held []Entry) string {
	chain := r.Terms.Initiator.Chain
	if lock == LockR {
		chain = r.Terms.Responder.Chain
	}
	if chain == lockpair.Soqucoin {
		return held[0].TxID
	}
	return held[len(held)-1].TxID
}

// refundOf returns the newest refund the record holds of an output, or nil.
func (r *Record) refundOf(at Found) *Entry {
	for i := len(r.Entries) - 1; i >= 0; i-- {
		if e := &r.Entries[i]; e.Kind == EntryRefund && e.Spends == at.TxID && e.Index == at.Index {
			return e
		}
	}
	return nil
}

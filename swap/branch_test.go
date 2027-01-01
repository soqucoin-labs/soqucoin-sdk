// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The branch a spend took and the secret it shows are two readings. A refund
// can carry the secret where no signature covers it: a further push under the
// signature on Bitcoin, Litecoin and Dogecoin, the trailer on Soqucoin. Each
// case here is a spend whose branch and secret disagree, for one machine and
// one lock.

// in sets the block of a spend at the tip of its chain.
func in(l *scripted, s Spent) Spent {
	s.Height, s.Block = l.tip, blockHash(l.tip)
	return s
}

func TestTheInitiatorReadsTheBranchOfASpend(t *testing.T) {
	t.Run("lock R, a refund that carries the secret: lock I is taken back, with no period", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(lock)] = in(b.r, Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret})
		b.r.mine(b.r.depth)
		b.i.tip = b.terms.Initiator.LockHeight
		b.want(StateRefunding)
		if b.i.calls["signed:refund"] != 1 || b.rec().Closed() {
			t.Fatalf("%d refunds of lock I signed; closed %v", b.i.calls["signed:refund"], b.rec().Closed())
		}
		b.i.mine(b.i.depth)
		b.want(ClosedRefunded)
	})
	t.Run("lock R, a refund that carries the secret and waits: the public claim goes", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Bitcoin)
		b.locked()
		lock := b.lockR(b.offer.Wants.Amount, b.r.depth)
		b.r.tip, b.r.stuck = b.terms.Responder.LockHeight, true
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret}
		b.want(StateClaiming)
		if b.r.calls["signed:claim-public"] != 1 || b.r.calls["signed:claim"] != 0 || !b.rec().public() {
			t.Fatalf("chain R was sent %v; the record holds the secret as shown: %v", b.r.events, b.rec().public())
		}
	})
	t.Run("lock R, a claim that shows no secret: an error, and lock I is not taken back", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.spends[outpoint(lock)] = in(b.r, Spent{TxID: b.r.spends[outpoint(lock)].TxID, Branch: BranchClaim})
		b.r.mine(b.r.depth)
		b.i.tip = b.terms.Initiator.LockHeight
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, ErrLeg) || b.i.calls["signed:refund"] != 0 || b.rec().Closed() {
			t.Fatalf("state %q, %v; %d refunds of lock I signed; closed %v", state, err, b.i.calls["signed:refund"], b.rec().Closed())
		}
	})
	t.Run("lock R, a refund that carries the secret, on a pass that cannot read chain I: nothing goes, and no close", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(lock)] = in(b.r, Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret})
		b.i.fail["tip"] = errScripted
		for _, blocks := range []int64{0, b.r.depth} { // in a block below its depth, then at it
			b.r.mine(blocks)
			sent, events := len(b.r.sent), len(b.r.events)
			if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateClaiming || b.rec().Closed() {
				t.Fatalf("%d blocks on: state %q, %v; closed %v", blocks, state, err, b.rec().Closed())
			}
			if b.secrets() != 1 || len(b.r.sent) != sent || len(b.r.events) != events {
				t.Fatalf("%d blocks on: the secret was handed to %d calls; chain R was sent %v and %v", blocks, b.secrets(), b.r.sent[sent:], b.r.events[events:])
			}
		}
		if !b.rec().public() {
			t.Fatal("the secret a refund showed is not held as shown")
		}
	})
	t.Run("lock R, a waiting refund that carries the secret, on a pass that cannot read chain I: the signed claim goes again", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.tip, b.r.stuck = b.terms.Responder.LockHeight, true
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret}
		b.i.fail["tip"] = errScripted
		if state, _ := b.m.Step(context.Background(), b.id); state != StateClaiming || len(b.r.sent) != 1 || !b.rec().public() {
			t.Fatalf("state %q; chain R was sent %d recorded claims, want the one signed; held as shown: %v", state, len(b.r.sent), b.rec().public())
		}
	})
	t.Run("a swap closed lost, lock R taken by a refund that carries the secret: the output left of lock I is taken back", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		own := b.i.outs[LockI][0]
		second := own
		second.TxID = txFunding
		b.i.outs[LockI] = append(b.i.outs[LockI], second)
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(lock)] = in(b.r, Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret})
		b.r.mine(b.r.depth)
		b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.i.mine(b.i.depth)
		b.want(ClosedLost)
		b.i.tip = b.terms.Initiator.LockHeight
		b.want(ClosedLost)
		if b.i.calls["signed:refund"] != 1 {
			t.Fatalf("%d refunds of the output left of lock I, want one: chain I was sent %v", b.i.calls["signed:refund"], b.i.events)
		}
	})
	t.Run("two outputs of lock I, the first taken back at its depth by a refund that carries the secret: held as shown", func(t *testing.T) {
		b, _ := stoppedAtClaim(t) // a claim signed and never sent: the record does not hold the secret as shown
		own := b.i.outs[LockI][0]
		second := own
		second.TxID = txFunding
		b.i.outs[LockI] = append(b.i.outs[LockI], second)
		b.i.tip = b.terms.Initiator.LockHeight
		b.i.spends[outpoint(own)] = in(b.i, Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret})
		b.i.mine(b.i.depth)
		if b.rec().public() {
			t.Fatal("the record holds the secret as shown before the pass")
		}
		if _, _ = b.m.Step(context.Background(), b.id); !b.rec().public() {
			t.Fatalf("the secret the first output's refund showed is not held as shown: %v", b.kinds())
		}
	})
	t.Run("the same, and the read of the second output fails: held as shown all the same", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		own := b.i.outs[LockI][0]
		second := own
		second.TxID = txFunding
		b.i.outs[LockI] = append(b.i.outs[LockI], second)
		b.i.tip = b.terms.Initiator.LockHeight
		b.i.spends[outpoint(own)] = in(b.i, Spent{TxID: txRefund, Branch: BranchRefund, Secret: b.rec().Secret})
		b.i.mine(b.i.depth)
		b.m.I.Leg = failsAt{b.m.I.Leg, second.TxID}
		if _, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || !b.rec().public() {
			t.Fatalf("%v; the secret the first output's refund showed is not held as shown: %v", err, b.kinds())
		}
	})
	t.Run("lock I, the party's refund with the secret: refunded, and no claim of the responder's", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		own := b.locked()
		b.i.tip, b.i.stuck = b.terms.Initiator.LockHeight, true
		b.want(StateRefunding)
		s := b.i.spends[outpoint(own)]
		s.Branch, s.Secret = BranchRefund, b.rec().Secret
		b.i.spends[outpoint(own)], b.i.stuck = s, false
		b.i.mine(b.i.depth)
		b.want(ClosedRefunded)
	})
	t.Run("lock I, a claim that shows no secret: an error, and the swap is not closed refunded", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		own := b.locked()
		b.i.spends[outpoint(own)] = in(b.i, Spent{TxID: txClaim, Branch: BranchClaim})
		b.i.mine(b.i.depth)
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, ErrLeg) || b.rec().Closed() {
			t.Fatalf("state %q, %v; closed %v", state, err, b.rec().Closed())
		}
	})
}

func TestTheResponderReadsTheBranchOfASpend(t *testing.T) {
	t.Run("lock I, a refund that carries the secret: lost, and lock R is taken back", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, _ := b.locked()
		b.i.tip = b.terms.Initiator.LockHeight + 1
		b.i.spends[outpoint(lockI)] = in(b.i, Spent{TxID: txRefund, Branch: BranchRefund, Secret: &b.secret})
		b.i.mine(b.i.depth)
		b.r.tip = max(b.r.tip, b.terms.Responder.LockHeight)
		b.want(ClosedLost)
		b.want(ClosedLost)
		if b.r.calls["signed:refund"] != 1 || b.i.calls["secret"] != 0 {
			t.Fatalf("%d refunds of lock R signed; the secret was handed to %d calls", b.r.calls["signed:refund"], b.i.calls["secret"])
		}
	})
	t.Run("lock I, a refund that carries the secret and waits: the party claims", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, _ := b.locked()
		b.i.tip, b.i.stuck = b.terms.Initiator.LockHeight, true
		b.i.spends[outpoint(lockI)] = Spent{TxID: txRefund, Branch: BranchRefund, Secret: &b.secret}
		b.i.fail["claim-public"] = errScripted // the node holds the refund and takes no claim: the call is what is counted
		if _, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || b.i.calls["secret"] != 1 {
			t.Fatalf("%v; the secret was handed to %d calls of chain I", err, b.i.calls["secret"])
		}
	})
	t.Run("lock I, a claim that shows no secret: an error, and the swap is not closed lost", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		b.spend(b.r, lockR, txClaim, 0, true)
		b.want(StateClaiming)
		b.i.spends[outpoint(lockI)] = in(b.i, Spent{TxID: b.i.spends[outpoint(lockI)].TxID, Branch: BranchClaim})
		b.i.mine(b.i.depth)
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, ErrLeg) || b.rec().Closed() {
			t.Fatalf("state %q, %v; closed %v", state, err, b.rec().Closed())
		}
	})
	t.Run("lock R, the party's refund with the secret, and no lock I: the refund goes again", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		_, lockR := b.locked()
		b.r.tip, b.r.stuck = b.terms.Responder.LockHeight, true
		b.want(StateRefunding)
		s := b.r.spends[outpoint(lockR)]
		s.Branch, s.Secret = BranchRefund, &b.secret
		b.r.spends[outpoint(lockR)], b.i.outs[LockI] = s, nil // a long reorganisation of chain I
		b.r.mine(1)
		b.want(StateRefunding)
		if b.r.calls["signed:refund"] != 2 || b.rec().Secret == nil {
			t.Fatalf("%d refunds of lock R signed; the record holds the secret: %v", b.r.calls["signed:refund"], b.rec().Secret != nil)
		}
	})
	t.Run("lock R, a claim that shows no secret: an error, and the swap is not closed refunded", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		_, lockR := b.locked()
		b.r.spends[outpoint(lockR)] = in(b.r, Spent{TxID: txClaim, Branch: BranchClaim})
		b.r.mine(b.r.depth)
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, ErrLeg) || b.rec().Closed() {
			t.Fatalf("state %q, %v; closed %v", state, err, b.rec().Closed())
		}
	})
}

// nameless is a leg that names no branch.
type nameless struct{ Leg }

func (n nameless) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	s, err := n.Leg.Spend(ctx, c, at)
	s.Branch = 0
	return s, err
}

// Chain.spend holds what a leg answers before a machine reads it.
func TestASpendALegCannotMeanIsRefused(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	own := b.locked()
	c, secret, other := Contract{Terms: b.terms, Lock: LockI}, b.rec().Secret, [32]byte{1}
	for name, tc := range map[string]struct {
		s    Spent
		leg  Leg
		want error
	}{
		"a claim with the secret":            {Spent{TxID: txClaim, Branch: BranchClaim, Secret: secret}, b.i, nil},
		"a refund":                           {Spent{TxID: txRefund, Branch: BranchRefund}, b.i, nil},
		"a refund that carries the secret":   {Spent{TxID: txRefund, Branch: BranchRefund, Secret: secret}, b.i, nil},
		"a refund with another secret":       {Spent{TxID: txRefund, Branch: BranchRefund, Secret: &other}, b.i, ErrLeg},
		"a claim with no secret":             {Spent{TxID: txClaim, Branch: BranchClaim}, b.i, ErrLeg},
		"a branch that is neither":           {Spent{TxID: txClaim, Branch: BranchRefund + 1, Secret: secret}, b.i, ErrLeg},
		"no branch, with the secret":         {Spent{TxID: txClaim, Secret: secret}, nameless{b.i}, ErrLeg},
		"no branch, and no secret":           {Spent{TxID: txRefund}, nameless{b.i}, ErrLeg},
		"no branch, and a leg that names it": {Spent{TxID: txRefund}, b.i, nil},
	} {
		b.i.spends[outpoint(own)] = tc.s
		s, unspent, err := Chain{Leg: tc.leg}.spend(context.Background(), c, own)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) || unspent {
			t.Errorf("%s: %+v, unspent %v, %v; want %v", name, s, unspent, err, tc.want)
		}
	}
	delete(b.i.spends, outpoint(own))
	if s, unspent, err := (Chain{Leg: nameless{b.i}}).spend(context.Background(), c, own); err != nil || !unspent || s != (Spent{}) {
		t.Errorf("an unspent output: %+v, unspent %v, %v", s, unspent, err)
	}
}

// The leg of Soqucoin names the branch by the key of the witness. The refund
// here carries the secret as its trailer: consensus reads the first byte of a
// trailer alone, and the secret of this swap begins 0x00.
func TestTheSoqucoinLegNamesTheBranchOfASpend(t *testing.T) {
	w := newSoqWorld(t)
	w.secret[0] = 0x00
	w.terms.Hash = sha256.Sum256(w.secret[:])
	w.contract.Terms = w.terms
	lock := w.locked(soqDepth)
	w.node.stuck = true
	refund := w.refunded(lock)
	spend, _ := w.node.spender(lock.TxID, lock.Index)
	built := spend.Inputs[0].WitnessData
	carries := slices.Concat(built[:4], [][]byte{w.secret[:]})
	neither := slices.Concat(built[:1], [][]byte{make([]byte, types.PublicKeySize)}, carries[2:])
	check := func(where string, height int64) {
		t.Helper()
		spend.Inputs[0].WitnessData = carries
		s, err := w.payee.Spend(bg, w.contract, lock)
		if err != nil || s.TxID != refund || s.Branch != BranchRefund || s.Secret == nil || *s.Secret != w.secret || s.Height != height {
			t.Errorf("a refund whose trailer is the secret, %s: %+v, %v; want a refund that shows the secret", where, s, err)
		}
		spend.Inputs[0].WitnessData = neither
		if s, err := w.payee.Spend(bg, w.contract, lock); !errors.Is(err, htlc.ErrNoBranch) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
			t.Errorf("a spend that names neither key, %s: %+v, %v; want htlc.ErrNoBranch", where, s, err)
		}
		spend.Inputs[0].WitnessData = built
		if s, err := w.payee.Spend(bg, w.contract, lock); err != nil || s.Branch != BranchRefund || s.Secret != nil {
			t.Errorf("a refund as built, %s: %+v, %v", where, s, err)
		}
	}
	check("waiting", 0)
	w.node.stuck = false
	w.node.mine(1)
	check("in a block", w.node.tip())

	w = newSoqWorld(t)
	lock = w.locked(soqDepth)
	w.node.stuck = true
	claim := w.claimed(lock)
	for _, where := range []string{"waiting", "in a block"} {
		if s, err := w.payer.Spend(bg, w.contract, lock); err != nil || s.TxID != claim || s.Branch != BranchClaim || s.Secret == nil || *s.Secret != w.secret {
			t.Errorf("a claim, %s: %+v, %v", where, s, err)
		}
		w.node.stuck = false
		w.node.mine(1)
	}
}

// The leg of Bitcoin, Litecoin and Dogecoin names the branch by the key of the
// signature script. The refund here carries the secret as a push under its
// signature, which a block takes and relay does not.
func TestTheOtherchainLegNamesTheBranchOfASpend(t *testing.T) {
	for _, chain := range ocChains {
		w := newOcWorld(t, chain, LockI)
		w.node.index = true
		lock := w.locked(otherchain.MinDepth(chain))
		w.refunded(lock)
		spend, _ := w.node.spender(lock.TxID, lock.Index)
		built := spend.tx.Inputs[0].ScriptSig
		set := func(script []byte) string {
			spend.tx.Inputs[0].ScriptSig = script
			raw, err := spend.tx.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			spend.raw = hex.EncodeToString(raw)
			if spend.id, err = spend.tx.ID(); err != nil {
				t.Fatal(err)
			}
			return spend.id
		}
		carries := slices.Concat([]byte{32}, w.secret[:], built)
		neither := slices.Clone(carries)
		neither[33+1+int(built[0])+1] ^= 0x01 // a byte of the key, behind the secret and the signature
		check := func(where string, height int64) {
			t.Helper()
			id := set(carries)
			s, err := w.leg.Spend(bg, w.claimer, lock)
			if err != nil || s.TxID != id || s.Branch != BranchRefund || s.Secret == nil || *s.Secret != w.secret || s.Height != height {
				t.Errorf("%s: a refund with the secret under its signature, %s: %+v, %v; want a refund that shows the secret", chain, where, s, err)
			}
			set(neither)
			if s, err := w.leg.Spend(bg, w.claimer, lock); !errors.Is(err, otherchain.ErrNoBranch) || errors.Is(err, ErrNoSpend) || s != (Spent{}) {
				t.Errorf("%s: a spend that names neither key, %s: %+v, %v; want otherchain.ErrNoBranch", chain, where, s, err)
			}
			id = set(built)
			if s, err := w.leg.Spend(bg, w.claimer, lock); err != nil || s.TxID != id || s.Branch != BranchRefund || s.Secret != nil {
				t.Errorf("%s: a refund as built, %s: %+v, %v", chain, where, s, err)
			}
		}
		check("waiting", 0)
		w.node.mine(1)
		check("in a block", w.node.tip())

		w = newOcWorld(t, chain, LockI)
		w.node.index = true
		lock = w.locked(otherchain.MinDepth(chain))
		claim := w.claimed(lock)
		for _, where := range []string{"waiting", "in a block"} {
			if s, err := w.leg.Spend(bg, w.funder, lock); err != nil || s.TxID != claim || s.Branch != BranchClaim || s.Secret == nil || *s.Secret != w.secret {
				t.Errorf("%s: a claim, %s: %+v, %v", chain, where, s, err)
			}
			w.node.mine(1)
		}
	}
}

// failsAt is a leg whose read of the spend of one output fails.
type failsAt struct {
	Leg
	txid string
}

func (f failsAt) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	if at.TxID == f.txid {
		return Spent{}, errScripted
	}
	return f.Leg.Spend(ctx, c, at)
}

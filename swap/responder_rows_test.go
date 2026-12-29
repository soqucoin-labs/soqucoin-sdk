// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// locked accepts the terms, brings lock I to its depth, funds lock R and
// brings it into a block.
func (b *rbench) locked() (lockI, lockR Found) {
	b.t.Helper()
	b.accept()
	lockI = b.lockI(b.terms.Initiator.Amount, b.i.depth)
	b.want(StateFunding)
	b.r.mine(1)
	b.want(StateLocked)
	return lockI, b.r.outs[LockR][0]
}

// spend sets the spend of an output by hand: in no block at height 0, else in
// the block at that height. With secret it is a claim.
func (b *rbench) spend(l *scripted, at Found, txid string, height int64, secret bool) {
	s := Spent{TxID: txid}
	if secret {
		s.Secret = &b.secret
	}
	if height > 0 {
		s.Height, s.Block = height, blockHash(height)
	}
	l.spends[outpoint(at)] = s
}

func (b *rbench) stepErr() error {
	_, err := b.m.Step(context.Background(), b.id)
	return err
}

// run steps the responder to the end of a swap, a block of each chain a pass.
// The initiator's claim of lock R is played by hand once the lock is at its depth.
func (b *rbench) run() State {
	b.t.Helper()
	for range 80 {
		state := b.step()
		if strings.HasPrefix(string(state), "closed-") {
			return state
		}
		if outs := b.r.outs[LockR]; len(outs) > 0 && b.r.deep(outs[0].Height) {
			if _, spent := b.r.spends[outpoint(outs[0])]; !spent {
				b.spend(b.r, outs[0], txClaim, 0, true)
			}
		}
		b.i.mine(1)
		b.r.mine(1)
	}
	b.t.Fatalf("the swap did not close: the record holds %v", b.kinds())
	return ""
}

// cut puts the first n entries of the record into a new store, as a process
// leaves it that stopped after the write of entry n, and starts again from it.
func (b *rbench) cut(n int) {
	b.t.Helper()
	r := b.rec()
	c := &Record{ID: r.ID, OfferID: r.OfferID, Role: r.Role, Terms: r.Terms, TipI: r.TipI, TipR: r.TipR, Key: r.Key, Entries: r.Entries[:n]}
	for _, e := range c.Entries {
		if e.Kind == EntrySecretSeen {
			c.Secret = r.Secret
		}
		if e.Kind == EntryClaim {
			c.Claims = map[string]string{e.TxID: r.Claims[e.TxID]}
		}
	}
	b.dir = filepath.Join(b.t.TempDir(), "taker")
	b.restart()
	if err := b.m.Store.Create(c); err != nil {
		b.t.Fatalf("Create: %v", err)
	}
}

// Row 1 on the responder's side: terms taken and given up before anything is locked.
func TestRow01TheResponderWithdraws(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.accept()
	if err := errors.Join(b.m.Withdraw(b.id), b.m.Withdraw(b.id)); err != nil {
		t.Fatalf("Withdraw, twice: %v", err)
	}
	b.lockI(b.terms.Initiator.Amount, 30)
	b.want(ClosedClean)
	if got := b.kinds(); !slices.Equal(got, []string{EntryWithdrawn, EntryClosed}) || b.fundings() != 0 || b.i.calls["secret"] != 0 {
		t.Fatalf("the record holds %v after %d fundings", got, b.fundings())
	}

	t.Run("a store that cannot write gives no swap", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.ini.take()
		readOnly(t, b.dir)
		if id, err := b.m.Accept(context.Background(), b.ini.offer, b.ini.req, b.ini.terms, b.key); err == nil || id != (ID{}) {
			t.Fatalf("Accept: %s, %v", id, err)
		}
		_ = os.Chmod(b.dir, 0o700)
		if ids, _ := b.m.Store.List(); len(ids) != 0 {
			t.Fatal("a write that failed left a record")
		}
	})

	t.Run("a swap that funded is not given up", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		if err := b.m.Withdraw(b.id); !errors.Is(err, ErrRecord) {
			t.Fatalf("Withdraw: %v, want ErrRecord", err)
		}
		// Past its height with nothing claimed the refund closes it, and a closed swap is not given up either.
		b.r.tip = b.terms.Responder.LockHeight
		if state := b.run(); state != ClosedRefunded {
			t.Fatalf("state %q, want closed-refunded", state)
		}
		n := len(b.kinds())
		if err := b.m.Withdraw(b.id); !errors.Is(err, ErrRecord) || len(b.kinds()) != n {
			t.Fatalf("Withdraw of a closed swap: %v, the record holds %v", err, b.kinds())
		}
	})
}

// Rows 16, 17 and 19 at the acceptance, with every other refusal of Accept:
// nothing is stored.
func TestTermsTheResponderRefuses(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		set  func(b *rbench, t *Terms, key *[]byte)
		want error
	}{
		{"row 16: a lock time a node reads as a time", func(_ *rbench, t *Terms, _ *[]byte) { t.Responder.LockHeight = 500_000_000 }, ErrMessage},
		{"row 16: on the initiator's lock", func(_ *rbench, t *Terms, _ *[]byte) { t.Initiator.LockHeight = 500_000_000 }, ErrMessage},
		{"another amount than the offer's", func(_ *rbench, t *Terms, _ *[]byte) { t.Initiator.Amount-- }, ErrMessage},
		{"another claim key than the request's", func(_ *rbench, t *Terms, _ *[]byte) { t.Initiator.ClaimKeyHash = fill(0x55, 32) }, ErrMessage},
		{"a key on Soqucoin that is not the leg's", func(b *rbench, _ *Terms, _ *[]byte) {
			b.m.I.Leg = keyed{b.i, fill(0x66, 32)}
		}, ErrMessage},
		{"a key that is not the one the terms name", func(_ *rbench, _ *Terms, key *[]byte) { *key = fill(0x22, 32) }, ErrRecord},
		{"row 19: both lock heights behind the tips", func(b *rbench, t *Terms, _ *[]byte) {
			b.i.tip, b.r.tip = t.Initiator.LockHeight+1, t.Responder.LockHeight+1
		}, lockpair.ErrPair},
		{"row 19: one block less than twice the depth and the inclusion before lock R's height", func(b *rbench, t *Terms, _ *[]byte) {
			b.r.tip = t.Responder.LockHeight - 2*(12+6) + 1
		}, lockpair.ErrPair},
		{"a depth below the floor of lock R's chain", func(b *rbench, _ *Terms, _ *[]byte) { b.m.R.Depth = 11 }, ErrSettings},
		{"an inclusion below the floor of lock I's chain", func(b *rbench, _ *Terms, _ *[]byte) { b.m.I.Inclusion = 9 }, ErrSettings},
		{"a pair that does not hold at the tips", func(b *rbench, _ *Terms, _ *[]byte) { b.i.tip += 400 }, lockpair.ErrPair},
		{"the node of chain I gives no tip", func(b *rbench, _ *Terms, _ *[]byte) { b.i.fail["tip"] = errScripted }, errScripted},
		{"the node of chain R gives no tip", func(b *rbench, _ *Terms, _ *[]byte) { b.r.fail["tip"] = errScripted }, errScripted},
		{"the leg gives no key", func(b *rbench, _ *Terms, _ *[]byte) { b.i.fail["keyhash"] = errScripted }, errScripted},
		{"a machine with no inclusion", func(b *rbench, _ *Terms, _ *[]byte) { b.m.R.Inclusion = 0 }, ErrSettings},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.ini.take()
			terms, key := b.ini.terms, b.key
			c.set(b, &terms, &key)
			if id, err := b.m.Accept(ctx, b.ini.offer, b.ini.req, terms, key); !errors.Is(err, c.want) || id != (ID{}) {
				t.Fatalf("Accept: %s, %v, want %v", id, err, c.want)
			}
			if ids, _ := b.m.Store.List(); len(ids) != 0 {
				t.Fatal("refused terms left a record")
			}
		})
	}

	t.Run("row 17: a hash the store has held, and an offer with a swap open", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.accept()
		// Other terms of the same offer with the same hash: one lock height moved.
		again := b.terms
		again.Initiator.LockHeight++
		if _, err := b.m.Accept(ctx, b.ini.offer, b.ini.req, again, b.key); !errors.Is(err, ErrHeld) {
			t.Fatalf("Accept of a second swap of an open offer: %v, want ErrHeld", err)
		}
		if err := b.m.Withdraw(b.id); err != nil {
			t.Fatal(err)
		}
		if _, err := b.m.Accept(ctx, b.ini.offer, b.ini.req, again, b.key); !errors.Is(err, ErrHeld) {
			t.Fatalf("Accept of a hash the store held in a closed swap: %v, want ErrHeld", err)
		}
		if ids, _ := b.m.Store.List(); len(ids) != 1 {
			t.Fatalf("the store holds %d records, want the first alone", len(ids))
		}
	})

	t.Run("an initiator's machine and a responder's read no record of the other", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.accept()
		other := &ResponderMachine{b.ini.m.Party}
		if _, err := other.Step(ctx, b.id); !errors.Is(err, ErrRecord) {
			t.Fatalf("a responder's Step of an initiator's record: %v, want ErrRecord", err)
		}
		if err := other.Withdraw(b.id); !errors.Is(err, ErrRecord) {
			t.Fatalf("a responder's Withdraw of an initiator's record: %v, want ErrRecord", err)
		}
		b.m.R.Depth = 0
		if _, err := b.m.Step(ctx, b.id); !errors.Is(err, ErrSettings) {
			t.Fatalf("Step with no depth: %v, want ErrSettings", err)
		}
		b.m.R.Depth = 11 // below lockpair's floor for Litecoin
		if _, err := b.m.Step(ctx, b.id); !errors.Is(err, ErrSettings) {
			t.Fatalf("Step with a depth below the floor: %v, want ErrSettings", err)
		}
	})
}

// Row 7: the path that must work, two machines on two chains, in four
// directions. The responder reads the secret from a claim that waits in one
// run of each, and from a block in the other.
func TestRow07BothMachines(t *testing.T) {
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}, {lockpair.Soqucoin, lockpair.Bitcoin}, {lockpair.Bitcoin, lockpair.Soqucoin}} {
		for _, mined := range []bool{false, true} {
			name := string(chains[0]) + " for " + string(chains[1]) + ", the secret read from a mempool"
			if mined {
				name = strings.Replace(name, "a mempool", "a block", 1)
			}
			t.Run(name, func(t *testing.T) {
				b := newResponder(t, chains[0], chains[1])
				b.accept()
				b.want(StateWatching)
				b.ini.want(StateFunding)
				b.i.mine(b.i.depth)
				b.r.mine(b.i.depth * spacing[chains[0]] / spacing[chains[1]])
				b.ini.want(StateLocked)
				b.want(StateFunding)
				b.r.mine(b.r.depth)
				b.i.mine(b.r.depth * spacing[chains[1]] / spacing[chains[0]])
				b.want(StateLocked)
				b.ini.want(StateClaiming) // the first show
				if mined {
					b.r.mine(1)
				}
				b.want(StateClaiming) // the secret is read, and lock I claimed on the same pass
				b.want(StateClaimed)
				b.i.mine(b.i.depth - 1)
				b.want(StateClaimed)
				b.i.mine(1)
				b.want(ClosedComplete)
				b.r.mine(b.r.depth)
				b.ini.want(ClosedComplete)
				b.want(ClosedComplete)

				want := []string{EntryLockSeen, EntryFundIntent, EntryFunded, EntrySecretSeen, EntryClaimIntent, EntryClaim, EntryClosed}
				if !slices.Equal(b.kinds(), want) || !slices.Equal(b.i.events, []string{"fund", "claim-public"}) || !slices.Equal(b.r.events, []string{"fund", "claim"}) {
					t.Fatalf("the record holds %v; chain I was sent %v and chain R %v", b.kinds(), b.i.events, b.r.events)
				}
				r, lockI, lockR := b.rec(), b.i.outs[LockI][0], b.r.outs[LockR][0]
				mine, theirs := b.i.spends[outpoint(lockI)], b.r.spends[outpoint(lockR)]
				if r.Secret == nil || sha256.Sum256(r.Secret[:]) != b.terms.Hash || mine.Secret == nil || *mine.Secret != *r.Secret {
					t.Fatal("the responder's claim does not carry the secret of the terms")
				}
				if seen, intent, closed := r.Entries[3], r.Entries[4], r.Entries[6]; seen.Lock != LockR || seen.TxID != theirs.TxID ||
					intent.TxID != lockI.TxID || intent.Index != lockI.Index || r.Entries[5].TxID != mine.TxID ||
					closed.Outcome != OutcomeComplete || closed.Height != mine.Height || closed.Block != mine.Block {
					t.Fatalf("the record does not name the spends the chains hold: %+v", r.Entries[3:])
				}
				// One call was handed the secret on each chain: the first show, and the responder's claim.
				if b.i.calls["secret"] != 1 || b.r.calls["secret"] != 1 || b.fundings() != 1 {
					t.Fatalf("the secret was handed to %d calls on chain I and %d on chain R", b.i.calls["secret"], b.r.calls["secret"])
				}
			})
		}
	}
}

// Row 19 at its boundary, with both machines. A funding sent at the last block
// the responder sends its coin at, which then takes its whole inclusion to get
// into a block, is still at its depth in time for the initiator's first show.
// One block later the responder sends nothing and the swap closes clean.
func TestRow19TheLastBlockAResponderFundsAt(t *testing.T) {
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}} {
		depth, incl := figures[chains[1]][0], figures[chains[1]][1]
		locked := func(past int64) *rbench {
			b := newResponder(t, chains[0], chains[1])
			b.accept()
			b.ini.want(StateFunding)
			b.i.mine(b.i.depth)
			b.ini.want(StateLocked)
			b.r.tip = b.terms.Responder.LockHeight - 2*(depth+incl) + past
			return b
		}

		b := locked(0)
		b.want(StateFunding)
		waiting := b.r.pool
		b.r.pool = nil
		b.r.mine(incl - 1)
		b.r.pool = waiting
		b.r.mine(depth)
		b.want(StateLocked)
		b.ini.want(StateClaiming) // the first show
		if b.r.calls["secret"] != 1 || !slices.Equal(b.r.events, []string{"fund", "claim"}) {
			t.Fatalf("%s for %s: the initiator did not claim the funding: chain R was sent %v", chains[0], chains[1], b.r.events)
		}
		b.want(StateClaiming) // the secret is read, and lock I claimed on the same pass
		if b.i.spends[outpoint(b.i.outs[LockI][0])].Secret == nil {
			t.Fatalf("%s for %s: lock I is not claimed", chains[0], chains[1])
		}

		b = locked(1)
		b.want(ClosedClean)
		b.ini.want(StateLocked)
		if b.fundings() != 0 || len(b.r.events) != 0 || b.r.calls["secret"] != 0 {
			t.Fatalf("%s for %s, one block later: %d fundings, chain R was sent %v", chains[0], chains[1], b.fundings(), b.r.events)
		}
	}
}

// Row 9: an initiator that never claims. The responder takes lock R back from
// its height, again each block until the refund is at its depth.
func TestRow09TheResponderRefunds(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	_, lockR := b.locked()
	b.r.tip = b.terms.Responder.LockHeight - 1
	b.want(StateLocked)
	if len(b.r.events) != 1 {
		t.Fatalf("a block below the lock height chain R was sent %v", b.r.events)
	}
	b.r.tip, b.r.stuck = b.terms.Responder.LockHeight, true
	b.want(StateRefunding)
	b.want(StateRefunding) // once a block
	if !slices.Equal(b.r.events, []string{"fund", "refund"}) {
		t.Fatalf("at the lock height chain R was sent %v", b.r.events)
	}
	first := b.r.spends[outpoint(lockR)].TxID
	b.r.mine(1)
	b.want(StateRefunding)
	if second := b.r.spends[outpoint(lockR)].TxID; second == first || len(b.r.misused) != 0 || b.r.calls["signed:refund"] != 2 {
		t.Fatalf("a block later the refund was not sent again in the first one's place: %v", b.r.misused)
	}
	b.r.stuck = false
	b.r.mine(1)
	b.want(StateRefunding) // in a block, below its depth
	b.r.mine(b.r.depth - 2)
	b.want(StateRefunding)
	b.r.mine(1)
	b.want(ClosedRefunded)
	b.want(ClosedRefunded)
	r := b.rec()
	if closed, refund := r.Entries[len(r.Entries)-1], b.r.spends[outpoint(lockR)]; closed.Height != refund.Height || closed.Block != refund.Block ||
		b.r.calls["signed:refund"] != 2 || b.i.calls["secret"] != 0 || len(b.i.events) != 0 {
		t.Fatalf("the closing entry %+v does not name the refund's block, or more was sent: %v", closed, b.r.events)
	}

	t.Run("a refund goes on node R's readings alone", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.r.tip = b.terms.Responder.LockHeight
		b.i.fail["tip"], b.i.fail["find"], b.i.fail["spend"] = errScripted, errScripted, errScripted
		b.want(StateRefunding)
		if !slices.Equal(b.r.events, []string{"fund", "refund"}) {
			t.Fatalf("chain R was sent %v", b.r.events)
		}
	})
}

// Rows 10 and 18: a claim of lock R and the responder's refund both exist.
func TestRow10And18AClaimAndARefundOfLockR(t *testing.T) {
	// refunding brings the swap to a refund that waits, at lock R's height.
	refunding := func(t *testing.T, chains [2]lockpair.Chain) (*rbench, Found, Found) {
		b := newResponder(t, chains[0], chains[1])
		lockI, lockR := b.locked()
		b.r.tip, b.r.stuck = b.terms.Responder.LockHeight, true
		b.want(StateRefunding)
		return b, lockI, lockR
	}
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}, {lockpair.Bitcoin, lockpair.Soqucoin}} {
		t.Run("row 18: the claim takes the refund's place in the mempool, "+string(chains[0])+" for "+string(chains[1]), func(t *testing.T) {
			b, lockI, lockR := refunding(t, chains)
			b.spend(b.r, lockR, txClaim, 0, true)
			b.want(StateClaiming) // the secret read and lock I claimed, at once
			if got := b.kinds(); !slices.Equal(got[len(got)-3:], []string{EntrySecretSeen, EntryClaimIntent, EntryClaim}) || !slices.Equal(b.i.events, []string{"claim-public"}) {
				t.Fatalf("the record holds %v; chain I was sent %v", got, b.i.events)
			}
			// The claim of lock R is mined. No refund is sent again, and lock I closes the swap.
			b.spend(b.r, lockR, txClaim, b.r.tip+1, true)
			b.r.stuck = false
			b.r.mine(3)
			b.want(StateClaimed)
			b.i.mine(b.i.depth)
			b.want(ClosedComplete)
			if b.r.calls["signed:refund"] != 1 || b.i.spends[outpoint(lockI)].Secret == nil {
				t.Fatalf("%d refunds were signed", b.r.calls["signed:refund"])
			}
		})
	}

	t.Run("row 10: the refund is mined first, and a responder that saw the secret still claims lock I", func(t *testing.T) {
		b, lockI, lockR := refunding(t, soqForLitecoin)
		refund := b.r.spends[outpoint(lockR)].TxID
		b.spend(b.r, lockR, txClaim, 0, true) // the late claim reaches the node
		b.want(StateClaiming)
		b.spend(b.r, lockR, refund, b.r.tip+1, false) // and a block takes the refund
		b.r.stuck = false
		b.r.mine(b.r.depth)
		b.want(StateClaimed)
		b.i.mine(b.i.depth)
		b.want(ClosedComplete)
		if b.r.calls["signed:refund"] != 1 || b.i.spends[outpoint(lockI)].Secret == nil || b.i.calls["secret"] != 1 {
			t.Fatalf("%d refunds were signed and %d claims", b.r.calls["signed:refund"], b.i.calls["secret"])
		}
	})

	t.Run("row 10: a responder that has claimed lock I sends no refund while that claim can land", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		b.spend(b.r, lockR, txClaim, 0, true)
		b.want(StateClaiming)
		// Both claims leave their nodes, and lock R stands past its height.
		b.r.evict(lockR)
		b.i.evict(lockI)
		b.r.tip = b.terms.Responder.LockHeight + 5
		for range 3 {
			b.want(StateClaiming) // the recorded claim goes again; no refund
			b.i.evict(lockI)
		}
		// The initiator's refund of lock I is in a block: the refund of lock R is held until it is at its depth.
		b.spend(b.i, lockI, txRefund, b.i.tip, false)
		b.want(StateAttention)
		if b.r.calls["signed:refund"] != 0 || b.i.calls["secret"] != 1 {
			t.Fatalf("%d refunds were signed and %d claims", b.r.calls["signed:refund"], b.i.calls["secret"])
		}
		b.i.mine(b.i.depth - 1)
		b.want(ClosedLost)
		b.want(ClosedLost) // the pass after the closing entry takes lock R back
		if !slices.Equal(b.r.events, []string{"fund", "refund"}) {
			t.Fatalf("after the swap closed lost chain R was sent %v", b.r.events)
		}
		b.r.mine(b.r.depth)
		b.want(ClosedLost)
		b.want(ClosedLost)
		if b.r.calls["signed:refund"] != 1 || b.i.calls["secret"] != 1 {
			t.Fatalf("%d refunds were signed and %d claims", b.r.calls["signed:refund"], b.i.calls["secret"])
		}
	})
}

// Row 20: the process is stopped after each write of a responder's record,
// before the step that write is for. Every case ends in the claim of lock I,
// with one funding of lock R on the chain and one claim sent. A funding or a
// claim whose entry the stop dropped is signed again.
func TestRow20TheResponderStopsAtEachWrite(t *testing.T) {
	full := []string{EntryLockSeen, EntryFundIntent, EntryFunded, EntrySecretSeen, EntryClaimIntent, EntryClaim}
	for n := 1; n <= len(full); n++ {
		t.Run("after "+full[n-1], func(t *testing.T) {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.accept()
			lockI := b.lockI(b.terms.Initiator.Amount, 30)
			// The process stops after each signing's write: up to entry 3 no funding
			// reached the node, and up to entry 6 no claim did.
			b.r.stop["fund"] = n <= 3
			if err := b.stepErr(); (err != nil) != (n <= 3) {
				t.Fatalf("the funding pass: %v", err)
			}
			if n > 3 {
				b.r.mine(b.r.depth)
				b.spend(b.r, b.r.outs[LockR][0], txClaim, 0, true)
				b.i.stop["claim-public"] = true
				if err := b.stepErr(); !errors.Is(err, errStopped) {
					t.Fatalf("the claiming pass: %v, want the stop", err)
				}
			}
			if got := b.kinds(); !slices.Equal(got, full[:min(len(got), len(full))]) || len(got) < n {
				t.Fatalf("the record holds %v, want %d entries of %v", got, n, full)
			}
			b.cut(n)
			b.r.stop, b.i.stop = map[string]bool{}, map[string]bool{}
			if state := b.run(); state != ClosedComplete {
				t.Fatalf("state %q, want closed-complete", state)
			}
			// A funding or a claim signed before a cut that dropped its entry reached no node.
			signed := map[bool]int{true: 1, false: 2}
			if len(b.r.outs[LockR]) != 1 || b.r.calls["signed:fund"] != signed[n >= 3] || b.i.calls["signed:claim-public"] != signed[n >= 6 || n <= 3] ||
				b.i.spends[outpoint(lockI)].Secret == nil || !slices.Equal(b.r.events, []string{"fund"}) || !slices.Equal(b.i.events, []string{"claim-public"}) {
				t.Fatalf("chain R holds %d outputs of lock R after %d fundings; %d claims were signed; chain I was sent %v, chain R %v",
					len(b.r.outs[LockR]), b.r.calls["signed:fund"], b.i.calls["signed:claim-public"], b.i.events, b.r.events)
			}
		})
	}

	t.Run("after a refund", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.r.tip, b.r.stop["refund"] = b.terms.Responder.LockHeight, true
		if err := b.stepErr(); !errors.Is(err, errStopped) || len(b.r.events) != 1 {
			t.Fatalf("Step: %v, want the stop; chain R was sent %v", err, b.r.events)
		}
		b.r.stop = map[string]bool{}
		b.restart()
		b.want(StateRefunding) // once a block: the recorded refund is of this one
		b.r.mine(1)
		b.want(StateRefunding)
		b.r.mine(b.r.depth)
		b.want(ClosedRefunded)
		if !slices.Equal(b.r.events, []string{"fund", "refund"}) || b.r.calls["signed:refund"] != 2 || b.i.calls["secret"] != 0 {
			t.Fatalf("chain R was sent %v after %d refunds signed", b.r.events, b.r.calls["signed:refund"])
		}
	})
}

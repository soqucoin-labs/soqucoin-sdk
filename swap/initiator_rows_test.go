// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

var soqForLitecoin = [2]lockpair.Chain{lockpair.Soqucoin, lockpair.Litecoin}

// atClaim brings a swap to the pass that signed and sent the claim of lock R.
func atClaim(t *testing.T, chains [2]lockpair.Chain) (*bench, Found) {
	t.Helper()
	b := newBench(t, chains[0], chains[1])
	b.locked()
	lock := b.lockR(b.offer.Wants.Amount, b.r.depth)
	b.want(StateClaiming)
	return b, lock
}

// stoppedAtClaim brings a swap to a claim that is signed and on disk and was
// never sent, then starts the process again.
func stoppedAtClaim(t *testing.T) (*bench, string) {
	t.Helper()
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	b.lockR(b.offer.Wants.Amount, b.r.depth)
	b.r.stop["claim"] = true
	if _, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errStopped) {
		t.Fatalf("Step: %v, want the stop", err)
	}
	b.r.stop = map[string]bool{}
	b.restart()
	r := b.rec()
	return b, r.Claims[r.last(LockR, EntryClaim).TxID]
}

// stepErr makes one pass and returns its error.
func (b *bench) stepErr() error {
	_, err := b.m.Step(context.Background(), b.id)
	return err
}

// Row 1: the terms are agreed and nothing is funded.
func TestRow01NothingFunded(t *testing.T) {
	t.Run("the secret is on disk before the terms are returned", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		r := b.rec()
		if r.Secret == nil || sha256.Sum256(r.Secret[:]) != b.terms.Hash || r.Role != Initiator || len(r.Entries) != 0 {
			t.Fatalf("the store does not hold the secret of the terms' hash in a new initiator's record: %v", r)
		}
		if r.TipI != (Tip{150_000, blockHash(150_000)}) || r.TipR != (Tip{3_000, blockHash(3_000)}) || r.OfferID != b.req.OfferID {
			t.Fatalf("the record holds tips %v and %v and offer %s", r.TipI, r.TipR, r.OfferID)
		}
		if err := CheckTerms(b.offer, b.req, b.terms); err != nil {
			t.Fatalf("the taker's check of the terms: %v", err)
		}
		// The pair is the smallest that passes at the end of the taker's wait.
		at := b.clock.Add(600*time.Second + lockpair.Hold(lockpair.Soqucoin, lockpair.Litecoin))
		li, lr := b.m.pair(b.terms.Initiator, b.terms.Responder, r.TipI, r.TipR, b.clock)
		if err := errors.Join(lockpair.Room(li, lr, at), lockpair.Check(li, lr, at)); err != nil {
			t.Fatalf("the planned pair at the end of the wait: %v", err)
		}
		li.LockHeight--
		if lockpair.Check(li, lr, at) == nil {
			t.Fatal("a lock I one block shorter passes too: the plan is not for the end of the wait")
		}
		if len(b.i.events)+len(b.r.events)+b.secrets() != 0 {
			t.Fatal("a take sent a transaction or handed the secret out")
		}
	})

	t.Run("a store that cannot write gives no terms", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		readOnly(t, b.dir)
		if terms, err := b.m.Take(context.Background(), b.offer, b.req); err == nil || terms.Hash != ([32]byte{}) {
			t.Fatalf("a hash left the process and its secret is not on disk: %x, %v", terms.Hash, err)
		}
	})

	t.Run("a request the offer does not allow gives no terms", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.req.AnswerBy = b.clock.Unix() - 1
		if _, err := b.m.Take(context.Background(), b.offer, b.req); !errors.Is(err, ErrMessage) {
			t.Fatalf("Take: %v, want ErrMessage", err)
		}
		if ids, _ := b.m.Store.List(); len(ids) != 0 {
			t.Fatal("a refused request left a record")
		}
	})

	// Rows 17 and 21 on the initiator's side: one swap of an offer at a time.
	t.Run("a second take of the offer is refused while the first is open", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		first := b.id
		b.req.ClaimKeyHash = fill(0x55, 32)
		if _, err := b.m.Take(context.Background(), b.offer, b.req); !errors.Is(err, ErrHeld) {
			t.Fatalf("a second take: %v, want ErrHeld", err)
		}
		if err := b.m.Withdraw(first); err != nil {
			t.Fatalf("Withdraw: %v", err)
		}
		for range 3 {
			b.want(ClosedClean)
		}
		if len(b.i.events)+len(b.r.events)+b.i.calls["signed:fund"] != 0 {
			t.Fatalf("a withdrawn swap signed or sent: %v %v", b.i.events, b.r.events)
		}
		b.take() // the offer is free again
		b.want(StateFunding)
		if err := b.m.Withdraw(b.id); !errors.Is(err, ErrRecord) {
			t.Fatalf("Withdraw after the intent to fund: %v, want ErrRecord", err)
		}
	})

	t.Run("a pair the responder would refuse by now is not funded", func(t *testing.T) {
		for _, late := range []func(b *bench){
			func(b *bench) { b.i.tip += 60 }, // lock I too near: lockpair.Check
			func(b *bench) { b.r.tip += 40 }, // lock R too near: lockpair.Room
		} {
			b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.take()
			late(b)
			b.want(ClosedClean)
			if b.i.calls["signed:fund"] != 0 || !slices.Equal(b.kinds(), []string{EntryClosed}) {
				t.Fatalf("a funding was signed, or the record holds %v", b.kinds())
			}
		}
	})
}

// readOnly takes the right to write a directory away for the length of a test.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory the process cannot write")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// Row 16: a lock time a node reads as a time is in no terms.
func TestRow16LockTimeIsATime(t *testing.T) {
	for _, high := range []func(b *bench){func(b *bench) { b.i.tip = 499_999_500 }, func(b *bench) { b.r.tip = 499_999_900 }} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		high(b)
		if terms, err := b.m.Take(context.Background(), b.offer, b.req); !errors.Is(err, lockpair.ErrPair) {
			t.Fatalf("Take: %v with lock heights %d and %d, want ErrPair", err, terms.Initiator.LockHeight, terms.Responder.LockHeight)
		}
		if ids, _ := b.m.Store.List(); len(ids) != 0 {
			t.Fatal("refused terms left a record")
		}
	}
}

// Row 7: the path that must work, in three directions.
func TestRow07HonestSwap(t *testing.T) {
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}, {lockpair.Soqucoin, lockpair.Bitcoin}} {
		t.Run(string(chains[0])+" for "+string(chains[1]), func(t *testing.T) {
			b, lock := atClaim(t, chains)
			b.want(StateClaimed) // the claim waits
			b.r.mine(b.r.depth - 1)
			b.want(StateClaimed) // one block below its depth
			b.r.mine(1)
			b.clock = b.clock.Add(time.Hour)
			b.want(ClosedComplete)
			// The responder claims lock I with the secret. Nothing more is sent.
			b.i.spends[outpoint(b.i.outs[LockI][0])] = Spent{TxID: txClaim, Secret: b.rec().Secret}
			b.i.tip = b.terms.Initiator.LockHeight + 10
			b.clock = b.clock.Add(2 * DefaultPeriod)
			b.want(ClosedComplete)

			want := []string{EntryFundIntent, EntryFunded, EntryLockSeen, EntryClaimIntent, EntryClaim, EntrySecretSeen, EntryClosed}
			if !slices.Equal(b.kinds(), want) || !slices.Equal(b.i.events, []string{"fund"}) || !slices.Equal(b.r.events, []string{"claim"}) {
				t.Fatalf("the record holds %v; chain I was sent %v and chain R %v", b.kinds(), b.i.events, b.r.events)
			}
			r := b.rec()
			seen, closed, claim := r.Entries[2], r.Entries[6], b.r.spends[outpoint(lock)]
			if seen.TxID != lock.TxID || seen.Value != lock.Value || seen.Height != lock.Height || seen.Block != lock.Block || seen.Raw != lock.Raw {
				t.Fatalf("the noted lock %+v is not the one found, %+v", seen, lock)
			}
			if closed.Outcome != OutcomeComplete || closed.Height != claim.Height || closed.Block != claim.Block || closed.Time != b.clock.Unix()-int64(2*DefaultPeriod/time.Second) {
				t.Fatalf("the closing entry %+v does not name the claim's block and the moment it was written", closed)
			}
			if b.secrets() != 1 {
				t.Fatalf("the secret was handed to %d calls", b.secrets())
			}
		})
	}
}

// Rows 4 and 11: lock R is never funded, and the initiator takes lock I back
// from its height, again each block until the refund is at its depth.
func TestRow04And11TheInitiatorRefunds(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	b.i.tip, b.i.stuck = b.terms.Initiator.LockHeight-1, true
	b.want(StateLocked)
	b.i.tip++
	b.want(StateRefunding)
	b.want(StateRefunding) // once a block
	if b.i.calls["signed:refund"] != 1 {
		t.Fatalf("%d refunds were signed in one block and the block before", b.i.calls["signed:refund"])
	}
	b.i.mine(1)
	b.want(StateRefunding)
	r := b.rec()
	first, second := r.Entries[2], r.Entries[3]
	if second.Kind != EntryRefund || second.Height != b.i.tip || !strings.Contains(second.Raw, hex.EncodeToString([]byte(first.Raw))) {
		t.Fatalf("the second refund %+v does not follow the first in the next block", second)
	}
	b.i.stuck = false
	b.i.mine(b.i.depth - 1)
	b.want(StateRefunding) // in a block, one below its depth
	b.i.mine(1)
	b.want(ClosedRefunded)
	b.want(ClosedRefunded)
	if closed := b.rec().Entries[4]; closed.Height != b.i.tip-b.i.depth+1 || b.secrets() != 0 || len(b.i.events) != 3 {
		t.Fatalf("closed at %d with tip %d; chain I was sent %v", closed.Height, b.i.tip, b.i.events)
	}

	t.Run("asked first many blocks later", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.i.tip = b.terms.Initiator.LockHeight + 500
		b.want(StateRefunding)
		if !slices.Equal(b.i.events, []string{"fund", "refund"}) {
			t.Fatalf("chain I was sent %v", b.i.events)
		}
	})
}

// Row 8 with row MK-1: the initiator has claimed lock R, and the responder was
// away past lock I's height. The program sends no refund of lock I while its
// claim is on chain R, nor after the swap closed complete until the period
// has passed by its clock since the closing entry.
func TestRow08TheResponderIsAwayPastTheLockHeight(t *testing.T) {
	sentI := func(b *bench) int { return len(b.i.events) - 1 } // less the funding
	b, _ := atClaim(t, soqForLitecoin)
	b.i.tip, b.r.stuck = b.terms.Initiator.LockHeight+5, true
	b.want(StateClaimed) // the claim waits
	b.r.stuck = false
	b.r.mine(1)
	b.want(StateClaimed) // the claim is in a block
	b.r.mine(b.r.depth - 1)
	b.want(ClosedComplete)
	b.clock = b.clock.Add(DefaultPeriod - time.Second)
	b.want(ClosedComplete)
	if sentI(b) != 0 {
		t.Fatalf("a refund of lock I was sent before the period ended: %v", b.i.events)
	}
	b.clock = b.clock.Add(time.Second)
	b.want(ClosedComplete)
	b.want(ClosedComplete)
	if sentI(b) != 1 || b.i.events[1] != "refund" {
		t.Fatalf("chain I was sent %v at the end of the period, want one refund", b.i.events)
	}
	b.i.mine(3)
	b.want(ClosedComplete)
	if sentI(b) != 1 || !slices.Equal(b.kinds()[5:], []string{EntrySecretSeen, EntryClosed, EntryRefund}) {
		t.Fatalf("after the refund was mined chain I was sent %v and the record holds %v", b.i.events, b.kinds())
	}

	t.Run("below lock I's height no period is enough", func(t *testing.T) {
		b, _ := atClaim(t, soqForLitecoin)
		b.r.mine(b.r.depth)
		b.want(ClosedComplete)
		b.i.tip, b.clock = b.terms.Initiator.LockHeight-1, b.clock.Add(10*DefaultPeriod)
		b.want(ClosedComplete)
		if sentI(b) != 0 {
			t.Fatalf("a refund was sent below the lock height: %v", b.i.events)
		}
	})

	t.Run("a period the operator sets, and its floor", func(t *testing.T) {
		b, _ := atClaim(t, soqForLitecoin)
		b.r.mine(b.r.depth)
		b.m.Period = MinPeriod - time.Second
		if err := b.stepErr(); !errors.Is(err, ErrSettings) {
			t.Fatalf("a period below the floor: %v, want ErrSettings", err)
		}
		b.m.Period = MinPeriod
		b.want(ClosedComplete)
		b.i.tip, b.clock = b.terms.Initiator.LockHeight, b.clock.Add(MinPeriod-time.Second)
		b.want(ClosedComplete)
		if sentI(b) != 0 {
			t.Fatalf("a refund was sent before the set period ended: %v", b.i.events)
		}
		b.clock = b.clock.Add(time.Second)
		b.want(ClosedComplete)
		if sentI(b) != 1 {
			t.Fatalf("no refund at the end of the set period: %v", b.i.events)
		}
	})
}

// Row 10: the responder's refund takes lock R in place of the initiator's
// claim. The machine never signs the late claim that starts this (row 5);
// here its claim was in time and got into no block.
func TestRow10TheRespondersRefundTakesLockR(t *testing.T) {
	refunded := func(t *testing.T) (*bench, Found) {
		b, lock := atClaim(t, soqForLitecoin)
		own := b.i.outs[LockI][0]
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.want(StateClaiming)
		return b, own
	}
	t.Run("and the responder claims lock I: lost", func(t *testing.T) {
		b, own := refunded(t)
		b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.i.mine(b.i.depth)
		b.r.mine(b.r.depth - 2)
		b.want(StateClaiming) // the refund of lock R is one block below its depth
		b.r.mine(1)
		b.want(ClosedLost)
		if len(b.i.events) != 1 || b.secrets() != 1 {
			t.Fatalf("chain I was sent %v; the secret was handed to %d calls", b.i.events, b.secrets())
		}
	})
	t.Run("and lock I is left: taken back once the refund of lock R is at its depth", func(t *testing.T) {
		b, _ := refunded(t)
		b.i.tip = b.terms.Initiator.LockHeight
		b.want(StateAttention) // row W3-1: the refund of lock R is in a block, below its depth
		if len(b.i.events) != 1 {
			t.Fatalf("a refund of lock I went while the party's claim could still take lock R: %v", b.i.events)
		}
		b.r.mine(b.r.depth - 1)
		b.want(StateRefunding)
		b.i.mine(b.i.depth)
		b.want(ClosedRefunded)
	})
}

// Row 20: the process is stopped at each write. After the restart no second
// funding is signed, the secret is handed to no second call, and recorded
// bytes of a claim are sent again only under the checks of the first show or
// once a chain shows the secret.
func TestRow20StopAtEachWrite(t *testing.T) {
	stopped := func(t *testing.T, b *bench, leg *scripted, what string) {
		t.Helper()
		leg.stop[what] = true
		if err := b.stepErr(); !errors.Is(err, errStopped) {
			t.Fatalf("Step: %v, want the stop", err)
		}
		leg.stop[what] = false
		b.restart()
	}
	t.Run("after the terms", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		b.restart()
		b.want(StateFunding)
	})
	t.Run("after the intent to fund: nothing was signed", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		b.i.fail["fund"] = errScripted
		if err := b.stepErr(); !errors.Is(err, errScripted) || !slices.Equal(b.kinds(), []string{EntryFundIntent}) {
			t.Fatalf("Step: %v with the record at %v", err, b.kinds())
		}
		b.i.fail["fund"] = nil
		b.restart()
		b.want(StateFunding)
		if !slices.Equal(b.kinds(), []string{EntryFundIntent, EntryFunded}) || b.i.calls["signed:fund"] != 1 {
			t.Fatalf("the record holds %v after %d fundings", b.kinds(), b.i.calls["signed:fund"])
		}
	})
	t.Run("after the signed funding", func(t *testing.T) {
		for name, reached := range map[string]int64{"it reached no node": -1, "it waits at the node": 0, "a block holds it": 1} {
			t.Run(name, func(t *testing.T) {
				b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
				b.take()
				stopped(t, b, b.i, "fund")
				raw := b.rec().Entries[1].Raw
				if reached >= 0 {
					b.i.effects[raw]()
					b.i.mine(reached)
				}
				for range 3 {
					b.step()
				}
				if want := max(-reached, 0); b.i.calls["signed:fund"] != 1 || len(b.i.sent) != int(want) || len(b.i.events) != 1 {
					t.Fatalf("%d fundings signed, %d sends of recorded bytes (want %d), chain I sent %v", b.i.calls["signed:fund"], len(b.i.sent), want, b.i.events)
				}
				if reached < 0 && b.i.sent[0] != raw {
					t.Fatal("the bytes sent again are not the recorded ones")
				}
			})
		}
	})
	t.Run("after the signed funding, when the pair no longer holds", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		stopped(t, b, b.i, "fund")
		b.i.tip += 60
		for range 3 {
			b.want(StateFunding)
		}
		if len(b.i.sent)+len(b.i.events) != 0 || b.i.calls["signed:fund"] != 1 {
			t.Fatalf("a funding was sent that the responder would refuse: %v", b.i.sent)
		}
	})
	t.Run("a lock on the chain and no funding in the record", func(t *testing.T) {
		for _, intent := range []bool{false, true} {
			b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.take()
			if intent {
				b.i.fail["fund"] = errScripted
				_ = b.stepErr()
				b.i.fail["fund"] = nil
			}
			b.i.outs[LockI] = []Found{{TxID: txFunding, Value: b.offer.Gives.Amount, Height: b.i.tip, Block: blockHash(b.i.tip)}}
			b.want(StateAttention)
			if b.i.calls["signed:fund"] != 0 {
				t.Fatal("a second funding of the script was signed")
			}
		}
	})
	t.Run("after the lock was noted", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		lock := b.lockR(b.offer.Wants.Amount, b.r.depth)
		r := b.rec()
		seen := Entry{Kind: EntryLockSeen, Lock: LockR, TxID: lock.TxID, Index: lock.Index, Value: lock.Value, Height: lock.Height, Block: lock.Block, Raw: lock.Raw}
		if err := b.m.add(r, "", seen); err != nil {
			t.Fatal(err)
		}
		b.restart()
		b.want(StateClaiming)
		if want := []string{EntryFundIntent, EntryFunded, EntryLockSeen, EntryClaimIntent, EntryClaim, EntrySecretSeen}; !slices.Equal(b.kinds(), want) {
			t.Fatalf("the record holds %v, want %v", b.kinds(), want)
		}
	})
	t.Run("after the intent to claim: nothing was signed", func(t *testing.T) {
		for _, gone := range []bool{false, true} {
			b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.locked()
			b.lockR(b.offer.Wants.Amount, b.r.depth)
			b.r.fail["claim"] = errScripted
			if err := b.stepErr(); !errors.Is(err, errScripted) || b.kinds()[3] != EntryClaimIntent || len(b.kinds()) != 4 {
				t.Fatalf("Step: %v with the record at %v", err, b.kinds())
			}
			b.r.fail["claim"] = nil
			b.restart()
			if gone {
				b.r.tip = b.terms.Responder.LockHeight - 17 // one block past the margin
				for range 3 {
					b.want(StateClaiming)
				}
				// Row W3-1 holds from the signed claim on. No claim was signed, so
				// none can land: lock I is taken back at its height, lock R unspent.
				b.i.tip = b.terms.Initiator.LockHeight - 1
				b.want(StateClaiming)
				b.i.tip++
				b.want(StateRefunding)
				if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.secrets() != 1 {
					t.Fatalf("with an intent and no signed claim, chain I was sent %v; the secret was handed to %d calls", b.i.events, b.secrets())
				}
			} else {
				b.want(StateClaiming)
				b.want(StateClaimed)
			}
			if signed := b.r.calls["signed:claim"]; (signed == 1) == gone || len(b.r.sent) != 0 {
				t.Fatalf("margin gone %v: %d claims signed, recorded bytes sent %d times", gone, signed, len(b.r.sent))
			}
		}
	})
	t.Run("after the signed claim, while the margin holds: the recorded bytes go, under the checks of the first show", func(t *testing.T) {
		b, raw := stoppedAtClaim(t)
		audits := b.i.calls["audit"] + b.r.calls["audit"]
		b.want(StateClaiming)
		if k := b.kinds(); k[len(k)-1] != EntrySecretSeen {
			t.Fatalf("a recorded claim the node took is not noted as taken: %v", k)
		}
		b.want(StateClaimed)
		if !slices.Equal(b.r.sent, []string{raw}) || b.secrets() != 1 || b.r.calls["signed:claim"] != 1 {
			t.Fatalf("chain R was sent %d recorded claims; the secret was handed to %d calls", len(b.r.sent), b.secrets())
		}
		if got := b.i.calls["audit"] + b.r.calls["audit"] - audits; got != 2 {
			t.Fatalf("%d audits before the recorded bytes went, want both locks", got)
		}
	})
	t.Run("after the signed claim, past the margin: nothing goes until a chain shows the secret", func(t *testing.T) {
		b, raw := stoppedAtClaim(t)
		b.r.tip = b.terms.Responder.LockHeight - 17
		for range 4 {
			b.want(StateClaiming)
		}
		if len(b.r.sent)+len(b.r.events) != 0 || b.secrets() != 1 {
			t.Fatalf("bytes of a claim went past the margin: %v", b.r.events)
		}
		// Someone claims lock I: the secret is public, whatever showed it.
		b.i.spends[outpoint(b.i.outs[LockI][0])] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.r.tip = b.terms.Responder.LockHeight + 2
		b.want(StateClaiming)
		if !slices.Equal(b.r.sent, []string{raw}) || b.secrets() != 1 {
			t.Fatalf("chain R was sent %d recorded claims; the secret was handed to %d calls", len(b.r.sent), b.secrets())
		}
		b.want(StateClaimed)
	})
	t.Run("after the signed claim, past the margin: no refund of lock I while lock R is unspent or its chain is not read", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		b.i.tip, b.r.tip = b.terms.Initiator.LockHeight, b.terms.Responder.LockHeight
		b.r.fail["tip"] = errScripted
		for range 3 {
			if err := b.stepErr(); !errors.Is(err, errScripted) {
				t.Fatalf("Step: %v, want the node's error", err)
			}
		}
		if len(b.i.events) != 1 {
			t.Fatalf("a refund of lock I was sent while a signed claim may be on chain R, which is not read: %v", b.i.events)
		}
		b.r.fail["tip"] = nil
		for range 3 {
			b.want(StateAttention)
		}
		if len(b.r.sent)+len(b.r.events) != 0 || len(b.i.events) != 1 {
			t.Fatalf("chain I was sent %v and chain R %v", b.i.events, b.r.events)
		}
	})
	t.Run("after the signed claim, when the send of the recorded bytes answers an error: the claim counts as shown", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		b.r.fail["send"] = errScripted
		if err := b.stepErr(); !errors.Is(err, errScripted) || !b.rec().public() || b.secrets() != 1 {
			t.Fatalf("Step: %v, want the node's error and the secret held as shown; the record holds %v", err, b.kinds())
		}
		// Held as shown, the claim is pressed: the recorded bytes are refused
		// again, and a public claim is signed in their place, once, a block
		// after the first was signed.
		if err := b.stepErr(); !errors.Is(err, errScripted) || b.secrets() != 1 {
			t.Fatalf("Step in the block the claim was signed at: %v after %d calls with the secret", err, b.secrets())
		}
		b.r.mine(1)
		b.want(StateClaiming)
		b.want(StateClaimed)
		if b.secrets() != 2 || b.r.calls["signed:claim"] != 1 || b.r.calls["signed:claim-public"] != 1 {
			t.Fatalf("the secret was handed to %d calls; %d claims and %d public claims were signed", b.secrets(), b.r.calls["signed:claim"], b.r.calls["signed:claim-public"])
		}
	})
	t.Run("after a signed refund: another goes in the next block", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.i.tip = b.terms.Initiator.LockHeight
		stopped(t, b, b.i, "refund")
		b.want(StateRefunding)
		b.i.mine(1)
		b.want(StateRefunding)
		if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.i.calls["signed:refund"] != 2 {
			t.Fatalf("chain I was sent %v after %d signed refunds", b.i.events, b.i.calls["signed:refund"])
		}
	})
	t.Run("after the closing entry", func(t *testing.T) {
		b, _ := atClaim(t, soqForLitecoin)
		b.r.mine(b.r.depth)
		b.want(ClosedComplete)
		b.restart()
		b.want(ClosedComplete)
		if n := len(b.kinds()); n != 7 {
			t.Fatalf("a second closing entry: %v", b.kinds())
		}
	})
}

// Row 23: the responder funds lock R twice. One output is claimed; the other
// is the responder's to take back.
func TestRow23TwoOutputsForLockR(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	first := b.lockR(b.offer.Wants.Amount, 1)
	second := b.lockR(b.offer.Wants.Amount+7, b.r.depth)
	b.want(StateClaiming)
	b.r.mine(b.r.depth)
	b.want(ClosedComplete)
	b.r.mine(5)
	b.want(ClosedComplete)
	_, spent := b.r.spends[outpoint(second)]
	if spent || b.r.spends[outpoint(first)].Secret == nil || b.secrets() != 1 || b.rec().Entries[3].TxID != first.TxID {
		t.Fatalf("the second output is spent (%v), or the first is not the one claimed", spent)
	}
}

// A secret a chain shows is used at once: no margin, no depth, also past
// lock R's height. Here someone claims lock I before the initiator claimed.
func TestASecretAChainShowsIsUsedAtOnce(t *testing.T) {
	public := func(t *testing.T, wants lockpair.Chain) (*bench, Found) {
		b := newBench(t, lockpair.Soqucoin, wants)
		own := b.locked()
		lock := b.lockR(b.offer.Wants.Amount, 1)
		b.r.tip = b.terms.Responder.LockHeight + 3
		b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		return b, lock
	}
	b, _ := public(t, lockpair.Litecoin)
	b.want(StateClaiming)
	b.want(StateClaimed)
	b.r.mine(b.r.depth)
	b.want(ClosedComplete)
	if !slices.Equal(b.r.events, []string{"claim-public"}) || !slices.Equal(b.kinds()[2:6], []string{EntrySecretSeen, EntryLockSeen, EntryClaimIntent, EntryClaim}) {
		t.Fatalf("chain R was sent %v; the record holds %v", b.r.events, b.kinds())
	}

	t.Run("over the responder's waiting refund, on a chain whose nodes replace one", func(t *testing.T) {
		b, lock := public(t, lockpair.Bitcoin)
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund}
		b.want(StateClaiming)
		if !slices.Equal(b.r.events, []string{"claim-public"}) || b.r.spends[outpoint(lock)].Secret == nil {
			t.Fatalf("chain R was sent %v", b.r.events)
		}
	})
	// otherchain.RedeemPublicSecret refuses there, and the machine infers nothing.
	t.Run("not over a waiting refund on Litecoin, whose nodes replace none", func(t *testing.T) {
		b, lock := public(t, lockpair.Litecoin)
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund}
		for range 3 {
			if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errNoReplacement) || state != StateClaiming {
				t.Fatalf("state %q, %v, want the leg's refusal beside the state", state, err)
			}
		}
		if len(b.r.events) != 0 || b.r.spends[outpoint(lock)].Secret != nil {
			t.Fatalf("chain R was sent %v over a refund its nodes do not replace", b.r.events)
		}
	})
	t.Run("not once a block holds the responder's refund", func(t *testing.T) {
		b, lock := public(t, lockpair.Litecoin)
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		for range 3 {
			b.want(StateClaiming)
		}
		if b.secrets() != 0 {
			t.Fatal("a claim of an output a block spends was signed")
		}
	})
	t.Run("a recorded claim the node refuses is signed again at the node's price", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		b.i.spends[outpoint(b.i.outs[LockI][0])] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.r.fail["send"] = errScripted
		b.r.mine(1) // a block after the first was signed
		b.want(StateClaiming)
		if !slices.Equal(b.r.events, []string{"claim-public"}) || len(b.rec().Claims) != 2 {
			t.Fatalf("chain R was sent %v; the record holds %d claims", b.r.events, len(b.rec().Claims))
		}
	})
}

// A claim that waits is raised once a block. On Bitcoin the raise is a new
// claim, whose bytes hold the secret and are sealed; elsewhere it is a child.
func TestAWaitingClaimIsRaisedOnceABlock(t *testing.T) {
	for chain, kind := range map[lockpair.Chain]string{lockpair.Litecoin: EntryRaise, lockpair.Bitcoin: EntryClaim} {
		t.Run(string(chain), func(t *testing.T) {
			b, _ := atClaim(t, [2]lockpair.Chain{lockpair.Soqucoin, chain})
			b.r.stuck = true
			b.want(StateClaimed)
			if len(b.r.raised) != 0 {
				t.Fatal("raised in the block of the claim")
			}
			claim := b.rec().Entries[4].TxID
			b.r.mine(1)
			b.want(StateClaimed)
			b.want(StateClaimed)
			r := b.rec()
			raise := r.Entries[6]
			if r.Entries[5].Kind != EntrySecretSeen || !slices.Equal(b.r.raised, []string{claim}) || raise.Kind != kind || raise.Height != b.r.tip || (kind == EntryClaim) != (r.Claims[raise.TxID] != "") || (kind == EntryRaise) != (raise.Raw != "") {
				t.Fatalf("raised %d times; the entry is %+v", len(b.r.raised), raise)
			}
			b.r.mine(1)
			b.want(StateClaimed)
			if len(b.r.raised) != 2 || b.r.raised[1] != raise.TxID {
				t.Fatal("the second raise does not name the newest transaction of the claim")
			}
			data, err := os.ReadFile(filepath.Join(b.dir, b.id.String()+".json"))
			if err != nil || strings.Contains(string(data), hex.EncodeToString(r.Secret[:])) {
				t.Fatalf("the file is not read, or it holds the secret in the open: %v", err)
			}
			b.r.stuck = false
			b.r.mine(b.r.depth)
			b.want(ClosedComplete)
		})
	}
}

// A node that lost its mempool gets the claim and its raises again before the
// next raise: on Litecoin all of them, in order, and on Soqucoin the claim and
// the newest, which took the place of the ones before.
func TestTheInitiatorsRaisesGoAgainInOrder(t *testing.T) {
	for chain, holds := range map[lockpair.Chain]int{lockpair.Litecoin: 5, lockpair.Soqucoin: 2} {
		t.Run(string(chain), func(t *testing.T) {
			other := map[lockpair.Chain]lockpair.Chain{lockpair.Litecoin: lockpair.Soqucoin, lockpair.Soqucoin: lockpair.Litecoin}[chain]
			b, lockR := atClaim(t, [2]lockpair.Chain{other, chain})
			b.r.stuck = true
			b.want(StateClaimed)
			for range 3 {
				b.r.mine(1)
				b.want(StateClaimed)
			}
			if len(b.r.raised) != 3 {
				t.Fatalf("%d raises in three blocks", len(b.r.raised))
			}
			b.r.evict(lockR) // the node lost the claim and its raises
			clear(b.r.held)
			b.want(StateClaiming) // the recorded claim goes again
			b.r.mine(1)
			b.want(StateClaimed)
			r := b.rec()
			if len(b.r.raised) != 4 || b.r.raised[3] != r.Entries[len(r.Entries)-2].TxID || len(b.r.held) != holds {
				t.Fatalf("the raises named %v, and the node holds %d transactions of %d", b.r.raised, len(b.r.held), holds)
			}
		})
	}
}

// A write that fails means the step that was to follow does not run.
func TestAWriteThatFailsStopsTheStep(t *testing.T) {
	// failAt makes the directory read-only as a leg signs a transaction.
	failAt := func(b *bench, leg *scripted, what string) {
		leg.before = func(signing string) {
			if signing == what {
				readOnly(b.t, b.dir)
			}
		}
	}
	t.Run("the intent to fund", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		readOnly(t, b.dir)
		if err := b.stepErr(); err == nil || b.i.calls["signed:fund"] != 0 {
			t.Fatalf("Step: %v; %d fundings signed", err, b.i.calls["signed:fund"])
		}
	})
	t.Run("the signed funding", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		failAt(b, b.i, "fund")
		if err := b.stepErr(); err == nil || len(b.i.events)+len(b.i.pool) != 0 {
			t.Fatalf("Step: %v; a funding the record does not hold was sent: %v", err, b.i.events)
		}
	})
	t.Run("the noted lock", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.lockR(b.offer.Wants.Amount, b.r.depth)
		readOnly(t, b.dir)
		if err := b.stepErr(); err == nil || b.secrets() != 0 {
			t.Fatalf("Step: %v; the secret was handed to %d calls", err, b.secrets())
		}
	})
	t.Run("the signed claim", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.lockR(b.offer.Wants.Amount, b.r.depth)
		failAt(b, b.r, "claim")
		if err := b.stepErr(); err == nil || len(b.r.events)+len(b.r.spends) != 0 {
			t.Fatalf("Step: %v; a claim the record does not hold was sent: %v", err, b.r.events)
		}
	})
	t.Run("the refund", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.i.tip = b.terms.Initiator.LockHeight
		failAt(b, b.i, "refund")
		if err := b.stepErr(); err == nil || len(b.i.events) != 1 {
			t.Fatalf("Step: %v; chain I was sent %v", err, b.i.events)
		}
	})
	t.Run("the closing entry", func(t *testing.T) {
		b, _ := atClaim(t, soqForLitecoin)
		b.r.mine(b.r.depth)
		readOnly(t, b.dir)
		if state, err := b.m.Step(context.Background(), b.id); err == nil || state != "" {
			t.Fatalf("Step reported %q and %v for a swap whose closing entry is not on disk", state, err)
		}
	})
}

// Another writer of the directory adds an entry during a pass. The write is
// refused with ErrMoved, the step does not run, and the next pass reads again.
func TestAnotherWriterMovesTheRecord(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	b.i.before = func(string) {
		b.i.before = nil
		other, err := OpenStore(b.dir, testPassphrase)
		if err != nil {
			t.Fatal(err)
		}
		r, err := other.Get(b.id)
		if err == nil {
			r.Entries = append(r.Entries, Entry{Kind: EntryLockSeen, Lock: LockR, TxID: txLockR, Index: 1, Value: b.offer.Wants.Amount,
				Height: 1, Block: blockHash(1), Raw: rawPublic})
			err = other.Put(r)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := b.stepErr(); !errors.Is(err, ErrMoved) || len(b.i.events) != 0 {
		t.Fatalf("Step: %v, want ErrMoved and nothing sent (%v)", err, b.i.events)
	}
	b.want(StateFunding)
	if !slices.Equal(b.kinds(), []string{EntryFundIntent, EntryLockSeen, EntryFunded}) || len(b.i.events) != 1 {
		t.Fatalf("the record holds %v; chain I was sent %v", b.kinds(), b.i.events)
	}
}

// A node that gives no answer ends the pass. Nothing is inferred from it,
// and what only takes back still goes when the other chain is the silent one.
func TestANodeThatDoesNotAnswer(t *testing.T) {
	for _, call := range []string{"tip", "find", "spend"} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.lockR(b.offer.Wants.Amount, b.r.depth)
		b.i.fail[call] = errScripted
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != "" || b.secrets() != 0 {
			t.Fatalf("chain I gives no %s before the first show: state %q, %v; the secret was handed to %d calls", call, state, err, b.secrets())
		}
	}
	t.Run("a funding that waits, and a node that does not say whether it holds it", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		b.want(StateFunding)
		b.i.pool = nil
		for _, call := range []string{"holds", "send"} {
			b.i.fail[call] = errScripted
			if err := b.stepErr(); !errors.Is(err, errScripted) {
				t.Fatalf("chain I gives no %s: %v", call, err)
			}
			b.i.fail[call] = nil
		}
		b.r.fail["tip"] = errScripted
		if err := b.stepErr(); !errors.Is(err, errScripted) || len(b.i.sent) != 0 {
			t.Fatalf("chain R gives no tip: %v, and %d sends", err, len(b.i.sent))
		}
	})
	t.Run("chain R is silent and no claim was signed: lock I is taken back", func(t *testing.T) {
		for _, call := range []string{"tip", "find"} {
			b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.locked()
			b.r.fail[call] = errScripted
			if err := b.stepErr(); !errors.Is(err, errScripted) {
				t.Fatalf("chain R gives no %s: %v, want the node's error with the state", call, err)
			}
			b.i.tip = b.terms.Initiator.LockHeight
			b.want(StateRefunding)
		}
	})
}

// A machine with a figure missing runs no swap, and reads only its own records.
func TestSettingsAndRecordsOfAnotherKind(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	for name, unset := range map[string]func(m *InitiatorMachine){
		"no store":        func(m *InitiatorMachine) { m.Store = nil },
		"no leg":          func(m *InitiatorMachine) { m.R.Leg = nil },
		"no depth":        func(m *InitiatorMachine) { m.I.Depth = 0 },
		"no inclusion":    func(m *InitiatorMachine) { m.R.Inclusion = 0 },
		"a period of 23h": func(m *InitiatorMachine) { m.Period = 23 * time.Hour },
	} {
		m := *b.m
		unset(&m)
		_, errTake := m.Take(context.Background(), b.offer, b.req)
		if _, err := m.Step(context.Background(), b.id); !errors.Is(err, ErrSettings) || !errors.Is(errTake, ErrSettings) {
			t.Fatalf("%s: Step %v and Take %v, want ErrSettings", name, err, errTake)
		}
		if err := m.Withdraw(b.id); !errors.Is(err, ErrSettings) || len(b.kinds()) != 0 {
			t.Fatalf("%s: Withdraw %v with the record at %v, want ErrSettings and no entry", name, err, b.kinds())
		}
	}
	// A figure below the floor of package lockpair for the record's chain: a
	// swap would close, or show its secret, on fewer blocks than any pair allows.
	for name, low := range map[string]func(m *InitiatorMachine){
		"a depth of 11 on Litecoin":     func(m *InitiatorMachine) { m.R.Depth = 11 },
		"an inclusion of 9 on Soqucoin": func(m *InitiatorMachine) { m.I.Inclusion = 9 },
		"a depth of 29 on Soqucoin":     func(m *InitiatorMachine) { m.I.Depth = 29 },
		"an inclusion of 5 on Litecoin": func(m *InitiatorMachine) { m.R.Inclusion = 5 },
	} {
		m := *b.m
		low(&m)
		if _, err := m.Step(context.Background(), b.id); !errors.Is(err, ErrSettings) || len(b.i.events) != 0 {
			t.Fatalf("%s: Step %v, want ErrSettings and nothing sent", name, err)
		}
	}
	if _, err := b.m.Step(context.Background(), ID{1}); !errors.Is(err, ErrNoRecord) {
		t.Fatalf("an unknown swap: %v", err)
	}
	r := create(t, b.m.Store, sampleRecord(t, Responder))
	if _, err := b.m.Step(context.Background(), r.ID); !errors.Is(err, ErrRecord) || len(b.i.events) != 0 {
		t.Fatalf("a responder's record: %v", err)
	}
	if err := b.m.Withdraw(r.ID); !errors.Is(err, ErrRecord) {
		t.Fatalf("Withdraw of a responder's record: %v, want ErrRecord", err)
	}
	if got, err := b.m.Store.Get(r.ID); err != nil || len(got.Entries) != 0 {
		t.Fatalf("an initiator's machine closed a responder's record: %v, %v", got, err)
	}
}

// A leg that reads a secret which is not the swap's is not believed: a spend
// of lock I that showed one would make the secret look public, and the claim
// of lock R would then go with no margin.
func TestASecretThatIsNotTheSwapsIsRefused(t *testing.T) {
	wrong := [32]byte{1}
	for _, lock := range []Which{LockI, LockR} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		own := b.locked()
		theirs := b.lockR(b.offer.Wants.Amount, 1)
		b.r.tip = b.terms.Responder.LockHeight + 3
		if lock == LockI {
			b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: &wrong}
		} else {
			b.r.spends[outpoint(theirs)] = Spent{TxID: txClaim, Secret: &wrong, Height: 3_010, Block: block}
		}
		b.i.mine(b.i.depth)
		b.r.mine(b.r.depth)
		for range 3 {
			state, err := b.m.Step(context.Background(), b.id)
			if lock == LockI && (!errors.Is(err, ErrLeg) || state != "") {
				t.Fatalf("lock I: state %q, %v, want ErrLeg", state, err)
			}
			if lock == LockR && (!errors.Is(err, ErrLeg) || state != StateLocked) {
				t.Fatalf("lock R: state %q, %v, want ErrLeg beside the state", state, err)
			}
		}
		if b.secrets() != 0 || len(b.kinds()) != 2 {
			t.Fatalf("lock %d: the secret was handed to %d calls; the record holds %v", lock, b.secrets(), b.kinds())
		}
	}
}

// One output a swap: a record whose intent names one output of lock R claims
// that output or none, whatever a later note says.
func TestAnIntentForAnotherOutputClaimsNothing(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	first := b.lockR(b.offer.Wants.Amount, b.r.depth)
	second := b.lockR(b.offer.Wants.Amount, b.r.depth)
	r := b.rec()
	seen := func(f Found) Entry {
		return Entry{Kind: EntryLockSeen, Lock: LockR, TxID: f.TxID, Index: f.Index, Value: f.Value, Height: f.Height, Block: f.Block, Raw: f.Raw}
	}
	intent := Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: first.TxID, Index: first.Index}
	if err := b.m.add(r, "", seen(first), intent, seen(second)); err != nil {
		t.Fatal(err)
	}
	if err := b.stepErr(); !errors.Is(err, ErrRecord) || b.secrets() != 0 || len(b.r.events) != 0 {
		t.Fatalf("Step: %v; the secret was handed to %d calls", err, b.secrets())
	}
	// Nor on a pass that cannot read chain I, with the secret public.
	if err := b.m.add(r, "", Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txClaim}); err != nil {
		t.Fatal(err)
	}
	b.i.fail["tip"] = errScripted
	if err := b.stepErr(); !errors.Is(err, errScripted) || b.secrets() != 0 || len(b.r.events) != 0 {
		t.Fatalf("Step: %v; the secret was handed to %d calls", err, b.secrets())
	}
	b.i.fail["tip"] = nil
	// A refund of the noted output says nothing of the output the intent
	// names: lock I is not taken back on the strength of it.
	b.r.tip = b.terms.Responder.LockHeight + 1
	b.r.spends[outpoint(second)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
	b.r.mine(b.r.depth)
	b.i.tip = b.terms.Initiator.LockHeight
	if err := b.stepErr(); !errors.Is(err, ErrRecord) || len(b.i.events) != 1 {
		t.Fatalf("Step: %v; chain I was sent %v", err, b.i.events)
	}
}

// Take gives no terms when a node or the store's reads give no answer, and
// the default clock is the machine's own.
func TestTakeWithANodeThatDoesNotAnswer(t *testing.T) {
	for _, fail := range []func(b *bench){
		func(b *bench) { b.i.fail["tip"] = errScripted },
		func(b *bench) { b.r.fail["tip"] = errScripted },
		func(b *bench) { b.i.fail["keyhash"] = errScripted },
	} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		fail(b)
		if terms, err := b.m.Take(context.Background(), b.offer, b.req); !errors.Is(err, errScripted) || terms.Hash != ([32]byte{}) {
			t.Fatalf("Take: %x, %v", terms.Hash, err)
		}
		if ids, _ := b.m.Store.List(); len(ids) != 0 {
			t.Fatal("a take with no terms left a record")
		}
	}
	b := newBench(t, lockpair.Litecoin, lockpair.Soqucoin)
	b.r.fail["keyhash"] = errScripted
	if _, err := b.m.Take(context.Background(), b.offer, b.req); !errors.Is(err, errScripted) {
		t.Fatalf("Take with Soqucoin as chain R: %v", err)
	}
	if err := b.m.Withdraw(ID{7}); !errors.Is(err, ErrNoRecord) {
		t.Fatalf("Withdraw of an unknown swap: %v", err)
	}

	b = newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.m.Now = nil
	b.offer.Expires = time.Now().Unix() + 3_600
	b.req.OfferID, _ = b.offer.ID()
	b.req.AnswerBy = time.Now().Unix() + 300
	b.take()
	b.want(StateFunding)
	if at := b.rec().Entries[0].Time; time.Now().Unix()-at > 60 || at > time.Now().Unix() {
		t.Fatalf("the entry is stamped %d, not by the clock of the machine", at)
	}
}

// A pair the responder would refuse closes a swap only once the closing
// entry is on disk.
func TestALateSwapIsNotReportedClosedBeforeTheWrite(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	b.i.tip += 60
	readOnly(t, b.dir)
	if state, err := b.m.Step(context.Background(), b.id); err == nil || state != "" {
		t.Fatalf("Step reported %q and %v", state, err)
	}
}

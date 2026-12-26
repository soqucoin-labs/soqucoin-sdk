// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// TestRow05LockRDiffers is the attack on the secret. The responder funds a
// lock that is short, shallow, changed in a field, a second output or too
// late, or the initiator's own lock or node is not as it must be, to draw a
// claim that shows the secret while the responder's coin stays out of reach.
// In every case no call of either leg is handed the secret, no bytes of a
// claim reach a node, and the record holds no intent to claim. From its lock
// height the initiator takes lock I back.
func TestRow05LockRDiffers(t *testing.T) {
	const amount = 50_000_000
	cases := []struct {
		name string
		set  func(b *bench, own Found)
	}{
		{"a value below the amount", func(b *bench, _ Found) { b.lockR(amount-1, 12) }},
		{"a funding one block below the depth", func(b *bench, _ Found) { b.lockR(amount, 11) }},
		{"a field changed, so nothing pays the script of the terms", func(b *bench, _ Found) {}},
		{"an output a block already spends", func(b *bench, _ Found) {
			b.r.spends[outpoint(b.lockR(amount, 12))] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		}},
		{"an output a waiting refund spends", func(b *bench, _ Found) {
			b.r.spends[outpoint(b.lockR(amount, 12))] = Spent{TxID: txRefund}
		}},
		{"one block past the claim's deadline", func(b *bench, _ Found) {
			b.lockR(amount, 12)
			b.r.tip = b.terms.Responder.LockHeight - (12 + 6) + 1
		}},
		{"a first output below the depth and a second that passes", func(b *bench, _ Found) {
			b.lockR(amount, 1)
			b.r.outs[LockR] = append(b.r.outs[LockR], Found{TxID: txLockR, Value: amount, Height: b.r.tip - 20, Block: block, Raw: rawPublic})
		}},
		{"lock I is off the chain at the audit", func(b *bench, _ Found) {
			b.lockR(amount, 12)
			b.i.fail["audit"] = errNotFunded
		}},
		{"lock I is one block below its depth", func(b *bench, own Found) {
			b.lockR(amount, 12)
			b.i.outs[LockI][0].Height = b.i.tip - b.i.depth + 2
		}},
		{"a second output pays the script of lock I", func(b *bench, own Found) {
			b.lockR(amount, 12)
			own.TxID = txFunding
			b.i.outs[LockI] = append(b.i.outs[LockI], own)
		}},
		{"lock I has reached its height", func(b *bench, _ Found) {
			b.lockR(amount, 12)
			b.i.tip = b.terms.Initiator.LockHeight
			b.r.tip = b.terms.Responder.LockHeight - 18 // chain R is held back: row 22
		}},
		{"the node of chain R gives no tip", func(b *bench, _ Found) {
			b.lockR(amount, 12)
			b.r.fail["tip"] = errScripted
		}},
		{"the node of chain R does not read the spend of lock R", func(b *bench, _ Found) {
			b.lockR(amount, 12)
			b.r.fail["spend"] = errScripted
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
			c.set(b, b.locked())
			for range 4 {
				_, _ = b.m.Step(context.Background(), b.id) // an error of a node ends a pass and shows nothing
			}
			if b.secrets() != 0 || len(b.r.sent) != 0 || len(b.r.events) != 0 {
				t.Fatalf("the secret was handed to %d calls; chain R was sent %v", b.secrets(), b.r.events)
			}
			if kinds := b.kinds(); slices.Contains(kinds, EntryClaimIntent) || slices.Contains(kinds, EntryClaim) {
				t.Fatalf("the record holds a claim: %v", kinds)
			}
			// Both lock heights pass and the nodes answer. The initiator takes lock I back.
			b.i.tip, b.r.tip = b.terms.Initiator.LockHeight, b.terms.Responder.LockHeight
			b.i.fail, b.r.fail = map[string]error{}, map[string]error{}
			b.want(StateRefunding)
			if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.secrets() != 0 {
				t.Fatalf("chain I was sent %v, and the secret was handed to %d calls", b.i.events, b.secrets())
			}
		})
	}

	t.Run("a lock that passes every check is claimed once, its intent on disk first", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		lock := b.lockR(amount, 12)
		b.r.tip = b.terms.Responder.LockHeight - (12 + 6) // the last block of the margin
		b.want(StateClaiming)
		b.want(StateClaimed)
		if b.secrets() != 1 || !slices.Equal(b.r.events, []string{"claim"}) {
			t.Fatalf("the secret was handed to %d calls; chain R was sent %v", b.secrets(), b.r.events)
		}
		want := []string{EntryFundIntent, EntryFunded, EntryLockSeen, EntryClaimIntent, EntryClaim}
		r := b.rec()
		if got := b.kinds(); !slices.Equal(got[:5], want) || r.Entries[3].TxID != lock.TxID || r.Entries[3].Index != lock.Index {
			t.Fatalf("the record holds %v, want %v with the intent for the lock", got, want)
		}
		if s := b.r.spends[outpoint(lock)].Secret; s == nil || sha256.Sum256(s[:]) != b.terms.Hash {
			t.Fatal("the claim does not carry the secret of the terms")
		}
	})
}

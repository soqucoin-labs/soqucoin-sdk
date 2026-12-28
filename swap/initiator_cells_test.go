// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// With the secret shown and a node that takes no send, a public claim is
// signed again at most once a block of chain R: a claim a pass would fill the
// record to the store's limit, and no closing entry could follow.
func TestAPublicClaimIsSignedAgainOnceABlock(t *testing.T) {
	b, lock := atClaim(t, soqForLitecoin)
	b.want(StateClaimed) // a node took the claim: the record holds the secret as shown
	b.r.fail["send"] = errScripted
	for block, want := range []int{0, 1, 2} { // the first claim was signed in the first of the three blocks
		for range 4 {
			b.r.evict(lock)
			_, _ = b.m.Step(context.Background(), b.id)
		}
		if n := b.r.calls["signed:claim-public"]; n != want || len(b.rec().Claims) != want+1 {
			t.Fatalf("block %d: %d public claims signed, want %d; the record holds %d claims", block, n, want, len(b.rec().Claims))
		}
		b.r.mine(1)
	}
}

// A note of lock R holds the block the output stood in on the pass that wrote
// it. When the funding left that block and a later one holds it, the first
// show counts the depth from the block the node holds now.
func TestTheFirstShowReadsANotedLockRAgain(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	b.lockR(50_000_000, 12)
	b.r.fail["claim"] = errScripted // the pass notes the lock and its intent, and signs nothing
	_, _ = b.m.Step(context.Background(), b.id)
	if got := b.kinds(); len(got) != 4 || got[2] != EntryLockSeen || got[3] != EntryClaimIntent {
		t.Fatalf("the record holds %v, want the note and the intent with no claim", got)
	}
	b.r.fail = map[string]error{}
	// A reorganisation: the same output, six blocks deep where twelve are asked.
	b.r.outs[LockR][0].Height, b.r.outs[LockR][0].Block = b.r.tip-5, blockHash(b.r.tip-5)
	for range 3 {
		_, _ = b.m.Step(context.Background(), b.id)
	}
	if b.r.calls["signed:claim"] != 0 || len(b.r.events) != 0 {
		t.Fatalf("the secret was shown for a lock R six blocks deep: chain R was sent %v", b.r.events)
	}
	// Back in the block the note names, the claim goes.
	b.r.outs[LockR][0].Height, b.r.outs[LockR][0].Block = b.rec().Entries[2].Height, b.rec().Entries[2].Block
	b.want(StateClaiming)
	if b.r.calls["signed:claim"] != 1 {
		t.Fatalf("%d claims signed for the lock where it was noted", b.r.calls["signed:claim"])
	}
}

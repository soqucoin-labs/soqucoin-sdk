//go:build integration

package otherchain_test

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// TestAuditOfALockWhoseHeightIsReached funds a contract whose lock height is
// reached when the funding has the depth Audit asks for. At that tip the
// node takes the funder's refund. Audit is asked first: the party that audits
// is about to lock its own coin on the answer.
func TestAuditOfALockWhoseHeightIsReached(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			r := start(t, chain)
			ctx := context.Background()
			r.mineTo(cltvHeight + 100)
			claimKey, refundKey := key(t, 1), key(t, 2)
			depth := otherchain.MinDepth(chain)
			const amount = 10_000_000_000
			lockAt := uint32(r.height() + depth)
			lock, err := otherchain.Initiate(ctx, r.rpc, r.p, otherchain.NewSecret(), claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt)
			if err != nil {
				t.Fatalf("initiate: %v", err)
			}
			r.mine(depth)
			_, auditErr := otherchain.Audit(ctx, r.rpc, r.p, lock.Contract, amount, lock.OutPoint, 1)
			if _, err := otherchain.Refund(ctx, r.rpc, r.p, lock, refundKey, payTo(t, refundKey), feePerKB); err != nil {
				t.Fatalf("the funder's refund at the lock height: %v", err)
			}
			if !errors.Is(auditErr, otherchain.ErrLockTooNear) {
				t.Fatalf("at tip %d Audit answered %v for a contract whose lock height is %d, and the node then took the funder's refund", r.height(), auditErr, lockAt)
			}
		})
	}
}

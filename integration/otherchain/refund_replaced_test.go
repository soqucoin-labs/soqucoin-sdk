//go:build integration

package otherchain_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// TestASecondRefundReplacesTheFirst sends a refund at the lock height and,
// while it waits in the mempool, a second Refund at four times the rate. A
// refund signals replacement: Bitcoin Core 32.1 and Dogecoin Core 1.14.9 take
// the second in place of the first, and Litecoin Core 0.21.5.8, which
// replaces no spend, refuses it. Once a refund is in a block, Refund answers
// ErrSpent.
func TestASecondRefundReplacesTheFirst(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			r := start(t, chain)
			ctx := context.Background()
			r.mineTo(cltvHeight + 100)
			claimKey, refundKey := key(t, 1), key(t, 2)
			depth := otherchain.MinDepth(chain)
			const amount = 10_000_000_000
			lockAt := uint32(r.height() + depth + 1)
			lock, err := otherchain.Initiate(ctx, r.rpc, r.p, otherchain.NewSecret(), claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, nil)
			if err != nil {
				t.Fatalf("initiate: %v", err)
			}
			r.mine(depth + 1)
			inMempool := func(id string) bool {
				var ids []string
				if err := json.Unmarshal(r.call("getrawmempool"), &ids); err != nil {
					t.Fatal(err)
				}
				return slices.Contains(ids, id)
			}
			to := payTo(t, refundKey)

			first, err := otherchain.Refund(ctx, r.rpc, r.p, lock, refundKey, to, feePerKB, nil)
			if err != nil || !inMempool(first) {
				t.Fatalf("the first refund: %q, %v", first, err)
			}
			second, err := otherchain.Refund(ctx, r.rpc, r.p, lock, refundKey, to, 4*feePerKB, nil)
			if second == "" || second == first {
				t.Fatalf("the second refund: %q (first %q), %v", second, first, err)
			}
			mined := second
			if chain == otherchain.Litecoin {
				refused(t, err, "txn-mempool-conflict")
				if !inMempool(first) || inMempool(second) {
					t.Fatal("Litecoin: the mempool does not hold the first refund alone")
				}
				mined = first
			} else {
				if err != nil {
					t.Fatalf("the second refund while the first waits: %v", err)
				}
				if inMempool(first) || !inMempool(second) {
					t.Fatal("the second refund did not replace the first")
				}
			}
			r.mine(1)
			var hash string
			var block struct {
				Tx []string `json:"tx"`
			}
			if json.Unmarshal(r.call("getbestblockhash"), &hash) != nil || json.Unmarshal(r.call("getblock", hash), &block) != nil || !slices.Contains(block.Tx, mined) {
				t.Fatalf("%s is not in the next block", mined)
			}
			if _, err := otherchain.Refund(ctx, r.rpc, r.p, lock, refundKey, to, 8*feePerKB, nil); !errors.Is(err, otherchain.ErrSpent) {
				t.Fatalf("Refund once a refund is in a block: got %v, want ErrSpent", err)
			}
		})
	}
}

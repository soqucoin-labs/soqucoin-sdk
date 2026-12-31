//go:build integration

package otherchain_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// TestRedeemReadsTheNodeAgainAndRecordsBeforeItSends, on each chain, on a
// lock that InitiateByHash funded.
//
// The attack: the tip leaves MinDepth + inclusion blocks before the lock
// height, the least a claim is signed at, and one block is mined inside the
// record of the claim. A claim sent then shows the secret with less than its
// margin left. The claim is refused, the node was sent nothing, and its
// mempool is empty.
//
// The record: with the secret taken as public, the claim without a margin
// hands its bytes to the record before the node holds them, and the node
// then holds that transaction under the recorded identifier.
func TestRedeemReadsTheNodeAgainAndRecordsBeforeItSends(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			r := start(t, chain)
			ctx := context.Background()
			r.mineTo(cltvHeight + 100)
			claimKey, refundKey := key(t, 1), key(t, 2)
			depth, allowed := otherchain.MinDepth(chain), inclusion(chain)
			const amount = 10_000_000_000
			secret := otherchain.NewSecret()

			// After MinDepth blocks the tip leaves MinDepth + inclusion.
			lockAt := uint32(r.height() + 2*depth + allowed)
			funded, err := otherchain.InitiateByHash(ctx, r.rpc, r.p, sha256.Sum256(secret[:]), claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, nil)
			if err != nil {
				t.Fatalf("initiate by the hash: %v", err)
			}
			r.mine(depth)
			lock, err := otherchain.Audit(ctx, r.rpc, r.p, funded.Contract, amount, funded.OutPoint, depth+allowed)
			if err != nil {
				t.Fatalf("audit: %v", err)
			}

			// The attack.
			n := &signingNode{r: r}
			var held []recorded
			id, err := otherchain.Redeem(ctx, n, r.p, lock, secret, claimKey, payTo(t, claimKey), feePerKB, allowed, func(at otherchain.OutPoint, rawHex string) error {
				held = append(held, recorded{at, rawHex})
				r.mine(1)
				return nil
			})
			if !errors.Is(err, otherchain.ErrLockTooNear) || id != "" || n.sent != 0 || len(held) != 1 {
				t.Fatalf("a block mined while the record ran: got %q, %v with %d sent and %d recorded, want ErrLockTooNear, no identifier and nothing sent", id, err, n.sent, len(held))
			}
			if pool := r.mempool(); len(pool) != 0 {
				t.Fatalf("the mempool holds %v after the refusal, want nothing", pool)
			}

			// The record.
			held = nil
			id, err = otherchain.RedeemPublicSecret(ctx, n, r.p, lock, secret, claimKey, payTo(t, claimKey), feePerKB, func(at otherchain.OutPoint, rawHex string) error {
				if n.sent != 0 || len(r.mempool()) != 0 {
					t.Errorf("the claim reached the node before the record held it: %d sent, mempool %v", n.sent, r.mempool())
				}
				held = append(held, recorded{at, rawHex})
				return nil
			})
			if err != nil || len(held) != 1 || held[0].At != (otherchain.OutPoint{TxID: id}) || !r.inMempool(id) {
				t.Fatalf("the claim without a margin: got %q, %v with the record %+v, want the node to hold the recorded claim", id, err, held)
			}
		})
	}
}

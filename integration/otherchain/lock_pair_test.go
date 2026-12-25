//go:build integration

package otherchain_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// farInitiator is a Soqucoin initiator's lock read now whose lock height is
// far enough ahead for every participant's lock of these runs.
func farInitiator() lockpair.Lock {
	return lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: 1 << 31, Tip: 0, ReadAt: time.Now(), Depth: 288, Inclusion: 30}
}

// TestParticipateRefusesALockThatEndsAfterTheInitiators: the initiator's SOQ
// lock leaves 400 blocks after the audit and the participant asks for a lock
// 200 blocks ahead on this chain, which on Litecoin is about 500 minutes.
// Participate refuses before the wallet is asked, so the node's mempool stays
// empty; a SOQ lock 5,000 blocks ahead passes and funds.
func TestParticipateRefusesALockThatEndsAfterTheInitiators(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			r := start(t, chain)
			ctx := context.Background()
			r.mineTo(cltvHeight + 100)
			claimKey, refundKey := key(t, 1), key(t, 2)
			const amount = 10_000_000_000
			hash := [32]byte{7}
			soq := func(left int64) lockpair.Lock {
				return lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: 131_000 + left, Tip: 131_000, ReadAt: time.Now(), Depth: 288, Inclusion: 30}
			}
			lockAt := uint32(r.height() + 200)
			if _, err := otherchain.Participate(ctx, r.rpc, r.p, hash, claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, soq(400), nil); !errors.Is(err, lockpair.ErrPair) {
				t.Fatalf("participate against a SOQ lock 400 blocks ahead: got %v, want lockpair.ErrPair", err)
			}
			var pool []string
			if err := json.Unmarshal(r.call("getrawmempool"), &pool); err != nil || len(pool) != 0 {
				t.Fatalf("the mempool holds %v (%v) after the refusal, want nothing", pool, err)
			}
			if _, err := otherchain.Participate(ctx, r.rpc, r.p, hash, claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, soq(5_000), nil); err != nil {
				t.Fatalf("participate against a SOQ lock 5,000 blocks ahead: %v", err)
			}
		})
	}
}

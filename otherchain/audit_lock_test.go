package otherchain

import (
	"context"
	"errors"
	"testing"
)

// TestAuditRefusesALockWhoseHeightIsReached audits a funding at the depth
// whose contract's lock height the node's tip has reached. From that tip on
// the funder can take the output back, and Refund sends that spend against
// the same node. The party that audits is about to lock its own coin, or to
// claim, on the answer. On the Soqucoin side htlc.Audit takes the blocks the
// tip must leave before the lock height and refuses with ErrLockTooNear.
func TestAuditRefusesALockWhoseHeightIsReached(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		tip := int64(f.lock.Contract.LockTime)
		sent := ""
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
			"gettxout":           txout(t, f, MinDepth(chain), "1.0", nil),
			"sendrawtransaction": func(p []interface{}) (interface{}, error) { sent = p[0].(string); return echoID(p) },
		}}, regtestAt(f, tip))
		if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil); err != nil || sent == "" {
			t.Fatalf("%s: the funder's refund at the lock height: %v", chain, err)
		}
		if _, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1); !errors.Is(err, ErrLockTooNear) {
			t.Errorf("%s: Audit answered %v for a contract whose lock height %d the node's tip has reached; the funder's refund was sent against the same node", chain, err, tip)
		}
	}
}

// Audit keeps the blocks it is asked for before the lock height, and
// refuses to be asked for none.
func TestAuditKeepsTheBlocksAskedBeforeTheLockHeight(t *testing.T) {
	f := newFixture(t, Bitcoin) // lock height 1,500
	lock := int64(f.lock.Contract.LockTime)
	audit := func(tip, blocksToLock int64) (*fakeNode, error) {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
			"gettxout": txout(t, f, 6, "1.0", nil),
		}}, regtestAt(f, tip))
		_, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, blocksToLock)
		return n, err
	}
	for _, k := range []int64{1, 20} {
		if _, err := audit(lock-k, k); err != nil {
			t.Errorf("%d blocks before the lock height, %d asked: %v", k, k, err)
		}
		if _, err := audit(lock-k, k+1); !errors.Is(err, ErrLockTooNear) {
			t.Errorf("%d blocks before the lock height, %d asked: got %v, want ErrLockTooNear", k, k+1, err)
		}
	}
	if _, err := audit(lock+1, 1); !errors.Is(err, ErrLockTooNear) {
		t.Errorf("past the lock height: got %v, want ErrLockTooNear", err)
	}
	for _, blocksToLock := range []int64{0, -1} {
		if n, err := audit(100, blocksToLock); !errors.Is(err, ErrLockTooNear) || len(n.calls) != 0 {
			t.Errorf("%d blocks asked: got %v after %v, want ErrLockTooNear before the node", blocksToLock, err, n.calls)
		}
	}
}

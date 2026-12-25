package otherchain

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// walletAt is payingWallet at tip, signing with either method name.
func walletAt(t *testing.T, f fixture, tip int64) *fakeNode {
	t.Helper()
	n := payingWallet(t, f)
	n.answers["signrawtransaction"] = n.answers["signrawtransactionwithwallet"]
	return onChain(n, regtestAt(f, tip))
}

// A counterparty audits a funding at MinDepth confirmations and needs at
// least one block left before the lock height, so a funding sent when the
// tip leaves MinDepth blocks or fewer is refused by every honest Audit and
// only spends fees. Initiate and Participate refuse it before anything is
// signed, as htlc.Fund does on the Soqucoin side.
func TestFundingsRefuseALockInsideTheAuditDepth(t *testing.T) {
	ctx := context.Background()
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain) // lock height 1,500
		c := f.lock.Contract
		lock, depth := int64(c.LockTime), MinDepth(chain)
		for name, fund := range map[string]func(Node) error{
			"Initiate": func(n Node) error {
				_, err := Initiate(ctx, n, f.p, f.secret, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil)
				return err
			},
			"Participate": func(n Node) error {
				_, err := Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, farInitiator(), nil)
				return err
			},
		} {
			for _, tip := range []int64{lock + 1, lock, lock - depth} {
				n := walletAt(t, f, tip)
				if err := fund(n); !errors.Is(err, ErrLockTooNear) || strings.Join(n.calls, " ") != "getblockchaininfo getblockhash" {
					t.Errorf("%s %s, %d blocks before the lock height: got %v after %v, want ErrLockTooNear after the chain check alone", chain, name, lock-tip, err, n.calls)
				}
			}
			n := walletAt(t, f, lock-depth-1)
			if err := fund(n); err != nil || !called(n, "sendrawtransaction") {
				t.Errorf("%s %s, MinDepth + 1 blocks before the lock height: got %v after %v", chain, name, err, n.calls)
			}
		}
	}
}

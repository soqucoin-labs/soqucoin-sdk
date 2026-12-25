//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// pays sends value to the contract's script from a coin of the wallet key,
// by hand, mines it, and returns the transaction. Its first output is the
// one that pays the script.
func (b *swapBench) pays(p htlc.Params, value int64) *tx.Transaction {
	b.t.Helper()
	out, err := p.OutputScript()
	if err != nil {
		b.t.Fatal(err)
	}
	change, err := address.ScriptFor(b.hot)
	if err != nil {
		b.t.Fatal(err)
	}
	payment, err := tx.BuildSignedTransaction([]types.UTXO{b.coin()}, out, value, change, htlcFeeRate, b.keys)
	if err != nil {
		b.t.Fatalf("a payment to the script: %v", err)
	}
	b.accepted("a payment to the script", payment)
	b.n.mine(b.stranger, 1)
	return payment
}

// FindLock against the node, with no outpoint given. The attack comes first:
// one shor less than the amount is paid to the script a block before the
// funding. The lock found is the funding Fund made, the lower value and a
// second funding are the others, and Audit takes the outpoint found. A start
// above the funding's block finds the second funding. With the funding's
// block invalidated the funding is not found, and it is found again, in the
// same block, once the block is back.
func TestFindLockAgainstTheNode(t *testing.T) {
	b := newSwapBench(t)
	ctx := context.Background()
	secret := sha256.Sum256([]byte("find"))
	from := b.n.height()
	terms := htlc.Terms{Params: b.contract(secret[:], htlc.Height(from+200)), Amount: htlcAmount, Line30: htlcLine30}

	low := b.pays(terms.Params, htlcAmount-1)
	funded := b.fundThrough(terms)
	in := b.n.mine(b.stranger, 1)
	at := b.n.height()
	second := b.pays(terms.Params, htlcAmount)

	lock, others, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, terms, from)
	if err != nil {
		t.Fatalf("FindLock: %v", err)
	}
	if lock.Output.TxID != funded.TxID || lock.Output.Vout != funded.Vout || lock.Output.Value != htlcAmount || lock.Output.Height != at || lock.Block != in[0] {
		t.Fatalf("the lock is %+v; want %s:%d of %d shors in block %d, %s", lock, funded.TxID, funded.Vout, int64(htlcAmount), at, in[0])
	}
	if len(others) != 2 || others[0].Output.TxID != low.TxID() || others[0].Output.Value != htlcAmount-1 || others[0].Output.Height != at-1 ||
		others[1].Output.TxID != second.TxID() || others[1].Output.Value != htlcAmount || others[1].Output.Height != at+1 {
		t.Fatalf("the others are %+v; want the lower value in block %d and the second funding in block %d", others, at-1, at+1)
	}
	if found, others, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, terms, at+1); err != nil || found.Output.TxID != second.TxID() || len(others) != 0 {
		t.Errorf("a start one block above the funding: got %+v, %+v and %v; want the second funding alone", found, others, err)
	}
	if _, _, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, terms, at+2); !errors.Is(err, htlc.ErrNoLock) {
		t.Errorf("a start above every payment: got %v, want ErrNoLock", err)
	}
	more := terms
	more.Amount++
	if _, others, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, more, from); !errors.Is(err, htlc.ErrNoLock) || len(others) != 3 {
		t.Errorf("terms of one shor more: got %d others and %v, want ErrNoLock and 3", len(others), err)
	}

	// The funding's block leaves the chain. The node keeps the block's
	// header as its best, so until the block is back it is behind its
	// headers and FindLock gives no answer about the chain.
	if _, err := b.n.rpc.Call(ctx, "invalidateblock", in[0]); err != nil {
		t.Fatal(err)
	}
	if found, _, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, terms, from); !errors.Is(err, rpc.ErrNodeSyncing) || found.Output.TxID != "" {
		t.Errorf("with the funding's block invalidated: got %+v and %v, want rpc.ErrNodeSyncing", found, err)
	}
	if _, err := b.n.rpc.Call(ctx, "reconsiderblock", in[0]); err != nil {
		t.Fatal(err)
	}
	if again, _, err := htlc.FindLock(ctx, b.n.rpc, types.Regtest, terms, from); err != nil || again.Output.TxID != lock.Output.TxID || again.Block != lock.Block {
		t.Errorf("with the block back: got %+v and %v, want %+v", again, err, lock)
	}

	b.n.mine(b.stranger, 28)
	payee, _ := b.party(b.payee)
	if got, err := htlc.Audit(ctx, b.n.rpc, payee, terms, lock.Output.TxID, lock.Output.Vout, 1); err != nil || got.Output.Height != lock.Output.Height {
		t.Errorf("Audit of the outpoint found: %+v, %v", got, err)
	}
}

//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
)

// No signature covers the trailer of a witness version 6 spend, and consensus
// reads its first byte alone. A refund whose trailer is the swap's secret,
// which here begins 0x00, is therefore taken by a node that does not require
// standard transactions and is valid in a block; relay takes the trailer in
// one form and does not carry this one. The refund shows the secret to every
// reader that takes it by its hash, and is a refund by its key: the readers
// that name the branch say so, in the mempool and in the block.
func TestARefundWhoseTrailerIsTheSecretIsMinedAndReadAsARefund(t *testing.T) {
	ctx := context.Background()
	b := newSwapBench(t, "-acceptnonstdtxn=1")
	secret := [32]byte{0x00, 0x5e, 31: 0x01}
	lock := htlc.Height(b.n.height() + 4)
	p := b.contract(secret[:], lock)
	funded := b.fund(p)
	b.mineTo(int64(lock))

	refund := b.handSpend(p, funded, hand{who: b.payer, selector: []byte{}, sequence: htlc.RefundSequence, lockTime: uint32(lock)})
	if n := len(refund.Inputs[0].WitnessData); n != 5 {
		t.Fatalf("the refund has %d witness items, want 5", n)
	}
	refund.Inputs[0].WitnessData[4] = secret[:]
	b.accepted("a refund whose trailer is the secret", refund)

	if got, spender, err := htlc.WaitingSecret(ctx, b.n.rpc, p, funded.TxID, funded.Vout); err != nil || got != secret || spender != refund.TxID() {
		t.Fatalf("WaitingSecret: %x, %s, %v; want the secret from the refund", got, spender, err)
	}
	if s, err := htlc.FindWaiting(ctx, b.n.rpc, p, funded.TxID, funded.Vout); err != nil || s != (htlc.Spent{TxID: refund.TxID(), Secret: secret, Refund: true}) {
		t.Fatalf("FindWaiting: %+v, %v; want a refund that shows the secret", s, err)
	}

	height := b.minedAt("a refund whose trailer is the secret", refund)
	if !b.spent(funded) {
		t.Fatal("the block did not spend the contract's output")
	}
	if got, spender, err := htlc.FindSecret(ctx, b.n.rpc, p, funded.TxID, funded.Vout, height); err != nil || got != secret || spender != refund.TxID() {
		t.Fatalf("FindSecret: %x, %s, %v; want the secret from the refund", got, spender, err)
	}
	s, err := htlc.FindSpend(ctx, b.n.rpc, p, funded.TxID, funded.Vout, height)
	if err != nil || s.TxID != refund.TxID() || s.Height != height || s.Secret != secret || !s.Refund {
		t.Fatalf("FindSpend: %+v, %v; want a refund in block %d that shows the secret", s, err, height)
	}

	// A trailer that begins with another byte is refused by the transaction check.
	other := b.fund(b.contract(secret[:], lock))
	refused := b.handSpend(p, other, hand{who: b.payer, selector: []byte{}, sequence: htlc.RefundSequence, lockTime: uint32(lock)})
	refused.Inputs[0].WitnessData[4] = []byte{0x01, 0x5e}
	if _, err := b.n.rpc.Broadcast(ctx, refused.SerializeHex(), refused.TxID()); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("a refund whose trailer begins 0x01 was taken: %v", err)
	}
}

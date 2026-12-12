//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The payer's node is the pair's sender and the block producer is the peer.
// Past the lock height the payer's refund waits at both. At the peer a claim
// that also spends an output of the payee's own, and signals replacement,
// takes the refund's place; a spend of that output alone, which pays more,
// then takes the claim's. Neither node is left holding a spend of the
// contract's output.

// payerStep is the payer's step once a block from the lock height on: it
// returns the secret when it holds one.
type payerStep func(t *testing.T) (secret [32]byte, ok bool)

// claimWithInput signs a claim of the contract that also spends coin, an
// output of the pair's wallet key, and pays fee. The coin is input 0 and the
// contract input 1: the payee orders them. Both inputs signal replacement.
func (s *swapPair) claimWithInput(t *testing.T, terms htlc.Terms, funded, coin types.UTXO, secret [32]byte, fee int64) *tx.Transaction {
	t.Helper()
	script, err := terms.Params.Script()
	if err != nil {
		t.Fatal(err)
	}
	contract, err := terms.Params.OutputScript()
	if err != nil {
		t.Fatal(err)
	}
	hot, err := address.ScriptFor(s.hot)
	if err != nil {
		t.Fatal(err)
	}
	c := tx.NewTransaction()
	c.Version = tx.TxVersion
	coin.Address = s.hot
	if err := c.AddInput(coin, hot); err != nil {
		t.Fatal(err)
	}
	in := funded
	in.Address = s.payee
	if err := c.AddInput(in, contract); err != nil {
		t.Fatal(err)
	}
	for i := range c.Inputs {
		c.Inputs[i].Sequence = htlc.RefundSequence
	}
	c.AddOutput(funded.Value+coin.Value-fee, hot)
	if err := c.SignInput(0, s.all, tx.SigHashAll); err != nil {
		t.Fatal(err)
	}
	digest, err := c.ComputeSigHashWithScriptCode(1, script, tx.SigHashAll)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.all.Sign(s.payee, digest)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.all.PublicKeyFor(s.payee)
	if err != nil {
		t.Fatal(err)
	}
	c.Inputs[1].WitnessData = [][]byte{append(sig, tx.SigHashAll), pub, secret[:], {0x01}, script, append([]byte{0x00}, pub...)}
	return c
}

// sendAtPeer sends a transaction to the peer and waits for both nodes to hold
// it.
func (s *swapPair) sendAtPeer(t *testing.T, what string, tr *tx.Transaction) {
	t.Helper()
	if _, err := s.peer.rpc.Broadcast(context.Background(), tr.SerializeHex(), tr.TxID()); err != nil {
		t.Fatalf("%s: the peer refuses it: %v", what, err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for !inMempool(s.sender, tr.TxID()) {
		if time.Now().After(deadline) {
			t.Fatalf("%s %s did not reach the sender in 60 s", what, tr.TxID())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// noSpendWaits requires both nodes to hold the contract's output unspent with
// their mempools counted.
func (s *swapPair) noSpendWaits(t *testing.T, funded types.UTXO) {
	t.Helper()
	for _, n := range []*node{s.sender, s.peer} {
		out, err := n.rpc.GetTxOut(context.Background(), funded.TxID, funded.Vout, true)
		if err != nil || out == nil {
			t.Fatalf("a mempool still spends %s:%d (%v)", funded.TxID, funded.Vout, err)
		}
	}
}

// cycle is the payee's two sends at the peer: the claim that takes the
// refund's place, and the spend of coin alone that takes the claim's. between
// runs after both nodes hold the claim and before the spend is sent.
func (s *swapPair) cycle(t *testing.T, terms htlc.Terms, funded, coin types.UTXO, secret [32]byte, between func()) {
	t.Helper()
	const claimFee = types.ShorsPerSOQ / 10
	s.sendAtPeer(t, "the claim with a second input", s.claimWithInput(t, terms, funded, coin, secret, claimFee))
	if between != nil {
		between()
	}
	own, err := s.buildFrom(t, []types.UTXO{coin}, types.ShorsPerSOQ/2, 20*types.RecommendedFeeRate)
	if err != nil {
		t.Fatal(err)
	}
	s.sendAtPeer(t, "the spend of the second input alone", own)
	s.noSpendWaits(t, funded)
}

// refundMined has the peer mine one block and returns the id of the spend
// of the contract's output a block holds, or "" while the output is unspent.
// A spend that shows the secret fails the test.
func (s *swapPair) refundMined(t *testing.T, terms htlc.Terms, funded types.UTXO) string {
	t.Helper()
	s.peerMines(t)
	_, spender, err := htlc.FindSecret(context.Background(), s.peer.rpc, terms.Params, funded.TxID, funded.Vout, int64(terms.Params.LockHeight))
	switch {
	case errors.Is(err, htlc.ErrNoSpend):
		return ""
	case errors.Is(err, htlc.ErrNoSecret):
		return spender
	}
	t.Fatalf("the spend of the contract in a block: %s, %v", spender, err)
	return ""
}

// openContract funds a contract of htlc.MinAmount on the sender, brings both
// nodes to its lock height and sends the payer's refund, which reaches the
// peer.
func openContract(t *testing.T, s *swapPair, name string) (htlc.Terms, types.UTXO, [32]byte, *tx.Transaction) {
	t.Helper()
	const wait = 60 * time.Second
	secret := sha256.Sum256([]byte(name))
	lock := s.sender.height() + 40
	terms := s.terms(secret, lock)
	funded := s.fund(terms, s.coins[1], wait)
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)
	refund, err := htlc.Refund(context.Background(), s.sender.rpc, s.party(s.payer), terms.Params, funded.TxID, funded.Vout,
		htlc.Spend{PayToAddress: s.hot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.reachesPeer(refund.TxID(), wait); !ok {
		t.Fatalf("the refund did not reach the peer")
	}
	return terms, funded, secret, refund
}

// stepAgain is the payer's step with RefundAgain from the refund first. A
// refund it sends must reach the peer. It returns the secret a waiting claim
// shows, which WaitingSecret must read too.
func stepAgain(s *swapPair, terms htlc.Terms, first *tx.Transaction) payerStep {
	last := first
	return func(t *testing.T) ([32]byte, bool) {
		t.Helper()
		ctx := context.Background()
		refund, secret, err := htlc.RefundAgain(ctx, s.sender.rpc, s.party(s.payer), terms.Params, last, htlc.Spend{PayToAddress: s.hot}, nil)
		if errors.Is(err, htlc.ErrClaimWaiting) {
			in := last.Inputs[0]
			read, claim, rerr := htlc.WaitingSecret(ctx, s.sender.rpc, terms.Params, displayID(in.TxID), in.Vout)
			if rerr != nil || read != secret {
				t.Fatalf("RefundAgain gave %v; WaitingSecret read %x from %s, %v", err, read, claim, rerr)
			}
			t.Logf("RefundAgain: %v", err)
			return secret, true
		}
		if err != nil {
			t.Fatalf("RefundAgain after %s: %v", last.TxID(), err)
		}
		if _, ok := s.reachesPeer(refund.TxID(), 60*time.Second); !ok {
			t.Fatalf("the refund %s sent again did not reach the peer", refund.TxID())
		}
		t.Logf("RefundAgain sent %s, %d shors above %s", refund.TxID(), last.Outputs[0].Value-refund.Outputs[0].Value, last.TxID())
		last = refund
		return [32]byte{}, false
	}
}

// blocks is how many blocks the payee holds out: past them its lock on the
// other chain has passed.
const blocks = 6

// The payee's two sends once: the payer's step sends a refund the peer has
// not seen, and it is in a block at the depth.
func TestARefundReplacedAtTheProducerIsSentAgainAndMined(t *testing.T) {
	s := startSwapPair(t)
	coins := s.splitCoins(t, 1, types.ShorsPerSOQ)
	terms, funded, secret, first := openContract(t, s, "a refund replaced once at the producer")
	s.cycle(t, terms, funded, coins[0], secret, nil)

	step := stepAgain(s, terms, first)
	for b := 1; b <= blocks; b++ {
		if _, ok := step(t); ok {
			t.Fatalf("block %d: the payer holds the secret from a block; the payee sent no claim to a block", b)
		}
		if id := s.refundMined(t, terms, funded); id != "" {
			depth := htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120)
			s.peer.mine(s.hot, int(depth)-1)
			s.level(t)
			out, err := s.sender.rpc.GetTxOut(context.Background(), id, 0, false)
			if err != nil || out == nil || out.Confirmations < depth {
				t.Fatalf("the refund %s: %+v, %v; want %d confirmations", id, out, err, depth)
			}
			t.Logf("the refund %s is in the block at step %d and has %d confirmations", id, b, out.Confirmations)
			return
		}
	}
	t.Fatalf("after %d blocks no refund is in a block and the payer holds no secret", blocks)
}

// The payee's two sends in every block, the spend only after both nodes hold
// the claim: the payer's step, run while the claim waits, holds the secret.
func TestThePayerReadsTheSecretFromAClaimThatWaits(t *testing.T) {
	s := startSwapPair(t)
	coins := s.splitCoins(t, blocks, types.ShorsPerSOQ)
	terms, funded, secret, first := openContract(t, s, "a claim that waits at the payer's node")

	step := stepAgain(s, terms, first)
	for b := 1; b <= blocks; b++ {
		var got [32]byte
		var ok bool
		s.cycle(t, terms, funded, coins[b-1], secret, func() { got, ok = step(t) })
		if ok {
			if got != secret {
				t.Fatalf("block %d: the payer read %x, want the secret %x", b, got, secret)
			}
			t.Logf("the payer holds the secret at step %d", b)
			return
		}
		if id := s.refundMined(t, terms, funded); id != "" {
			t.Fatalf("block %d: the spend %s of the contract is in a block", b, id)
		}
	}
	t.Fatalf("after %d blocks no refund is in a block and the payer holds no secret", blocks)
}

// displayID is a transaction id held in internal byte order as a node prints
// it.
func displayID(id [32]byte) string {
	b := make([]byte, len(id))
	for i := range id {
		b[i] = id[len(id)-1-i]
	}
	return hex.EncodeToString(b)
}

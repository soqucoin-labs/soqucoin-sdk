//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The smallest swap contract, htlc.MinAmount, between two nodes. The funding,
// the claim and the refund are each handed to the sender by the functions of
// package htlc. Each must reach the peer's mempool and be in the next block
// the peer mines, and the peer mines with a default miner's settings. The
// spends pay types.RecommendedFeeRate, the rate a default miner takes into
// its blocks; htlc.MinAmount is defined at htlc.MinAmountFeeRate, twice that
// rate.

// swapPair is a relay pair with the two parties of a contract. The payer
// funds from the pair's wallet key.
type swapPair struct {
	*relayPair
	t            *testing.T
	all          signers
	payee, payer string
}

func startSwapPair(t *testing.T) *swapPair {
	t.Helper()
	p := startRelayPair(t)
	hotKeys, ok := p.keys.(*keys.Manager)
	if !ok {
		t.Fatalf("the pair's wallet signer is a %T, want *keys.Manager", p.keys)
	}
	s := &swapPair{relayPair: p, t: t, all: signers{p.hot: hotKeys}}
	add := func() string {
		m, addr := newKey(t)
		s.all[addr] = m
		return addr
	}
	s.payee, s.payer = add(), add()
	return s
}

func (s *swapPair) party(addr string) htlc.Party {
	return htlc.Party{Network: types.Regtest, Signer: s.all, Address: addr}
}

// terms are the terms of a contract of htlc.MinAmount between the pair's
// payee and payer, for the hash of secret.
func (s *swapPair) terms(secret [32]byte, lock int64) htlc.Terms {
	s.t.Helper()
	keyHash := func(addr string) [32]byte {
		pub, err := s.all.PublicKeyFor(addr)
		if err != nil {
			s.t.Fatal(err)
		}
		kh, err := htlc.KeyHash(pub)
		if err != nil {
			s.t.Fatal(err)
		}
		return kh
	}
	return htlc.Terms{
		Params: htlc.Params{
			Hash:         sha256.Sum256(secret[:]),
			PayeeKeyHash: keyHash(s.payee),
			PayerKeyHash: keyHash(s.payer),
			LockHeight:   htlc.Height(lock),
		},
		Amount: htlc.MinAmount,
		Line30: htlc.MinAmount,
	}
}

// reachesAndIsMined requires a transaction the sender holds to reach the
// peer's mempool and to be in the next block the peer mines.
func (s *swapPair) reachesAndIsMined(name string, tr *tx.Transaction, wait time.Duration) {
	s.t.Helper()
	if !inMempool(s.sender, tr.TxID()) {
		s.t.Fatalf("%s: the sender's mempool does not hold %s", name, tr.TxID())
	}
	asks, small := peerAsks(tr)
	got, ok := s.reachesPeer(tr.TxID(), wait)
	if !ok {
		s.t.Fatalf("%s %s is in the sender's mempool and did not reach the peer's in %s: a peer asks %d with %d outputs below the soft limit\nthe peer's log:\n%s",
			name, tr.TxID(), wait, asks, small, s.peerLog(tr.TxID()))
	}
	s.minedByPeer(s.t, name, tr.TxID())
	s.t.Logf("%s: %d virtual bytes, first output %d shors, a peer asks %d with %d outputs below the soft limit: in the peer's mempool after %s and in the block the peer mined at height %d",
		name, tr.VSize(), tr.Outputs[0].Value, asks, small, got.Round(time.Millisecond), s.peer.height())
}

// fund funds the contract with htlc.Fund on the sender and returns the funded
// output once the funding is in a block the peer mined.
func (s *swapPair) fund(terms htlc.Terms, coin types.UTXO, wait time.Duration) types.UTXO {
	s.t.Helper()
	funded, funding, err := htlc.Fund(context.Background(), s.sender.rpc, s.party(s.payer), terms,
		htlc.Funding{Inputs: []types.UTXO{coin}, ChangeAddress: s.hot, FeeRate: types.RecommendedFeeRate, First: true}, nil)
	if err != nil {
		s.t.Fatalf("Fund of a contract of htlc.MinAmount: %v", err)
	}
	if funded.Value != htlc.MinAmount || funding.Outputs[0].Value != htlc.MinAmount {
		s.t.Fatalf("the funded output carries %d and the funding's first output %d, want htlc.MinAmount %d", funded.Value, funding.Outputs[0].Value, int64(htlc.MinAmount))
	}
	s.reachesAndIsMined("the funding", funding, wait)
	return funded
}

func TestSmallestSwapContractIsClaimedThroughAPeer(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const (
		wait      = 60 * time.Second
		inclusion = 6
		claimFee  = 1_675_000 // the largest relayed form, 1,674 virtual bytes, and the margin, at types.RecommendedFeeRate, below lock height 32,768
	)
	secret := sha256.Sum256([]byte("the smallest contract, claimed"))
	terms := s.terms(secret, s.sender.height()+200)
	funded := s.fund(terms, s.coins[0], wait)

	// The claim waits for the depth of the terms, 30 blocks for this amount.
	s.peer.mine(s.hot, int(htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120))-1)
	s.level(t)

	// The claim pays a key the payee's signer holds: Claim requires it, so
	// that a child can raise the claim's fee.
	destKeys, dest := newKey(t)
	s.all[dest] = destKeys
	claim, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: dest, FeeRate: types.RecommendedFeeRate}, inclusion, nil)
	if err != nil {
		t.Fatalf("Claim of a contract of htlc.MinAmount at types.RecommendedFeeRate: %v", err)
	}
	if len(claim.Outputs) != 1 || claim.Outputs[0].Value != htlc.MinAmount-claimFee {
		t.Fatalf("the claim has %d outputs, the first of %d shors; want one output of %d", len(claim.Outputs), claim.Outputs[0].Value, int64(htlc.MinAmount-claimFee))
	}
	s.reachesAndIsMined("the claim", claim, wait)
	out, err := s.peer.rpc.GetTxOut(ctx, claim.TxID(), 0, false)
	if err != nil || out == nil || out.Confirmations != 1 || out.Value != htlc.MinAmount-claimFee {
		t.Fatalf("the peer's chain does not hold the claim's output of %d shors with one confirmation: %+v, %v", int64(htlc.MinAmount-claimFee), out, err)
	}
}

func TestSmallestSwapContractIsRefundedThroughAPeer(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const (
		wait      = 60 * time.Second
		refundFee = 1_667_000 // the largest relayed form, 1,666 virtual bytes, and the margin, at types.RecommendedFeeRate
	)
	secret := sha256.Sum256([]byte("the smallest contract, refunded"))
	// A lock height from 128 up, so that the script holds it in more than one
	// byte and the refund has the size it has at a mainnet height.
	lock := s.sender.height() + 100
	if lock < 128 {
		t.Fatalf("the lock height is %d, and the case needs one of 128 or more", lock)
	}
	terms := s.terms(secret, lock)
	funded := s.fund(terms, s.coins[0], wait)

	// A node takes the refund once its tip is at the lock height.
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)

	refund, err := htlc.Refund(ctx, s.sender.rpc, s.party(s.payer), terms.Params, funded.TxID, funded.Vout,
		htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}, nil)
	if err != nil {
		t.Fatalf("Refund of a contract of htlc.MinAmount at types.RecommendedFeeRate, tip at the lock height %d: %v", lock, err)
	}
	if len(refund.Outputs) != 1 || refund.Outputs[0].Value != htlc.MinAmount-refundFee {
		t.Fatalf("the refund has %d outputs, the first of %d shors; want one output of %d", len(refund.Outputs), refund.Outputs[0].Value, int64(htlc.MinAmount-refundFee))
	}
	s.reachesAndIsMined("the refund", refund, wait)
	out, err := s.peer.rpc.GetTxOut(ctx, refund.TxID(), 0, false)
	if err != nil || out == nil || out.Confirmations != 1 || out.Value != htlc.MinAmount-refundFee {
		t.Fatalf("the peer's chain does not hold the refund's output of %d shors with one confirmation: %+v, %v", int64(htlc.MinAmount-refundFee), out, err)
	}
}

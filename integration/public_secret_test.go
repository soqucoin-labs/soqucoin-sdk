//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Phase D's lost leg, between two nodes: a payee whose secret is already
// public, refused by Claim inside its margin, sends with ClaimPublicSecret and
// the claim is mined: inside the margin, and past the lock height while the
// output is unspent.
func TestAPayeeWithAPublicSecretClaimsInsideTheMarginAndPastTheLockHeight(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	for i, c := range []struct {
		name string
		past int64 // blocks past the lock height at the claim; negative inside it
	}{
		{"inside the margin", -5},
		{"past the lock height", 2},
	} {
		secret := sha256.Sum256([]byte("a public secret, " + c.name))
		lock := s.sender.height() + 40
		terms := s.terms(secret, lock)
		funded := s.fund(terms, s.coins[i], wait)
		if at := s.peer.height(); at < lock+c.past {
			s.peer.mine(s.hot, int(lock+c.past-at))
		}
		s.level(t)

		spend := htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}
		if _, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret, spend, htlc.DefaultInclusion, nil); !errors.Is(err, htlc.ErrLockTooNear) {
			t.Fatalf("%s: Claim got %v, want htlc.ErrLockTooNear", c.name, err)
		}
		claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret, spend, nil)
		if err != nil {
			t.Fatalf("%s: ClaimPublicSecret at tip %d, lock height %d: %v", c.name, s.sender.height(), lock, err)
		}
		s.reachesAndIsMined(c.name+": the claim of a public secret", claim, wait)
	}
}

// Past the lock height the payer's refund waits in both mempools. The payee,
// whose secret is public, sends a claim at a higher rate with
// ClaimPublicSecret; it replaces the refund and is mined. A contract of 1 SOQ:
// a claim of htlc.MinAmount at a rate above the refund's leaves its output
// below 0.01 SOQ.
func TestAPublicSecretClaimReplacesTheWaitingRefund(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	secret := sha256.Sum256([]byte("a public secret over a waiting refund"))
	lock := s.sender.height() + 40
	terms := s.terms(secret, lock)
	terms.Amount = types.ShorsPerSOQ
	terms.Line30 = terms.Amount
	funded, funding, err := htlc.Fund(ctx, s.sender.rpc, s.party(s.payer), terms,
		htlc.Funding{Inputs: []types.UTXO{s.coins[1]}, ChangeAddress: s.hot, FeeRate: types.RecommendedFeeRate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.reachesAndIsMined("the funding", funding, wait)
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)

	refund, err := htlc.Refund(ctx, s.sender.rpc, s.party(s.payer), terms.Params, funded.TxID, funded.Vout,
		htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.reachesPeer(refund.TxID(), wait); !ok {
		t.Fatalf("the refund did not reach the peer")
	}
	if _, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot, FeeRate: 2 * types.RecommendedFeeRate}, htlc.DefaultInclusion, nil); !errors.Is(err, htlc.ErrNotFunded) {
		t.Fatalf("Claim with the refund waiting: got %v, want htlc.ErrNotFunded", err)
	}
	claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot, FeeRate: 2 * types.RecommendedFeeRate}, nil)
	if err != nil {
		t.Fatalf("ClaimPublicSecret over the waiting refund: %v", err)
	}
	if inMempool(s.sender, refund.TxID()) {
		t.Fatalf("the sender still holds the refund the claim replaced")
	}
	s.reachesAndIsMined("the claim that replaced the refund", claim, wait)
}

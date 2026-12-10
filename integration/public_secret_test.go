//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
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

// Past the lock height the payer's refund, sent at no rate, waits in both
// mempools. The payee, whose secret is public, sends ClaimPublicSecret at no
// rate on a contract of htlc.MinAmount: the claim reads the waiting refund
// from the node and pays what replaces it, so it replaces the refund and is
// mined. At the estimate alone the node refuses it (-26, insufficient fee).
func TestAPublicSecretClaimReplacesTheWaitingRefund(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	secret := sha256.Sum256([]byte("a public secret over a waiting refund"))
	lock := s.sender.height() + 40
	terms := s.terms(secret, lock)
	funded := s.fund(terms, s.coins[1], wait)
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)

	refund, err := htlc.Refund(ctx, s.sender.rpc, s.party(s.payer), terms.Params, funded.TxID, funded.Vout,
		htlc.Spend{PayToAddress: s.hot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.reachesPeer(refund.TxID(), wait); !ok {
		t.Fatalf("the refund did not reach the peer")
	}
	if _, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot}, htlc.DefaultInclusion, nil); !errors.Is(err, htlc.ErrNotFunded) {
		t.Fatalf("Claim with the refund waiting: got %v, want htlc.ErrNotFunded", err)
	}
	claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot}, nil)
	if err != nil {
		t.Fatalf("ClaimPublicSecret at no rate over a refund at no rate: %v", err)
	}
	if inMempool(s.sender, refund.TxID()) {
		t.Fatalf("the sender still holds the refund the claim replaced")
	}
	t.Logf("the refund paid %d, the claim %d", terms.Amount-refund.Outputs[0].Value, terms.Amount-claim.Outputs[0].Value)
	s.reachesAndIsMined("the claim that replaced the refund", claim, wait)
}

// byHand returns a bench that signs a spend of the contract written without
// the builders (handSpend) with the pair's keys.
func (s *swapPair) byHand() *swapBench {
	return &swapBench{t: s.t, keys: s.all}
}

// A payer can sign its refund with sequence 0xfffffffe, which does not signal
// replacement. Node 2.7.0 gives a mempool spend of a witness version 6 output
// that sets a lock time no opt-out from replacement, so a claim that pays more
// replaces that refund. The payer sends it at the lock height. The payee,
// whose secret is public, sends ClaimPublicSecret at no rate: the claim reads
// the waiting refund from the node, pays what replaces it, and is mined.
func TestAPublicSecretClaimReplacesARefundThatDoesNotSignal(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	secret := sha256.Sum256([]byte("a public secret over a refund that does not signal"))
	lock := s.sender.height() + 40
	terms := s.terms(secret, lock)
	funded := s.fund(terms, s.coins[1], wait)
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)

	refund := s.byHand().handSpend(terms.Params, funded, hand{who: s.payer, selector: []byte{}, sequence: htlc.ClaimSequence, lockTime: uint32(lock)})
	if _, err := s.sender.rpc.Broadcast(ctx, refund.SerializeHex(), refund.TxID()); err != nil {
		t.Fatalf("the node refuses the refund with sequence %#x at the lock height: %v", htlc.ClaimSequence, err)
	}
	if _, ok := s.reachesPeer(refund.TxID(), wait); !ok {
		t.Fatalf("the refund did not reach the peer")
	}
	claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot}, nil)
	if err != nil {
		t.Fatalf("ClaimPublicSecret at no rate over a refund that does not signal: %v", err)
	}
	if inMempool(s.sender, refund.TxID()) {
		t.Fatalf("the sender still holds the refund the claim replaced")
	}
	t.Logf("the refund paid %d, the claim %d", terms.Amount-refund.Outputs[0].Value, terms.Amount-claim.Outputs[0].Value)
	s.reachesAndIsMined("the claim that replaced the refund", claim, wait)
}

// The other direction at node 2.7.0: a claim sets no lock time and does not
// signal, so it keeps its place. With the payee's claim waiting at the lock
// height the node refuses a refund that pays twice its rate, under the
// builder's sequence and under 0xfffffffe, and htlc.Refund, which reads the
// mempool, answers ErrNotFunded. The claim is mined.
func TestARefundDoesNotReplaceAWaitingClaim(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	secret := sha256.Sum256([]byte("a claim that waits at the lock height"))
	lock := s.sender.height() + 40
	terms := s.terms(secret, lock)
	funded := s.fund(terms, s.coins[1], wait)
	if at := s.peer.height(); at < lock {
		s.peer.mine(s.hot, int(lock-at))
	}
	s.level(t)

	claim, err := htlc.ClaimPublicSecret(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}, nil)
	if err != nil {
		t.Fatalf("ClaimPublicSecret at the lock height: %v", err)
	}
	if _, ok := s.reachesPeer(claim.TxID(), wait); !ok {
		t.Fatalf("the claim did not reach the peer")
	}

	built, err := htlc.BuildRefund(terms.Params, funded, s.payer, htlc.MinAmountFeeRate, s.all, s.payer)
	if err != nil {
		t.Fatal(err)
	}
	quiet := s.byHand().handSpend(terms.Params, funded, hand{who: s.payer, selector: []byte{}, sequence: htlc.ClaimSequence, lockTime: uint32(lock), rate: htlc.MinAmountFeeRate})
	for name, refund := range map[string]*tx.Transaction{"the builder's refund": built, "a refund with sequence 0xfffffffe": quiet} {
		if paid, claimed := terms.Amount-refund.Outputs[0].Value, terms.Amount-claim.Outputs[0].Value; paid <= claimed {
			t.Fatalf("%s pays %d and the claim %d, want a refund that pays more", name, paid, claimed)
		}
		for _, n := range []*node{s.sender, s.peer} {
			_, err := n.rpc.SendRawTransaction(ctx, refund.SerializeHex())
			if err == nil || !strings.Contains(err.Error(), "txn-mempool-conflict") {
				t.Errorf("%s over the waiting claim: got %v, want the node's txn-mempool-conflict", name, err)
			}
			if inMempool(n, refund.TxID()) || !inMempool(n, claim.TxID()) {
				t.Errorf("%s: a mempool holds the refund or lost the claim", name)
			}
		}
	}
	if _, err := htlc.Refund(ctx, s.sender.rpc, s.party(s.payer), terms.Params, funded.TxID, funded.Vout,
		htlc.Spend{PayToAddress: s.hot}, nil); !errors.Is(err, htlc.ErrNotFunded) {
		t.Errorf("Refund with the claim waiting: got %v, want htlc.ErrNotFunded", err)
	}
	s.reachesAndIsMined("the claim that kept its place", claim, wait)
}

//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A swap spend held out of a default producer's blocks by a standard lane
// that another sender keeps full one step above its rate, between two nodes.
// The peer mines with a default miner's settings: a lane of 200,000 weight
// for transactions below the bulk rate. htlc.Raise gets the held spend mined:
// a child for a claim, a replacement for a refund.

// laneRoom is the standard lane of a default producer in virtual bytes
// (soqucoin src/policy/policy.h, DEFAULT_BLOCK_LANE_WEIGHT 200,000).
const laneRoom = 200_000 / 4

// holder is a sender that keeps the lane full: payments from coins of the
// pair's wallet key at a rate one step above the spend it holds out.
type holder struct {
	s     *swapPair
	coins []types.UTXO
}

// fill sends payments at rate until they take more than the lane holds, so
// that the room left is smaller than any swap spend, and waits until the peer
// holds each one. It returns how many it sent.
func (h *holder) fill(t *testing.T, rate int64) int {
	t.Helper()
	var sent []string
	var taken int64
	for taken <= laneRoom {
		if len(h.coins) == 0 {
			t.Fatalf("the holder has no coin left after %d payments", len(sent))
		}
		coin := h.coins[0]
		h.coins = h.coins[1:]
		p, err := h.s.buildFrom(t, []types.UTXO{coin}, types.ShorsPerSOQ/10, rate)
		if err != nil {
			t.Fatalf("a payment of the holder at %d shors a vB: %v", rate, err)
		}
		h.s.send(t, p, coin)
		sent = append(sent, p.TxID())
		taken += p.VSize()
	}
	for _, id := range sent {
		if _, ok := h.s.reachesPeer(id, 60*time.Second); !ok {
			t.Fatalf("the holder's payment %s did not reach the peer", id)
		}
	}
	return len(sent)
}

// stepAbove is one step of the lane's rate above what the sender's mempool
// holds a transaction at: its fee over its virtual size, rounded up, and 10
// shors a vB (soqucoin src/miner.cpp, LaneFeeRate). A claim at a rate given
// pays it for its largest relayed form, so the form it is built in pays more:
// a claim at 1,000 shors a vB pays 1,199 for the size the node holds.
func (s *swapPair) stepAbove(t *testing.T, txid string) int64 {
	t.Helper()
	e, err := s.sender.rpc.GetMempoolEntry(context.Background(), txid)
	if err != nil || e == nil {
		t.Fatalf("the sender's mempool entry of %s: %+v, %v", txid, e, err)
	}
	return (e.ModifiedFee+e.Size-1)/e.Size + 10
}

// heldOut has the peer mine one block and requires it to leave every id out
// while the sender's mempool still holds each.
func (s *swapPair) heldOut(t *testing.T, what string, ids ...string) {
	t.Helper()
	block := s.peerMines(t)
	for _, id := range ids {
		if slices.Contains(block, id) {
			t.Fatalf("%s: %s is in the block the peer mined at height %d, which the lane should have held it out of", what, id, s.peer.height())
		}
		if !inMempool(s.sender, id) {
			t.Fatalf("%s: the sender's mempool no longer holds %s", what, id)
		}
	}
}

// minedTogether has the peer mine one block and requires it to hold every id.
func (s *swapPair) minedTogether(t *testing.T, what string, ids ...string) {
	t.Helper()
	block := s.peerMines(t)
	for _, id := range ids {
		if !slices.Contains(block, id) {
			t.Fatalf("%s: %s is not in the block the peer mined at height %d (%d transactions)", what, id, s.peer.height(), len(block))
		}
	}
}

func TestAClaimHeldByAFullLaneIsMinedAfterItsChild(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	h := &holder{s: s, coins: s.splitCoins(t, 110, types.ShorsPerSOQ)}
	secret := sha256.Sum256([]byte("a claim held by a full lane"))
	terms := s.terms(secret, s.sender.height()+200)
	funded := s.fund(terms, s.coins[1], wait)
	s.peer.mine(s.hot, int(htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120))-1)
	s.level(t)

	// The claim at the default rate, to an address of the payee's signer.
	claim, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot, FeeRate: types.RecommendedFeeRate}, 6, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.reachesPeer(claim.TxID(), wait); !ok {
		t.Fatalf("the claim did not reach the peer")
	}
	above := s.stepAbove(t, claim.TxID())
	n := h.fill(t, above)
	s.heldOut(t, fmt.Sprintf("a claim at the default rate under a lane of %d payments at %d shors a vB", n, above), claim.TxID())

	// The holder keeps the lane full. The claim's output holds 0.01 SOQ, so the
	// child takes one more output of the payee's signer.
	h.fill(t, above)
	child, err := htlc.Raise(ctx, s.sender.rpc, s.party(s.payee), terms, claim, htlc.Raising{Inputs: h.coins[:1]}, nil)
	if err != nil {
		t.Fatalf("Raise of the held claim: %v", err)
	}
	if _, ok := s.reachesPeer(child.TxID(), wait); !ok {
		t.Fatalf("the child did not reach the peer\n%s", s.peerLog(child.TxID()))
	}
	s.minedTogether(t, "the claim and its child", claim.TxID(), child.TxID())
	if left := int64(terms.Params.LockHeight) - s.peer.height(); left <= 0 {
		t.Fatalf("the claim was mined %d blocks past the lock height", -left)
	}
	childFee := claim.Outputs[0].Value + h.coins[0].Value - child.Outputs[0].Value
	t.Logf("the claim pays %d and its child %d, for %d and %d virtual bytes", funded.Value-claim.Outputs[0].Value, childFee, claim.VSize(), child.VSize())
}

func TestARefundHeldByAFullLaneIsMinedAfterItsReplacement(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const wait = 60 * time.Second
	h := &holder{s: s, coins: s.splitCoins(t, 110, types.ShorsPerSOQ)}
	secret := sha256.Sum256([]byte("a refund held by a full lane"))
	lock := s.sender.height() + 100
	// A contract of 1 SOQ: a refund has one input, and a refund of
	// htlc.MinAmount can be replaced up to 1,005 shors a vB only.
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
	above := s.stepAbove(t, refund.TxID())
	h.fill(t, above)
	s.heldOut(t, fmt.Sprintf("a refund at the default rate under a lane at %d shors a vB", above), refund.TxID())

	h.fill(t, above)
	replaced, err := htlc.Raise(ctx, s.sender.rpc, s.party(s.payer), terms, refund, htlc.Raising{}, nil)
	if err != nil {
		t.Fatalf("Raise of the held refund: %v", err)
	}
	if inMempool(s.sender, refund.TxID()) {
		t.Fatalf("the sender still holds the refund it replaced")
	}
	if _, ok := s.reachesPeer(replaced.TxID(), wait); !ok {
		t.Fatalf("the replacement did not reach the peer\n%s", s.peerLog(replaced.TxID()))
	}
	s.minedTogether(t, "the replacement refund", replaced.TxID())
	if fee := funded.Value - replaced.Outputs[0].Value; fee <= funded.Value-refund.Outputs[0].Value {
		t.Errorf("the replacement pays %d, no more than the refund it replaced", fee)
	}
}

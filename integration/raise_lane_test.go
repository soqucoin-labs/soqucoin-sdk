//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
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
// holds a transaction and its descendants at: their fees over their virtual
// size, rounded up, and 10 shors a vB (soqucoin src/miner.cpp, LaneFeeRate).
// For a claim with a child that is the rate of the two together. A claim at a
// rate given pays it for its largest relayed form, so the form it is built in
// pays more: a claim at 1,000 shors a vB pays 1,199 for the size the node
// holds.
func (s *swapPair) stepAbove(t *testing.T, txid string) int64 {
	t.Helper()
	e, err := s.sender.rpc.GetMempoolEntry(context.Background(), txid)
	if err != nil || e == nil {
		t.Fatalf("the sender's mempool entry of %s: %+v, %v", txid, e, err)
	}
	return (e.DescendantFees+e.DescendantSize-1)/e.DescendantSize + 10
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

	// The holder keeps the lane full. The child takes one more output of the
	// payee's signer only when the claim's output cannot pay it.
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
	childFee := claim.Outputs[0].Value - child.Outputs[0].Value
	if len(child.Inputs) > 1 {
		childFee += h.coins[0].Value
	}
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
	// htlc.MinAmount can be replaced up to 2,010 shors a vB only.
	terms := s.terms(secret, lock)
	terms.Amount = types.ShorsPerSOQ
	terms.Line30 = terms.Amount
	funded, funding, err := htlc.Fund(ctx, s.sender.rpc, s.party(s.payer), terms,
		htlc.Funding{Inputs: []types.UTXO{s.coins[1]}, ChangeAddress: s.hot, FeeRate: types.RecommendedFeeRate, First: true}, nil)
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

// The regtest case of Phase D's item 4: a claim at the default rate with the
// lane kept full to the lock height by a sender that bids one step above it,
// and above its child after every raise. Raised at no rate in each block, the
// claim pays the node's estimate. In the last htlc.BulkBlocks blocks a raise
// at no rate takes htlc.BulkFeeRate, and the claim and its child pay at most
// the contract amount, htlc.MinAmount, far below the bulk rate for the two:
// the raise pays it, or refuses with htlc.ErrRaiseCap when the node asks more
// of the child it would replace. The payee then gives the bulk rate, the lane no longer holds the
// claim, and it is mined before the lock height. A contract of a higher value
// is no case here: a default producer fills its priority area by coin age
// before the lane, and takes such a claim there.
func TestAClaimUnderALaneKeptFullIsRaisedAndMinedBeforeTheLockHeight(t *testing.T) {
	s := startSwapPair(t)
	ctx := context.Background()
	const (
		wait      = 60 * time.Second
		inclusion = htlc.BulkBlocks + 3 // two raises at the estimate, then the bulk rate
		depth     = 30                  // htlc.MinDepth of the pair's terms
	)
	h := &holder{s: s, coins: s.splitCoins(t, 210, types.ShorsPerSOQ)}
	secret := sha256.Sum256([]byte("a claim under a lane kept full"))
	lock := s.sender.height() + 2*depth + inclusion
	terms := s.terms(secret, lock)
	if d := htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120); d != depth {
		t.Fatalf("the pair's terms wait %d confirmations, want %d", d, depth)
	}
	funded := s.fund(terms, s.coins[1], wait)
	if at, claimAt := s.peer.height(), lock-depth-inclusion; at < claimAt {
		s.peer.mine(s.hot, int(claimAt-at))
	}
	s.level(t)

	claim, err := htlc.Claim(ctx, s.sender.rpc, s.party(s.payee), terms, funded.TxID, funded.Vout, secret,
		htlc.Spend{PayToAddress: s.hot}, inclusion, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.reachesPeer(claim.TxID(), wait); !ok {
		t.Fatalf("the claim did not reach the peer")
	}
	above := s.stepAbove(t, claim.TxID())
	h.fill(t, above)
	s.heldOut(t, fmt.Sprintf("the claim at the default rate under a lane at %d shors a vB", above), claim.TxID())

	// The payee names a coinbase output of its signer's, which the child takes
	// when the claim's output cannot pay it.
	extra := []types.UTXO{s.coins[2]}
	// The node's estimate is read from its mempool, where the holder has not
	// bid again yet after a block: a raise at the estimate can find the claim
	// and its child already at it (htlc.ErrRaised), and the child stays.
	var child *tx.Transaction
	for {
		tip := s.sender.height()
		raised, err := htlc.Raise(ctx, s.sender.rpc, s.party(s.payee), terms, claim, htlc.Raising{Inputs: extra}, nil)
		switch {
		case err == nil:
			child = raised
			if _, ok := s.reachesPeer(child.TxID(), wait); !ok {
				t.Fatalf("the child at tip %d did not reach the peer\n%s", tip, s.peerLog(child.TxID()))
			}
		case errors.Is(err, htlc.ErrRaised) && child != nil && lock-tip-depth > htlc.BulkBlocks:
			t.Logf("tip %d: %v", tip, err)
		case errors.Is(err, htlc.ErrRaiseCap) && child != nil && lock-tip-depth <= htlc.BulkBlocks:
			t.Logf("tip %d: %v", tip, err)
		default:
			t.Fatalf("Raise at tip %d, lock height %d: %v", tip, lock, err)
		}
		pays := s.stepAbove(t, claim.TxID()) - 10
		if lock-tip-depth <= htlc.BulkBlocks {
			e, err := s.sender.rpc.GetMempoolEntry(ctx, claim.TxID())
			if err != nil || e == nil {
				t.Fatalf("the sender's mempool entry of the claim: %+v, %v", e, err)
			}
			t.Logf("tip %d, %d blocks before the depth below the lock height: at no rate the claim and its child pay %d shors for %d virtual bytes",
				tip, lock-tip-depth, e.DescendantFees, e.DescendantSize)
			if e.DescendantFees > terms.Amount {
				t.Fatalf("at no rate in the last blocks the claim and its child pay %d, more than the contract amount %d", e.DescendantFees, terms.Amount)
			}
			child, err = htlc.Raise(ctx, s.sender.rpc, s.party(s.payee), terms, claim, htlc.Raising{FeeRate: htlc.BulkFeeRate, Bulk: true, Inputs: extra}, nil)
			if err != nil {
				t.Fatalf("Raise at the bulk rate given at tip %d: %v", tip, err)
			}
			if _, ok := s.reachesPeer(child.TxID(), wait); !ok {
				t.Fatalf("the child at the bulk rate did not reach the peer\n%s", s.peerLog(child.TxID()))
			}
			break
		}
		above = pays + 10
		h.fill(t, above)
		s.heldOut(t, fmt.Sprintf("tip %d: the claim and its child at the estimate under a lane at %d shors a vB", tip, above), claim.TxID(), child.TxID())
	}
	h.fill(t, above)
	s.minedTogether(t, "the claim and its child at the bulk rate", claim.TxID(), child.TxID())
	if left := lock - s.peer.height(); left <= 0 {
		t.Fatalf("the claim was mined %d blocks past the lock height", -left)
	}
}

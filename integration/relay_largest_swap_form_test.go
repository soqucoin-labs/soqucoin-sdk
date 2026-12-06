//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The largest form a node relays of a claim and of a refund of a contract of
// htlc.MinAmount. The builders return each spend with the key item as the
// raw key, 1,312 bytes, and the trailer as 0x00 and the key, 1,313 bytes;
// here the key item is put in place as 0x00 and the key, and the trailer at
// 2,421 bytes. The transaction id
// does not change. The sender must take that form, both nodes must size it as
// the SDK does, and it must reach the peer's mempool and be in the next block
// the peer mines with a default miner's settings.

// mempoolVSize returns the virtual size a node's mempool gives a transaction:
// the field size of getmempoolentry (soqucoin src/rpc/blockchain.cpp:361,
// 384).
func mempoolVSize(t *testing.T, n *node, txid string) int64 {
	t.Helper()
	raw, err := n.rpc.Call(context.Background(), "getmempoolentry", txid)
	if err != nil {
		t.Fatalf("getmempoolentry %s: %v", txid, err)
	}
	var e struct {
		Size *int64 `json:"size"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Size == nil {
		t.Fatalf("getmempoolentry %s: no size in %s (%v)", txid, raw, err)
	}
	return *e.Size
}

// largestRelayedForm returns a copy of spend with its key item as 0x00 and
// the key and its trailer at the length of a signature item.
func largestRelayedForm(t *testing.T, spend *tx.Transaction) *tx.Transaction {
	t.Helper()
	items := spend.Inputs[0].WitnessData
	if len(items[1]) != types.PublicKeySize {
		t.Fatalf("the built key item is %d bytes, want the raw key, %d", len(items[1]), types.PublicKeySize)
	}
	large := make([][]byte, len(items))
	copy(large, items)
	large[1] = append([]byte{0x00}, items[1]...)
	large[len(large)-1] = append([]byte{0x00}, make([]byte, types.SignatureSize)...)
	in := spend.Inputs[0]
	in.WitnessData = large
	out := *spend
	out.Inputs = []tx.TxInput{in}
	if out.TxID() != spend.TxID() {
		t.Fatalf("the largest form has transaction id %s, the built spend %s", out.TxID(), spend.TxID())
	}
	return &out
}

func TestLargestRelayedFormOfASwapSpendIsRelayedAndMined(t *testing.T) {
	const wait = 60 * time.Second
	for _, c := range []struct {
		name  string
		vsize int64 // the largest relayed form, a lock height from 128 to 32,767
		fee   int64 // vsize and the margin, at types.RecommendedFeeRate
	}{
		{"claim", 1_674, 1_675_000},
		{"refund", 1_666, 1_667_000},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startSwapPair(t)
			secret := sha256.Sum256([]byte("the largest relayed form, " + c.name))
			lock := s.sender.height() + 100
			if lock < 128 || lock >= 32_768 {
				t.Fatalf("the lock height is %d, and the figures hold from 128 to 32,767", lock)
			}
			terms := s.terms(secret, lock)
			funded := s.fund(terms, s.coins[0], wait)

			_, dest := newKey(t)
			var spend *tx.Transaction
			var err error
			if c.name == "claim" {
				s.peer.mine(s.hot, int(htlc.MinDepth(terms.Amount, terms.Line30, terms.Line120))-1)
				s.level(t)
				spend, err = htlc.BuildClaim(terms.Params, funded, secret, dest, types.RecommendedFeeRate, s.all, s.payee)
			} else {
				if at := s.peer.height(); at < lock {
					s.peer.mine(s.hot, int(lock-at))
				}
				s.level(t)
				spend, err = htlc.BuildRefund(terms.Params, funded, dest, types.RecommendedFeeRate, s.all, s.payer)
			}
			if err != nil {
				t.Fatalf("building the %s at types.RecommendedFeeRate: %v", c.name, err)
			}
			if fee := funded.Value - spend.Outputs[0].Value; fee != c.fee {
				t.Fatalf("the %s pays %d shors, want %d", c.name, fee, c.fee)
			}

			large := largestRelayedForm(t, spend)
			if got := large.VSize(); got != c.vsize {
				t.Fatalf("the SDK sizes the largest form of the %s at %d virtual bytes, want %d", c.name, got, c.vsize)
			}
			if _, err := s.sender.rpc.SendRawTransaction(context.Background(), large.SerializeHex()); err != nil {
				t.Fatalf("the sender refused the largest form of the %s: %v", c.name, err)
			}
			if got := mempoolVSize(t, s.sender, large.TxID()); got != c.vsize {
				t.Fatalf("the sender sizes the largest form of the %s at %d virtual bytes, the SDK at %d", c.name, got, c.vsize)
			}
			if _, ok := s.reachesPeer(large.TxID(), wait); !ok {
				t.Fatalf("the largest form of the %s %s is in the sender's mempool and did not reach the peer's in %s\nthe peer's log:\n%s",
					c.name, large.TxID(), wait, s.peerLog(large.TxID()))
			}
			if got := mempoolVSize(t, s.peer, large.TxID()); got != c.vsize {
				t.Fatalf("the peer sizes the largest form of the %s at %d virtual bytes, the SDK at %d", c.name, got, c.vsize)
			}
			s.minedByPeer(t, "the largest form of the "+c.name, large.TxID())
		})
	}
}

// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// relayedLastItemSizes are the lengths a node's relay rule takes for the last
// witness item of a spend of the contract: 80 bytes or less, or exactly the
// length of a public key or of a signature, each with or without its one
// extra byte (soqucoin src/policy/policy.cpp:335-342 and
// src/policy/policy.h:83-87 at f0b9c1988). Consensus asks only that the item
// is not empty and begins 0x00.
var relayedLastItemSizes = []int{1, 80, 1312, 1313, 2420, 2421}

// The last witness item of a spend is under no signature and is not part of
// the transaction id, so the same transaction can reach a node with any of
// the lengths above in that place. A node keeps the copy it received first,
// and a block producer with default settings takes a transaction only when
// its fee covers types.RecommendedFeeRate for the virtual size of that copy.
//
// A claim or a refund built at types.RecommendedFeeRate, the default rate of
// cmd/soq-htlc, therefore pays that rate for every length a node relays.
func TestSpendAtTheRecommendedRatePaysItForEveryRelayedLastItem(t *testing.T) {
	w := newWorld(t)
	claim, err := BuildClaim(w.p, w.funded, w.preimage, w.payee.addr, types.RecommendedFeeRate, w.m, w.payee.addr)
	if err != nil {
		t.Fatalf("BuildClaim: %v", err)
	}
	refund, err := BuildRefund(w.p, w.funded, w.payer.addr, types.RecommendedFeeRate, w.m, w.payer.addr)
	if err != nil {
		t.Fatalf("BuildRefund: %v", err)
	}
	for _, c := range []struct {
		name string
		tr   *tx.Transaction
	}{{"claim", claim}, {"refund", refund}} {
		fee := testFundedValue - c.tr.Outputs[0].Value
		for _, size := range relayedLastItemSizes {
			relayed := clone(c.tr)
			items := relayed.Inputs[0].WitnessData
			items[len(items)-1] = make([]byte, size) // begins 0x00
			if relayed.TxID() != c.tr.TxID() {
				t.Fatalf("%s: the last witness item changed the transaction id", c.name)
			}
			if floor := relayed.VSize() * types.RecommendedFeeRate; fee < floor {
				t.Errorf("%s with a last witness item of %d bytes: %d virtual bytes need %d shors at %d a virtual byte, and the fee is %d",
					c.name, size, relayed.VSize(), floor, types.RecommendedFeeRate, fee)
			}
		}
	}
}

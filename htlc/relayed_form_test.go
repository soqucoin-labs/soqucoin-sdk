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
// extra byte (soqucoin src/policy/policy.cpp:334-342 and
// src/policy/policy.h:83-87 at 90c5a545e). Consensus asks only that the item
// is not empty and begins 0x00.
var relayedLastItemSizes = []int{1, 80, 1312, 1313, 2420, 2421}

// The last witness item of a spend can take any of the lengths above while
// the transaction id and the signature stay the same, so the same transaction
// can reach a node with any of them in that place. The key item can change
// length too: the node
// takes it as the raw 1,312-byte key or as 0x00 and the key, 1,313 bytes, and
// hashes the key without the byte (src/script/interpreter.cpp,
// OP_CHECKDILITHIUMKEYHASH). A node keeps the copy it received first, and a
// block producer with default settings takes a transaction only when its fee
// covers types.RecommendedFeeRate for the virtual size of that copy.
//
// A claim or a refund therefore pays the rate it was built at for every form
// a node relays, at every lock height: the script holds the lock height in
// one to four bytes, and the claim's largest form crosses a virtual byte at
// 32,768.
func TestSpendAtTheRecommendedRatePaysItForEveryRelayedLastItem(t *testing.T) {
	w := newWorld(t)
	for _, lock := range []Height{w.p.LockHeight, 32_767, 32_768, MaxLockHeight} {
		p := w.p
		p.LockHeight = lock
		for _, rate := range []int64{1, types.RecommendedFeeRate, 3_001} {
			claim, err := BuildClaim(p, w.funded, w.preimage, w.payee.addr, rate, w.m, w.payee.addr)
			if err != nil {
				t.Fatalf("BuildClaim at lock height %d and %d shors a vB: %v", lock, rate, err)
			}
			refund, err := BuildRefund(p, w.funded, w.payer.addr, rate, w.m, w.payer.addr)
			if err != nil {
				t.Fatalf("BuildRefund at lock height %d and %d shors a vB: %v", lock, rate, err)
			}
			for _, c := range []struct {
				name string
				tr   *tx.Transaction
			}{{"claim", claim}, {"refund", refund}} {
				fee := testFundedValue - c.tr.Outputs[0].Value
				key := c.tr.Inputs[0].WitnessData[1]
				for _, keyItem := range [][]byte{key, append([]byte{0x00}, key...)} {
					for _, size := range relayedLastItemSizes {
						relayed := clone(c.tr)
						items := relayed.Inputs[0].WitnessData
						items[1] = keyItem
						items[len(items)-1] = make([]byte, size) // begins 0x00
						if relayed.TxID() != c.tr.TxID() {
							t.Fatalf("%s: the key item or the last witness item changed the transaction id", c.name)
						}
						if floor := relayed.VSize() * rate; fee < floor {
							t.Errorf("%s at lock height %d with a key item of %d bytes and a last witness item of %d bytes: %d virtual bytes need %d shors at %d a virtual byte, and the fee is %d",
								c.name, lock, len(keyItem), size, relayed.VSize(), floor, rate, fee)
						}
					}
				}
			}
		}
	}
}

// largestForm returns a copy of a spend with the key item and the trailer at
// the largest lengths a node relays, the form whose size the builders' fee
// pays for.
func largestForm(tr *tx.Transaction) *tx.Transaction {
	c := clone(tr)
	items := c.Inputs[0].WitnessData
	items[1] = append([]byte{0x00}, items[1]...)
	items[len(items)-1] = make([]byte, types.SignatureSize+1)
	return c
}

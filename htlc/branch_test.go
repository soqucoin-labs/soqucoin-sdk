// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// put returns the witness with one item replaced.
func put(items [][]byte, at int, item []byte) [][]byte {
	out := slices.Clone(items)
	out[at] = item
	return out
}

// The attack on the branch is a spend whose branch and whose secret disagree.
// No signature covers the trailer and consensus reads its first byte alone, so
// a refund whose trailer is a secret that begins 0x00 is valid in a block; the
// selector of a refund in a block is any item that reads as false. Each shows
// the secret to SecretFromWitness and is a refund by its key.
func TestTheBranchIsReadFromTheKeyAndNotFromTheSecret(t *testing.T) {
	b := newBench(t)
	claim, refund := b.claim(t).Inputs[0].WitnessData, b.refund(t).Inputs[0].WitnessData
	asTrailer, asSelector := [32]byte{0x00, 0x5e}, [32]byte{31: 0x80}
	trailer, selector, oneKey, hashAsKey := b.p, b.p, b.p, b.p
	trailer.Hash, selector.Hash = sha256.Sum256(asTrailer[:]), sha256.Sum256(asSelector[:])
	oneKey.PayerKeyHash = oneKey.PayeeKeyHash
	hashAsKey.PayerKeyHash = b.p.Hash // the payer set its key hash to the hash of the secret
	prefixed := func(key []byte) []byte { return append([]byte{0x00}, key...) }
	for name, c := range map[string]struct {
		items  [][]byte
		p      Params
		refund bool
		secret *[32]byte
	}{
		"a claim as built":                                           {claim, b.p, false, &b.preimage},
		"a refund as built":                                          {refund, b.p, true, nil},
		"a refund whose trailer is the secret":                       {put(refund, 4, asTrailer[:]), trailer, true, &asTrailer},
		"a refund whose selector is the secret":                      {put(refund, 2, asSelector[:]), selector, true, &asSelector},
		"a refund with 0x00 before its key":                          {put(refund, 1, prefixed(refund[1])), b.p, true, nil},
		"a claim with 0x00 before its key":                           {put(claim, 1, prefixed(claim[1])), b.p, false, &b.preimage},
		"a claim with another true selector":                         {put(claim, 3, []byte{0x00, 0x02}), b.p, false, &b.preimage},
		"a claim, the payer's key hash being the hash of the secret": {claim, hashAsKey, false, &b.preimage},
		"a claim of a contract with one key":                         {claim, oneKey, false, &b.preimage},
		"a refund of a contract with one key":                        {put(refund, 1, claim[1]), oneKey, true, nil},
	} {
		got, err := RefundFromWitness(c.items, c.p)
		if err != nil || got != c.refund {
			t.Errorf("%s: refund %v, %v; want %v", name, got, err, c.refund)
		}
		secret, err := SecretFromWitness(c.items, c.p)
		if (c.secret == nil) != errors.Is(err, ErrNoSecret) || (c.secret != nil && secret != *c.secret) {
			t.Errorf("%s: secret %x, %v", name, secret, err)
		}
	}
	for name, items := range map[string][][]byte{
		"no item":                              nil,
		"a selector, a script and a trailer":   refund[2:],
		"a refund under the claim key":         put(refund, 1, claim[1]),
		"a claim under the refund key":         put(claim, 1, refund[1]),
		"a key one byte short":                 put(refund, 1, refund[1][1:]),
		"a key behind another byte than 0x00":  put(refund, 1, append([]byte{0x01}, refund[1]...)),
		"a key behind two bytes":               put(refund, 1, append([]byte{0x00, 0x00}, refund[1]...)),
		"a claim with another item for secret": put(claim, 2, make([]byte, 32)),
		"a claim with a secret one byte short": put(claim, 2, b.preimage[1:]),
		"the secret where a refund's key goes": put(refund, 1, b.preimage[:]),
	} {
		p := b.p
		if name == "the secret where a refund's key goes" {
			p = hashAsKey
		}
		if got, err := RefundFromWitness(items, p); !errors.Is(err, ErrNoBranch) || got {
			t.Errorf("%s: refund %v, %v; want ErrNoBranch", name, got, err)
		}
	}
}

// FindSpend and FindWaiting name the branch beside the secret, and name no
// spend whose branch they cannot read. FindSecret and WaitingSecret answer as
// before: the secret by its hash, whatever the branch.
func TestFindSpendAndFindWaitingNameTheBranch(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	claim, refund := b.claim(t), b.refund(t)
	secret := [32]byte{0x00, 0x5e}
	p := b.p
	p.Hash = sha256.Sum256(secret[:])
	carries := put(refund.Inputs[0].WitnessData, 4, secret[:])
	neither := put(carries, 1, claim.Inputs[0].WitnessData[1])
	b.node.info.Blocks, b.node.info.Headers = 6, 6
	in := func(items [][]byte) {
		b.node.blocks = map[int64]string{5: block(), 6: block([3]any{refund.TxID(), b.funded, items})}
	}
	in(carries)
	hash6, _ := b.node.GetBlockHash(ctx, 6)
	if s, err := FindSpend(ctx, b.node, p, b.funded.TxID, b.funded.Vout, 5); err != nil || s != (Spent{TxID: refund.TxID(), Height: 6, Block: hash6, Secret: secret, Refund: true}) {
		t.Errorf("a refund whose trailer is the secret, in a block: %+v, %v", s, err)
	}
	in(claim.Inputs[0].WitnessData)
	if s, err := FindSpend(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout, 5); err != nil || s.Refund || s.Secret != b.preimage {
		t.Errorf("a claim in a block: %+v, %v", s, err)
	}
	in(neither)
	if s, err := FindSpend(ctx, b.node, p, b.funded.TxID, b.funded.Vout, 5); !errors.Is(err, ErrNoBranch) || s != (Spent{}) {
		t.Errorf("a spend that names neither key and shows the secret: %+v, %v; want ErrNoBranch and no spend", s, err)
	}
	if got, spender, err := FindSecret(ctx, b.node, p, b.funded.TxID, b.funded.Vout, 5); err != nil || got != secret || spender != refund.TxID() {
		t.Errorf("FindSecret of that spend: %x, %s, %v; want the secret", got, spender, err)
	}
	if s, err := FindSpend(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout, 5); !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || s != (Spent{}) {
		t.Errorf("a spend that names neither key and shows no secret: %+v, %v; want ErrNoBranch and no spend", s, err)
	}

	b.node.mempoolSpends = true
	waits := func(items [][]byte) {
		refund.Inputs[0].WitnessData = items
		b.node.spender = held(refund, testFundedValue-refund.Outputs[0].Value, false)
	}
	built := put(carries, 4, b.refund(t).Inputs[0].WitnessData[4])
	waits(carries)
	if s, err := FindWaiting(ctx, b.node, p, b.funded.TxID, b.funded.Vout); err != nil || s != (Spent{TxID: refund.TxID(), Secret: secret, Refund: true}) {
		t.Errorf("a refund whose trailer is the secret, waiting: %+v, %v", s, err)
	}
	waits(built)
	if s, err := FindWaiting(ctx, b.node, p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoSecret) || s != (Spent{TxID: refund.TxID(), Refund: true}) {
		t.Errorf("a refund that waits: %+v, %v", s, err)
	}
	waits(neither)
	if s, err := FindWaiting(ctx, b.node, p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoBranch) || s != (Spent{}) {
		t.Errorf("a waiting spend that names neither key and shows the secret: %+v, %v", s, err)
	}
	if got, spender, err := WaitingSecret(ctx, b.node, p, b.funded.TxID, b.funded.Vout); err != nil || got != secret || spender != refund.TxID() {
		t.Errorf("WaitingSecret of that spend: %x, %s, %v; want the secret", got, spender, err)
	}
	if s, err := FindWaiting(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || s != (Spent{}) {
		t.Errorf("a waiting spend that names neither key and shows no secret: %+v, %v", s, err)
	}
	b.node.spender = held(claim, testFundedValue-claim.Outputs[0].Value, false)
	if s, err := FindWaiting(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); err != nil || s != (Spent{TxID: claim.TxID(), Secret: b.preimage}) {
		t.Errorf("a claim that waits: %+v, %v", s, err)
	}
}

// A refund of the payer's that waits with the secret as its trailer is a
// refund: RefundAgain replaces it as it replaces any refund of the payer's,
// and names no claim.
func TestRefundAgainReplacesAWaitingRefundThatCarriesTheSecret(t *testing.T) {
	b, last := pastLock(t, types.RecommendedFeeRate)
	carried := *last
	carried.Inputs = []tx.TxInput{last.Inputs[0]}
	carried.Inputs[0].WitnessData = slices.Clone(last.Inputs[0].WitnessData)
	carried.Inputs[0].WitnessData[refundItems-1] = b.preimage[:]
	b.node.mempoolSpends = true
	b.node.spender = held(&carried, testFundedValue-last.Outputs[0].Value, false)
	if s, err := FindWaiting(context.Background(), b.node, b.p, b.funded.TxID, b.funded.Vout); err != nil || !s.Refund || s.Secret != b.preimage {
		t.Fatalf("FindWaiting: %+v, %v; want a refund that shows the secret", s, err)
	}
	refund, _, err := RefundAgain(context.Background(), b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep)
	if err != nil || refund == nil || errors.Is(err, ErrClaimWaiting) {
		t.Fatalf("RefundAgain over a refund that carries the secret: %v, %v; want a refund sent", refund != nil, err)
	}
}

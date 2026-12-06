// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A claim and a refund have one output each, and both builders hold it to
// tx.MinPaymentValue of its script, as the builders of package tx hold a
// payee's output: a node asks tx.SoftDustLimit more fee for an output below
// that limit before it takes a transaction from a peer. They refuse before
// the signer is asked: a claim that is signed and sent has shown the secret.
// Each case stands at the floor and one shor below it, at
// types.RecommendedFeeRate, where a claim pays 1,676,000 shors and a refund
// 1,667,000 at the lock height of the cases: the size of the largest form a
// node relays and the margin.
func TestASpendHoldsItsOutputToThePaymentFloor(t *testing.T) {
	w := newWorld(t)
	const rate = types.RecommendedFeeRate
	at := func(v int64) types.UTXO { u := w.funded; u.Value = v; return u }

	for _, c := range []struct {
		name  string
		fee   int64
		floor int64
		build func(funded types.UTXO, s tx.Signer) (*tx.Transaction, error)
	}{
		{"claim", 1_676_000, tx.MinPaymentValue(tx.ScriptP2WPKH(w.payee.kh[:])), func(funded types.UTXO, s tx.Signer) (*tx.Transaction, error) {
			return BuildClaim(w.p, funded, w.preimage, w.payee.addr, rate, s, w.payee.addr)
		}},
		{"refund", 1_667_000, tx.MinPaymentValue(tx.ScriptP2WPKH(w.payer.kh[:])), func(funded types.UTXO, s tx.Signer) (*tx.Transaction, error) {
			return BuildRefund(w.p, funded, w.payer.addr, rate, s, w.payer.addr)
		}},
	} {
		if c.floor != tx.SoftDustLimit {
			t.Fatalf("%s: the floor of its output is %d, want tx.SoftDustLimit %d", c.name, c.floor, tx.SoftDustLimit)
		}
		for _, left := range []int64{tx.DustThreshold, 500_000, c.floor - 1} {
			s := &counting{inner: w.m}
			tr, err := c.build(at(c.fee+left), s)
			if !errors.Is(err, tx.ErrBelowDust) || tr != nil || s.signs != 0 {
				t.Errorf("a %s that leaves %d: err = %v, transaction returned %v, %d signatures; want tx.ErrBelowDust before the signer is asked", c.name, left, err, tr != nil, s.signs)
			}
		}
		tr, err := c.build(at(c.fee+c.floor), w.m)
		if err != nil {
			t.Errorf("a %s that leaves the floor, %d: %v", c.name, c.floor, err)
			continue
		}
		if len(tr.Outputs) != 1 || tr.Outputs[0].Value != c.floor {
			t.Errorf("a %s of its fee, %d, and the floor: the output carries %d, want %d", c.name, c.fee, tr.Outputs[0].Value, c.floor)
		}
	}
}

// The script holds the lock height as a number of one to four bytes, so the
// size of a spend, and its fee, follow the lock height. The fee pays for the
// largest form a node relays: from lock height 32,768 the claim's is one
// virtual byte larger, and the refund's is the same at every lock height.
// MinAmount is the fee of the largest claim at MinAmountFeeRate and
// tx.SoftDustLimit: a claim of MinAmount builds at every lock height the
// terms allow at that rate, and from lock height 32,768 it leaves exactly the
// floor.
func TestTheFeeOfASpendFollowsTheLockHeight(t *testing.T) {
	w := newWorld(t)
	const rate = types.RecommendedFeeRate
	for _, c := range []struct {
		lock             Height
		claimFee, refund int64
	}{
		{1, 1_675_000, 1_667_000},
		{127, 1_675_000, 1_667_000},
		{128, 1_675_000, 1_667_000},
		{32_767, 1_675_000, 1_667_000},
		{32_768, 1_676_000, 1_667_000},
		{8_388_607, 1_676_000, 1_667_000},
		{8_388_608, 1_676_000, 1_667_000},
		{MaxLockHeight, 1_676_000, 1_667_000},
	} {
		p := w.p
		p.LockHeight = c.lock
		claim, err := BuildClaim(p, w.funded, w.preimage, w.payee.addr, rate, w.m, w.payee.addr)
		if err != nil {
			t.Fatalf("lock height %d: a claim: %v", c.lock, err)
		}
		if fee := w.funded.Value - claim.Outputs[0].Value; fee != c.claimFee {
			t.Errorf("lock height %d: a claim pays %d, want %d", c.lock, fee, c.claimFee)
		}
		refund, err := BuildRefund(p, w.funded, w.payer.addr, rate, w.m, w.payer.addr)
		if err != nil {
			t.Fatalf("lock height %d: a refund: %v", c.lock, err)
		}
		if fee := w.funded.Value - refund.Outputs[0].Value; fee != c.refund {
			t.Errorf("lock height %d: a refund pays %d, want %d", c.lock, fee, c.refund)
		}

		least := w.funded
		least.Value = MinAmount
		top := c.claimFee * MinAmountFeeRate / rate
		tr, err := BuildClaim(p, least, w.preimage, w.payee.addr, MinAmountFeeRate, w.m, w.payee.addr)
		if err != nil {
			t.Errorf("lock height %d: a claim of MinAmount at MinAmountFeeRate, whose fee is %d: %v; want it built", c.lock, top, err)
		} else if left := tr.Outputs[0].Value; left != MinAmount-top || (c.lock >= 32_768 && left != tx.SoftDustLimit) {
			t.Errorf("lock height %d: a claim of MinAmount at MinAmountFeeRate leaves %d; want %d, and exactly tx.SoftDustLimit, %d, from lock height 32,768", c.lock, left, MinAmount-top, tx.SoftDustLimit)
		}
		if tr, err := BuildRefund(p, least, w.payer.addr, rate, w.m, w.payer.addr); err != nil || tr.Outputs[0].Value != MinAmount-c.refund {
			t.Errorf("lock height %d: a refund of MinAmount: %v; want an output of %d", c.lock, err, MinAmount-c.refund)
		}
	}
}

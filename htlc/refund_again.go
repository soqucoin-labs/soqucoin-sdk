// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// ErrClaimWaiting marks a claim of the contract that waits in the node's
// mempool. The secret it shows is returned beside it, and nothing was sent.
var ErrClaimWaiting = errors.New("htlc: a claim of the contract waits in the node's mempool")

// RefundAgain sends a new refund of the contract's output. The payer calls it
// once a block, from the block after its first refund (Refund), until a
// refund is in a block at the depth. From the first block that spends the
// output it sends nothing and returns ErrNotFunded, each call while that
// block holds; FindSecret from the funding's height then names the spend: a
// claim shows the secret, and a refund is final at the depth. last is the
// refund the payer sent last, as Refund, RefundAgain or Raise returned it or
// as its record holds it, read back with tx.Deserialize.
// The outpoint is its input's. The party is the payer.
//
// A node announces a transaction to a peer once. A refund that a node
// dropped, because a spend that paid more took its place, is not announced
// again to a peer that has seen it, even when the payer's node takes it back.
// RefundAgain therefore sends a refund under a new id each time: it pays more
// than last, and more than any refund the node's mempool holds, by what the
// node asks of a replacement (replacementFloor). The fee is the rate of s, the
// node's estimate at none, and at least that floor. It rises by about 10
// shors a virtual byte a block. Every refund spends the one output, so the
// payer pays one refund's fee, at most the ceiling in force: the limits of
// package tx, or BulkFeeRate with s.Bulk. A refund above it is refused with
// tx.ErrFeeTooHigh, and nothing is sent.
//
// When a claim waits in the node's mempool, RefundAgain sends nothing and
// returns the secret it shows with ErrClaimWaiting. The secret is taken by
// its hash alone (SecretFromWitness). Claim the other chain with it at once.
// A refund of the payer's that waits and carries the secret is no claim
// (RefundFromWitness): it is replaced as any refund, and FindWaiting reads
// the secret it shows.
//
// Refused before the signer is asked: a last refund that is not one input,
// one output and the refund's witness (ErrSpendForm); a negative rate
// (tx.ErrInvalidAmount), before the node is asked; a last refund that
// VerifySpend refuses at the output's value; a party whose key is not the payer's
// (ErrWrongKey); a node on another chain or not synchronised; a tip below the
// lock height (ErrBeforeLockHeight); an output that neither the node's
// mempool nor its blocks hold unspent, with no spend of it waiting
// (ErrNotFunded): a block spends it, or the node holds no such output; a refund
// waiting on a funding no block holds yet (ErrShallow), which a later call
// replaces once a block holds it; an output with another script
// (ErrFundedOutput). A funding no block holds yet, with nothing waiting on it,
// is refunded as Refund refunds it. record, when set, receives the refund
// before it is sent.
func RefundAgain(ctx context.Context, node Node, party Party, p Params, last *tx.Transaction, s Spend, record Record) (*tx.Transaction, [32]byte, error) {
	if last == nil || len(last.Inputs) != 1 || len(last.Outputs) != 1 || len(last.Inputs[0].WitnessData) != refundItems {
		return nil, [32]byte{}, fmt.Errorf("%w: the last refund has one input, one output and a refund's witness", ErrSpendForm)
	}
	if s.FeeRate < 0 {
		return nil, [32]byte{}, fmt.Errorf("%w: fee rate %d shors/vB", tx.ErrInvalidAmount, s.FeeRate)
	}
	own, err := party.keyHash()
	if err != nil {
		return nil, [32]byte{}, err
	}
	if own != p.PayerKeyHash {
		return nil, [32]byte{}, fmt.Errorf("%w: the payer of the contract is not the party", ErrWrongKey)
	}
	script, err := p.OutputScript()
	if err != nil {
		return nil, [32]byte{}, err
	}
	info, err := chain(ctx, node, party.Network)
	if err != nil {
		return nil, [32]byte{}, err
	}
	if info.Blocks < int64(p.LockHeight) {
		return nil, [32]byte{}, fmt.Errorf("%w: tip %d, lock height %d", ErrBeforeLockHeight, info.Blocks, p.LockHeight)
	}

	// The waiting spend first: a claim's secret needs no fee estimate, and a
	// funding no block holds yet is no spent output.
	in := last.Inputs[0]
	funded := types.UTXO{TxID: displayID(in.TxID), Vout: in.Vout}
	waiting, t, index, err := mempoolSpend(ctx, node, funded.TxID, funded.Vout)
	if err != nil {
		return nil, [32]byte{}, notFundedOr(ctx, node, funded.TxID, funded.Vout, err)
	}
	if waiting != nil {
		if secret, err := SecretFromWitness(t.Inputs[index].WitnessData, p); err == nil {
			if refund, err := RefundFromWitness(t.Inputs[index].WitnessData, p); err != nil || !refund {
				return nil, secret, fmt.Errorf("%w: %s shows the secret; nothing was sent", ErrClaimWaiting, waiting.TxID)
			}
		}
	}

	// The output's value: with the mempool counted when nothing waits, as
	// Refund reads it, and from the blocks under a waiting refund.
	out, err := node.GetTxOut(ctx, funded.TxID, funded.Vout, waiting == nil)
	if err != nil {
		return nil, [32]byte{}, err
	}
	if out == nil && waiting != nil {
		return nil, [32]byte{}, fmt.Errorf("%w: no block holds the funding of %s:%d, and the refund %s waits on it", ErrShallow, funded.TxID, funded.Vout, waiting.TxID)
	}
	if out == nil {
		return nil, [32]byte{}, fmt.Errorf("%w: %s:%d was spent between two replies", rpc.ErrTransient, funded.TxID, funded.Vout)
	}
	if out.ScriptPubKey.Hex != hex.EncodeToString(script) {
		return nil, [32]byte{}, fmt.Errorf("%w: the script at %s:%d is not the one derived from the parameters", ErrFundedOutput, funded.TxID, funded.Vout)
	}
	funded.Value = out.Value
	spend := *last
	spend.Inputs = []tx.TxInput{in}
	spend.Inputs[0].ScriptPubKey, spend.Inputs[0].Value = script, out.Value
	if err := VerifySpend(&spend, p, out.Value); err != nil {
		return nil, [32]byte{}, err
	}
	rate, err := feeRate(ctx, node, s.FeeRate, s.Bulk)
	if err != nil {
		return nil, [32]byte{}, err
	}
	// Above last: a new id, and one no earlier refund had, since each paid
	// less than the one after it.
	priced, size := largestRelayedVSize(&spend)+tx.FeeMarginVBytes, spend.VSize()
	paid := out.Value - spend.Outputs[0].Value
	rate = max(rate, replacementFloor(paid, paid, size, priced, size))
	if waiting != nil {
		e := waiting.Entry
		rate = max(rate, replacementFloor(e.DescendantFees, e.ModifiedFee, e.Size, priced, size))
	}
	refund, err := buildSpend(p, funded, nil, s.PayToAddress, rate, s.Bulk, party.Signer, party.Address)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return refund, [32]byte{}, send(ctx, node, refund, record)
}

// WaitingSecret reads the spend of the outpoint that waits in the node's
// mempool and returns the secret its witness shows (SecretFromWitness) with
// the spend's id. A waiting spend that shows no secret, as a refund's does
// not, gives ErrNoSecret with the id; no waiting spend gives ErrNoSpend. A
// claim on a funding no block holds yet is read too. An output that neither
// the mempool nor the blocks hold unspent, with no spend of it waiting, gives
// ErrNotFunded: a block spends it, which FindSecret reads, or the node holds
// no such output.
//
// The secret is accepted by its hash alone, so a node cannot supply a wrong
// one. The answer is the node's mempool at one moment: a claim another node
// held, or one this node held and dropped, is not seen. The node's chain and
// its synchronisation are not asked. The transaction id is 64 hexadecimal
// digits (ErrOutpoint otherwise, before the node is asked).
func WaitingSecret(ctx context.Context, node Node, p Params, txid string, vout uint32) (secret [32]byte, spender string, err error) {
	s, _, err := waitingSpent(ctx, node, p, txid, vout)
	return s.Secret, s.TxID, err
}

// FindWaiting is WaitingSecret with the branch the waiting spend took
// (RefundFromWitness), with no error and beside ErrNoSecret. A waiting spend
// whose witness names neither key of the contract gives ErrNoBranch and names
// no spend, whether or not it shows the secret.
func FindWaiting(ctx context.Context, node Node, p Params, txid string, vout uint32) (Spent, error) {
	s, branch, err := waitingSpent(ctx, node, p, txid, vout)
	if branch != nil && (err == nil || errors.Is(err, ErrNoSecret)) {
		return Spent{}, fmt.Errorf("%w: %s", branch, s.TxID)
	}
	return s, err
}

// waitingSpent reads the spend that waits, with what RefundFromWitness
// refused of it as branch.
func waitingSpent(ctx context.Context, node Node, p Params, txid string, vout uint32) (s Spent, branch, err error) {
	if err := outpointID(txid); err != nil {
		return Spent{}, nil, err
	}
	waiting, t, index, err := mempoolSpend(ctx, node, txid, vout)
	if err != nil {
		return Spent{}, nil, notFundedOr(ctx, node, txid, vout, err)
	}
	if waiting == nil {
		return Spent{}, nil, fmt.Errorf("%w: no spend of %s:%d waits in the node's mempool", ErrNoSpend, txid, vout)
	}
	s.TxID = waiting.TxID
	s.Refund, branch = RefundFromWitness(t.Inputs[index].WitnessData, p)
	if s.Secret, err = SecretFromWitness(t.Inputs[index].WitnessData, p); err != nil {
		err = fmt.Errorf("%w: %s", err, waiting.TxID)
	}
	return s, branch, err
}

// notFundedOr returns ErrNotFunded for the error of mempoolSpend when the
// node's blocks do not hold the output unspent either: then neither its
// mempool nor its blocks hold it unspent, and no spend of it waits. The node answers the
// same for an output a block spends and for one no transaction it holds
// made, so the error names both. Every other error is returned as it is.
func notFundedOr(ctx context.Context, node Node, txid string, vout uint32, err error) error {
	if !errors.Is(err, rpc.ErrTransient) {
		return err
	}
	out, blocksErr := node.GetTxOut(ctx, txid, vout, false)
	if blocksErr != nil || out != nil {
		return err
	}
	return fmt.Errorf("%w: neither the node's blocks nor its mempool hold %s:%d unspent, and no spend of it waits: a block spends it, or the node holds no such output", ErrNotFunded, txid, vout)
}

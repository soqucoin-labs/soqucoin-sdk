// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// ErrNoSecret marks a witness that holds no 32-byte item hashing to the
// contract's hash, as the witness of a refund does not.
var ErrNoSecret = errors.New("htlc: the witness shows no secret of this contract")

// ErrNoBranch marks a witness that names neither key of the contract at the
// place where its script reads one. No spend of the contract that a node
// holds is such a witness.
var ErrNoBranch = errors.New("htlc: the witness names neither key of this contract where the script reads one")

// MinDepth returns the least number of confirmations a swap of the given
// amount waits for on Soqucoin, by the party's own two value lines in shors:
// 30 for an amount at or below line30, 120 at or below line120, and 288, the
// chain's reorganisation depth limit, for every other amount. A line of zero
// is not set, so with no lines every amount waits 288, the one depth the node
// itself enforces. A negative line, or line30 above a set line120, gives 288
// for every amount; Terms refuses such lines (ErrDepth). A party may wait
// longer and never less.
//
// The lines are the party's price of a reorganisation: below 288 a producer
// with enough of the hashrate can replace the funding's blocks, and a line
// says up to what value that bet is taken.
func MinDepth(amount, line30, line120 int64) int64 {
	if linesInvalid(line30, line120) {
		return types.MaxReorgDepth
	}
	switch {
	case line30 > 0 && amount <= line30:
		return 30
	case line120 > 0 && amount <= line120:
		return 120
	default:
		return types.MaxReorgDepth
	}
}

// linesInvalid reports a negative line, or line30 above a set line120.
func linesInvalid(line30, line120 int64) bool {
	return line30 < 0 || line120 < 0 || (line120 > 0 && line30 > line120)
}

// BuildFunding returns the unsigned transaction that pays amount to the
// contract's output from inputs, with the remainder above the fee to
// changeAddress. The contract is output 0. The inputs are payment outputs and
// are signed with Transaction.SignAll.
//
// Refused: parameters Validate refuses; a change address that is not a
// payment address (ErrDestination) or is of another network than the first
// input (ErrNetwork); and what tx.BuildSendTransaction refuses, among it
// inputs of more than one network, an amount below tx.MinPaymentValue of the
// output, a fee outside the limits of package tx and inputs worth less than
// the amount and the fee. A remainder below tx.MinPaymentValue of the change
// script is left to the fee, as there.
//
// The function builds in every state of the chain, as Params.OutputScript
// does, and cannot see whether the node runs the contract's script yet. Fund
// carries that check; a caller that broadcasts this transaction itself has
// made the check of Fund first.
func BuildFunding(p Params, inputs []types.UTXO, amount int64, changeAddress string, feeRate int64) (*tx.Transaction, error) {
	contract, err := p.OutputScript()
	if err != nil {
		return nil, err
	}
	change, err := address.ScriptFor(changeAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: change address: %w", ErrDestination, err)
	}
	if len(inputs) > 0 {
		if err := sameNetwork(changeAddress, inputs[0].Address); err != nil {
			return nil, fmt.Errorf("change address: %w", err)
		}
	}
	return tx.BuildSendTransaction(inputs, contract, amount, change, feeRate)
}

// sameNetwork refuses two addresses with different prefixes.
func sameNetwork(a, b string) error {
	ha, err := address.HRPOf(a)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	hb, err := address.HRPOf(b)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	if ha != hb {
		return fmt.Errorf("%w: prefix %q, want %q", ErrNetwork, ha, hb)
	}
	return nil
}

// SecretFromWitness returns the secret that the witness of a claim shows:
// the item of exactly 32 bytes whose SHA-256 is p.Hash, wherever it stands
// among the items. That comparison is the whole acceptance, so the result is
// the secret whoever supplied the items. A witness with no such item, as a
// refund's, gives ErrNoSecret.
func SecretFromWitness(items [][]byte, p Params) ([32]byte, error) {
	for _, item := range items {
		if len(item) == sha256.Size && sha256.Sum256(item) == p.Hash {
			return [32]byte(item), nil
		}
	}
	return [32]byte{}, ErrNoSecret
}

// RefundFromWitness reports which branch of the contract the witness of a
// spend took: true for the refund, false for the claim. The branch is read
// from the key, at the place where the script reads one: the witness ends in
// the selector, the witnessScript and the trailer, the key of a refund stands
// under the selector, and the key of a claim under the preimage, which stands
// there in a claim and nowhere else decides. A key is the raw public key, or
// 0x00 and the key, which the node hashes without the byte, and its SHA-256
// is p.PayerKeyHash for a refund and p.PayeeKeyHash for a claim. An item of
// another length is no key, so a preimage is never read as one. Neither the
// number of items nor the selector is read, and a secret elsewhere says
// nothing: no signature covers the trailer, and a refund whose trailer is the
// secret is a refund. A witness that names neither key gives ErrNoBranch.
func RefundFromWitness(items [][]byte, p Params) (bool, error) {
	names := func(at int, hash [32]byte) bool {
		if at < 0 {
			return false
		}
		key := items[at]
		if len(key) == types.PublicKeySize+1 && key[0] == 0x00 {
			key = key[1:]
		}
		return len(key) == types.PublicKeySize && sha256.Sum256(key) == hash
	}
	under := len(items) - 4 // the item under the selector
	switch {
	case names(under, p.PayerKeyHash):
		return true, nil
	case names(under-1, p.PayeeKeyHash) && len(items[under]) == sha256.Size && sha256.Sum256(items[under]) == p.Hash:
		return false, nil
	}
	return false, ErrNoBranch
}

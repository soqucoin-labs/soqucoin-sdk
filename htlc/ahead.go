// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The fee limit of a claim signed ahead. Its fee is fixed when it is signed,
// perhaps long before it is sent, so BuildClaimAhead may pay more than
// BuildClaim, which keeps the limits of package tx. At the size of this
// contract's claims the rate is reached first: LargestClaimVSize at
// MaxAheadFeeRate is 16.76 SOQ.
const (
	// MaxAheadFeeRate is in shors per virtual byte.
	MaxAheadFeeRate int64 = 1_000_000
	// MaxAheadFeeShors is for the whole transaction: 100 SOQ, the fee above
	// which a node refuses it (nodeMaxTxFee).
	MaxAheadFeeShors int64 = nodeMaxTxFee
)

// BuildClaimAhead is BuildClaim before the secret is known: the claim signed
// and finished but for the preimage item, which is empty. The signature does
// not cover that item, so AddSecret completes the claim without the key, and
// the transaction id stays the same. Until then no node accepts it, and
// VerifySpend refuses it.
//
// The fee is measured with the secret in place, as BuildClaim measures it, and
// held to MaxAheadFeeRate and MaxAheadFeeShors. The other refusals are those
// of BuildClaim. What is returned was checked in every point VerifySpend
// checks but the secret.
//
// Whoever holds the copy and learns the secret can send the claim. It pays
// payToAddress and nothing else, at the fee it was signed with.
func BuildClaimAhead(p Params, funded types.UTXO, payToAddress string, feeRate int64, signer tx.Signer, signerAddress string) (*tx.Transaction, error) {
	return signSpend(p, funded, new([32]byte), true, checkAheadFee, payToAddress, feeRate, signer, signerAddress)
}

// AddSecret returns the finished claim of a copy that BuildClaimAhead made for
// the contract p and the output funded. The copy itself is not changed. It may
// have been read back from its bytes, which hold neither the value nor the
// script of the output it spends: both are taken from the arguments, and the
// signature covers both.
//
// A secret that is not 32 bytes or does not hash to p.Hash is refused with
// ErrPreimage. Refused with ErrSpendForm: a copy of another form or of another
// contract, one that spends another output, one whose place for the secret is
// not empty, and one that has not exactly one output of 1 shor or more and no
// more than the funded value. A key that is not the payee's is refused with
// ErrWrongKey, and a signature that does not cover these terms with
// tx.ErrSignature. The claim is then checked with VerifySpend.
//
// The destination and the fee are not judged: they are in the output, and the
// signature fixes them.
func AddSecret(ahead *tx.Transaction, p Params, funded types.UTXO, secret []byte) (*tx.Transaction, error) {
	if len(secret) != sha256.Size || sha256.Sum256(secret) != p.Hash {
		return nil, ErrPreimage
	}
	if ahead == nil || len(ahead.Inputs) != 1 {
		return nil, fmt.Errorf("%w: want one input", ErrSpendForm)
	}
	outputScript, err := p.OutputScript()
	if err != nil {
		return nil, err
	}
	// AddInput reads the identifier and the value as it does for a builder.
	want := tx.NewTransaction()
	if err := want.AddInput(funded, outputScript); err != nil {
		return nil, fmt.Errorf("funded output: %w", err)
	}
	in := &ahead.Inputs[0]
	if in.TxID != want.Inputs[0].TxID || in.Vout != want.Inputs[0].Vout {
		return nil, fmt.Errorf("%w: the input does not spend the funded output", ErrSpendForm)
	}
	// Read from its bytes, the claim shares no slice with the copy.
	t, err := tx.Deserialize(ahead.Serialize())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSpendForm, err)
	}
	t.Inputs[0].Value, t.Inputs[0].ScriptPubKey, t.Inputs[0].Address = funded.Value, outputScript, in.Address
	if err := verifyAhead(t, p, funded.Value); err != nil {
		return nil, err
	}
	t.Inputs[0].WitnessData[secretItem] = bytes.Clone(secret)
	if err := VerifySpend(t, p, funded.Value); err != nil {
		return nil, err
	}
	return t, nil
}

// verifyAhead checks a claim signed ahead: what VerifySpend checks, with an
// empty item for the secret, and the one output, which VerifySpend leaves to
// its caller.
func verifyAhead(t *tx.Transaction, p Params, value int64) error {
	if err := verifySpend(t, p, value, true); err != nil {
		return err
	}
	if len(t.Outputs) != 1 {
		return fmt.Errorf("%w: %d outputs, want 1", ErrSpendForm, len(t.Outputs))
	}
	if paid := t.Outputs[0].Value; paid < 1 || paid > value {
		return fmt.Errorf("%w: the output pays %d of the %d shors spent", ErrSpendForm, paid, value)
	}
	return nil
}

// checkAheadFee applies the fee limit of a claim signed ahead.
func checkAheadFee(fee, feeRate int64) error {
	if feeRate > MaxAheadFeeRate {
		return fmt.Errorf("%w: fee rate %d shors/vB exceeds MaxAheadFeeRate %d", tx.ErrFeeTooHigh, feeRate, MaxAheadFeeRate)
	}
	if fee > MaxAheadFeeShors {
		return fmt.Errorf("%w: fee %d shors exceeds MaxAheadFeeShors %d", tx.ErrFeeTooHigh, fee, MaxAheadFeeShors)
	}
	return nil
}

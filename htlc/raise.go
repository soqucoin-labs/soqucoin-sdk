// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Errors of Raise.
var (
	// ErrNotWaiting marks a spend the node's mempool does not hold. Raise
	// sends no claim: the record of a claim that Claim held back has never
	// shown the secret. A payee whose secret the other chain already shows
	// sends a claim with ClaimPublicSecret, which replaces a waiting refund,
	// and raises it after.
	ErrNotWaiting = errors.New("htlc: the node's mempool does not hold the spend")

	// ErrRaised marks a waiting spend that already pays the rate asked: a
	// claim with its children in the mempool, or a refund.
	ErrRaised = errors.New("htlc: the waiting spend already pays the rate")

	// ErrSpent marks a contract output that a block already spends. The spend
	// is the waiting one when the block holds it: nothing is left to raise.
	ErrSpent = errors.New("htlc: a block spends the contract's output")

	// ErrDescendants marks a claim with more than one transaction below it in
	// the mempool. A node takes a replacement only at a higher rate than each
	// transaction it replaces, read alone (src/validation.cpp, the replacement
	// checks), and getmempoolentry gives the claim's descendants together, so
	// Raise replaces one child with no descendant of its own.
	ErrDescendants = errors.New("htlc: the mempool holds more than one transaction below the claim")

	// ErrNoReplacement marks a spend that waits in the mempool and that the
	// claim of ClaimPublicSecret cannot replace: it neither signals
	// replacement nor sets a lock time, or the claim cannot pay what the node
	// asks of a replacement within its ceiling and keep its output. Nothing
	// was sent.
	ErrNoReplacement = errors.New("htlc: the claim cannot replace the spend the mempool holds")

	// ErrRaiseCap marks a raise at no rate whose cap, the contract amount for
	// the spend and its child together, is below what the node takes as the
	// raise. Nothing was signed. A rate given by the caller is not capped.
	ErrRaiseCap = errors.New("htlc: a raise at no rate pays at most the contract amount, and the node asks more")
)

// leastSpendVSize is a bound below the virtual size of every spend of the
// contract: its witness holds a signature item and a key.
const leastSpendVSize = (signatureItemSize + types.PublicKeySize) / 4

// nodeMaxTxFee is the fee above which a node's sendrawtransaction refuses a
// transaction sent without allowhighfees (src/validation.h,
// DEFAULT_TRANSACTION_MAXFEE, RECOMMENDED_MIN_TX_FEE * 10000): 100 SOQ.
const nodeMaxTxFee = 100 * types.ShorsPerSOQ

// BulkBlocks is the count of last blocks of a claim's inclusion in which
// Raise at no rate pays BulkFeeRate: from the tip at which the lock height is
// depth + BulkBlocks blocks away, and on past the lock height. A producer of
// the default settings fills 3,000,000 weight a block, 750,000 virtual bytes,
// of which the standard lane is 50,000 (soqucoin src/policy/policy.h,
// DEFAULT_BLOCK_MAX_WEIGHT and DEFAULT_BLOCK_LANE_WEIGHT). Holding a claim
// that pays the bulk rate out of a block takes the other 700,000 at the bulk
// rate or above, 7,000 SOQ a block and 70,000 for the ten; the blocks before
// them, 20 of DefaultInclusion, pay the lane's rate when no sender does that.
const BulkBlocks int64 = 10

// childSequence is the sequence of every input of a child: it signals
// replacement, so a later raise replaces the child.
const childSequence uint32 = 0xfffffffd

// incrementalRelayRate is the node's -incrementalrelayfee in shors per
// virtual byte: a replacement pays at least the fees it replaces and this
// rate for its own size (src/policy/policy.h, DEFAULT_INCREMENTAL_RELAY_FEE,
// 0.0001 SOQ a kilobyte; src/validation.cpp, the replacement checks).
const incrementalRelayRate int64 = 10

// Raising is how Raise raises the fee of a waiting claim or refund.
type Raising struct {
	// FeeRate is the rate in shors per virtual byte that a claim and its
	// child pay together, or that the new refund pays. Zero takes the node's
	// estimate (Spend.FeeRate), and for a claim BulkFeeRate with Bulk in the
	// last BulkBlocks blocks; at zero the spend and its child pay at most the
	// contract amount together.
	FeeRate int64
	// Bulk raises the ceiling to BulkFeeRate, as Spend.Bulk does.
	Bulk bool
	// Inputs are payment outputs of keys the party's signer holds. A child
	// takes them, in order, only while the claim's output alone leaves less
	// than tx.MinPaymentValue after the child's fee.
	Inputs []types.UTXO
}

// Raise raises the fee of a claim or a refund of the party's own that waits
// in the node's mempool, and returns the transaction it sent.
//
// waiting is the spend as Claim or Refund returned it, or as its record holds
// it read back with tx.Deserialize. Its input is checked against the contract
// output as the chain holds it: the output must be unspent in a block
// (ErrSpent otherwise) and the spend must pass VerifySpend at the output's
// value. The node's mempool must hold the spend (ErrNotWaiting). Raise sends
// no claim the mempool does not hold.
//
// At no rate a claim is raised at the node's estimate until the tip leaves
// depth + BulkBlocks blocks before the lock height, and at BulkFeeRate from
// there on, past the lock height too: a block producer of the default
// settings takes a transaction at the bulk rate outside the standard lane. A
// claim in the mempool has shown its secret, so Raise has no margin. A refund
// at no rate is raised at the estimate. At no rate the spend and any child
// pay at most the contract amount together, Terms.Amount or the output's
// value if that is less: a payee whose claim is never mined loses that much.
// For a claim, a child that would pay more pays the amount less the claim's
// fee, and one whose share is below what the node takes as a child is refused
// with ErrRaiseCap. A refund pays its fee out of its one output: a rate that
// leaves less than tx.MinPaymentValue there is refused with tx.ErrBelowDust
// (tx.ErrInsufficientFunds when it leaves nothing), and a refund held at an
// amount equal to the output's value leaves less, so such a raise is refused
// that way. A refund whose amount is below what the node takes as the
// replacement is refused with ErrRaiseCap. Nothing is sent on a refusal. A
// rate the caller gives is not capped.
//
// A claim does not signal replacement, so Raise does not sign it again. It
// sends a child: a payment that spends the claim's one output, with
// Raising.Inputs where the output alone cannot pay, to the claim's own
// destination. The child pays the rate for its size and the claim's largest
// relayed size, less what the claim pays, so a block producer that selects by
// package takes the two at the rate. The child signals replacement. A child
// the mempool already holds is replaced: the new one pays at least its fees
// and incrementalRelayRate for its own size, and a higher rate. The party is
// the payee, and its signer must hold the key of the claim's destination
// (ErrDestination), which Claim requires.
//
// A refund signals replacement. Raise signs a new refund to the same
// destination at the rate, and at least at the rate that pays the fees it
// replaces and incrementalRelayRate for its size. The party is the payer.
//
// Refused before the signer is asked: terms Claim or Fund refuses; a spend in
// another form; a party whose key the spend does not name (ErrWrongKey); a
// node on another chain or not synchronised; a waiting spend that already
// pays the rate (ErrRaised); a rate of zero or below once the estimate is
// read (tx.ErrInvalidAmount) or above the ceiling (tx.ErrFeeTooHigh); and
// a child whose inputs cannot pay it (tx.ErrInsufficientFunds). record, when
// set, receives the transaction before it is sent.
func Raise(ctx context.Context, node Node, party Party, terms Terms, waiting *tx.Transaction, r Raising, record Record) (*tx.Transaction, error) {
	if waiting == nil || len(waiting.Inputs) != 1 || len(waiting.Outputs) != 1 {
		return nil, fmt.Errorf("%w: want one input and one output", ErrSpendForm)
	}
	claim := len(waiting.Inputs[0].WitnessData) == claimItems
	own, err := party.keyHash()
	if err != nil {
		return nil, err
	}
	if (claim && own != terms.Params.PayeeKeyHash) || (!claim && own != terms.Params.PayerKeyHash) {
		return nil, fmt.Errorf("%w: the spend is not the party's own", ErrWrongKey)
	}
	depth, script, err := terms.check()
	if err != nil {
		return nil, err
	}
	info, err := chain(ctx, node, party.Network)
	if err != nil {
		return nil, err
	}

	// The contract output as the chain holds it, and the spend against it.
	in := waiting.Inputs[0]
	funded := types.UTXO{TxID: displayID(in.TxID), Vout: in.Vout}
	out, err := node.GetTxOut(ctx, funded.TxID, funded.Vout, false)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("%w: %s:%d", ErrSpent, funded.TxID, funded.Vout)
	}
	if out.ScriptPubKey.Hex != hex.EncodeToString(script) {
		return nil, fmt.Errorf("%w: the script at %s:%d is not the one derived from the parameters", ErrFundedOutput, funded.TxID, funded.Vout)
	}
	funded.Value = out.Value
	spend := *waiting
	spend.Inputs = []tx.TxInput{in}
	spend.Inputs[0].ScriptPubKey, spend.Inputs[0].Value = script, out.Value
	if err := VerifySpend(&spend, terms.Params, out.Value); err != nil {
		return nil, err
	}

	entry, err := node.GetMempoolEntry(ctx, spend.TxID())
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotWaiting, spend.TxID())
	}
	// At no rate the spend and any child pay at most the contract amount
	// together, and never more than the output holds: a payee whose claim is
	// never mined loses that amount.
	limit := int64(math.MaxInt64)
	if r.FeeRate == 0 {
		limit = min(terms.Amount, out.Value)
	}
	if claim && r.FeeRate == 0 && int64(terms.Params.LockHeight)-info.Blocks-depth <= BulkBlocks {
		r.FeeRate, r.Bulk = BulkFeeRate, true
	}
	rate, err := feeRate(ctx, node, r.FeeRate, r.Bulk)
	if err != nil {
		return nil, err
	}
	// The rate is checked before any fee is computed from it: a rate above the
	// ceiling can overflow the products below.
	ceiling := tx.MaxFeeRateShorsPerVB
	if r.Bulk {
		ceiling = BulkFeeRate
	}
	if rate <= 0 {
		return nil, fmt.Errorf("%w: fee rate %d shors/vB", tx.ErrInvalidAmount, rate)
	}
	if rate > ceiling {
		return nil, fmt.Errorf("%w: fee rate %d shors/vB exceeds the ceiling %d", tx.ErrFeeTooHigh, rate, ceiling)
	}
	destination, err := spendDestination(party, spend.Outputs[0].ScriptPubKey, claim)
	if err != nil {
		return nil, err
	}

	// The size a block producer may hold the spend at: its largest relayed
	// form, or the size the node holds if that is larger.
	size := max(largestRelayedVSize(&spend)+tx.FeeMarginVBytes, entry.Size)
	paid := out.Value - spend.Outputs[0].Value
	var t *tx.Transaction
	if claim && entry.DescendantCount > 2 {
		return nil, fmt.Errorf("%w: %d transactions below the claim", ErrDescendants, entry.DescendantCount-1)
	}
	if claim {
		t, err = child(party, spend, destination, entry.DescendantFees-entry.ModifiedFee, entry.DescendantSize-entry.Size, size, paid, rate, ceiling, limit, r)
	} else {
		t, err = replacement(party, terms.Params, funded, destination, *entry, size, spend.VSize(), paid, rate, limit, r.Bulk)
	}
	if err != nil {
		return nil, err
	}
	return t, send(ctx, node, t, record)
}

// child builds and signs the payment that raises a waiting claim. children
// and childrenSize are the fees and virtual size of what the mempool holds
// below the claim, size the claim's size and paid its fee, ceiling the rate
// the two may pay together and limit the fee: a package that would pay more
// pays limit, and one whose limit is below what the node takes is refused
// (ErrRaiseCap).
func child(party Party, claim tx.Transaction, destination string, children, childrenSize, size, paid, rate, ceiling, limit int64, r Raising) (*tx.Transaction, error) {
	if paid+children >= rate*(size+childrenSize) {
		return nil, fmt.Errorf("%w: the claim and its children pay %d for %d virtual bytes, %d shors a vB asked", ErrRaised, paid+children, size+childrenSize, rate)
	}
	payTo := claim.Outputs[0].ScriptPubKey
	inputs := []types.UTXO{{TxID: claim.TxID(), Vout: 0, Value: claim.Outputs[0].Value, Address: destination}}
	for _, u := range r.Inputs {
		if err := sameNetwork(u.Address, party.Address); err != nil {
			return nil, fmt.Errorf("input %s:%d: %w", u.TxID, u.Vout, err)
		}
	}
	for n := 0; ; n++ {
		t := tx.NewTransaction()
		t.Version = tx.TxVersion
		var total int64
		for _, u := range append(inputs, r.Inputs[:n]...) {
			if u.Value <= 0 || u.Value > tx.MaxMoney-total {
				return nil, fmt.Errorf("%w: input %s:%d of %d shors, %d before it", tx.ErrInvalidAmount, u.TxID, u.Vout, u.Value, total)
			}
			spk, err := address.ScriptFor(u.Address)
			if err != nil {
				return nil, fmt.Errorf("%w: input %s:%d: %w", ErrDestination, u.TxID, u.Vout, err)
			}
			if err := t.AddInput(u, spk); err != nil {
				return nil, err
			}
			total += u.Value
		}
		for i := range t.Inputs {
			t.Inputs[i].Sequence = childSequence
		}
		t.AddOutput(0, payTo)
		own := t.VSize() + tx.FeeMarginVBytes
		if w := 4 * t.VSize(); w > tx.MaxTxLaneWeight {
			return nil, fmt.Errorf("%w: the child weighs %d with %d inputs, bound %d", tx.ErrTooHeavy, w, len(t.Inputs), tx.MaxTxLaneWeight)
		}
		fee := rate*(size+own) - paid
		least := int64(1)
		if childrenSize > 0 {
			// A replacement pays the fees it replaces and the relay increment
			// for its own size, at a higher rate than the child it replaces.
			least = max(children+incrementalRelayRate*own, children*own/childrenSize+1)
			fee = max(fee, least)
		}
		if fee < 1 {
			// A delta below zero on a waiting child can leave nothing owed:
			// the claim alone pays the rate.
			return nil, fmt.Errorf("%w: the claim pays %d and owes its child %d at %d shors a vB", ErrRaised, paid, fee, rate)
		}
		// A node relays no child below the relay floor for its own size.
		least = max(least, types.MinRelayFeeRate*own)
		fee = max(fee, least)
		if paid+fee > limit {
			if limit-paid < least {
				return nil, fmt.Errorf("%w: the claim and its child may pay %d, the claim pays %d and the node takes a child of %d virtual bytes at %d or more",
					ErrRaiseCap, limit, paid, own, least)
			}
			fee = limit - paid
		}
		// Past the ceiling rate a larger child can still be within it: the
		// fee a replacement owes grows with the child's size more slowly than
		// the ceiling does. The fee bounds grow with it, so they refuse at once.
		if paid+fee > ceiling*(size+own) {
			if n < len(r.Inputs) {
				continue
			}
			return nil, fmt.Errorf("%w: a child fee of %d for %d virtual bytes with the claim, above %d shors a vB with every input named", tx.ErrFeeTooHigh, fee, size+own, ceiling)
		}
		if (!r.Bulk && fee > tx.MaxFeeShors) || fee > nodeMaxTxFee {
			return nil, fmt.Errorf("%w: a child fee of %d for %d virtual bytes with the claim", tx.ErrFeeTooHigh, fee, size+own)
		}
		value := total - fee
		if value < tx.MinPaymentValue(payTo) {
			if n < len(r.Inputs) {
				continue
			}
			return nil, fmt.Errorf("%w: the claim's output and %d inputs hold %d, the child's fee is %d and its output must hold %d; name another output of the party's own key",
				tx.ErrInsufficientFunds, n, total, fee, tx.MinPaymentValue(payTo))
		}
		t.Outputs[0].Value = value
		if err := t.SignAll(party.Signer); err != nil {
			return nil, err
		}
		if err := t.VerifyAll(); err != nil {
			return nil, err
		}
		return t, nil
	}
}

// replacement builds and signs the refund that replaces a waiting one.
// waiting is the waiting refund's mempool entry, size the size it is priced
// at, own its size as recorded and paid its fee.
func replacement(party Party, p Params, funded types.UTXO, destination string, waiting rpc.MempoolEntry, size, own, paid, rate, limit int64, bulk bool) (*tx.Transaction, error) {
	if paid >= rate*size {
		return nil, fmt.Errorf("%w: the refund pays %d for %d virtual bytes, %d shors a vB asked", ErrRaised, paid, size, rate)
	}
	// The new refund has the waiting one's form and size, and pays at most
	// limit.
	floor := replacementFloor(waiting.DescendantFees, waiting.ModifiedFee, waiting.Size, size, own)
	rate = max(rate, floor)
	if top := limit / size; rate > top {
		if floor > top {
			return nil, fmt.Errorf("%w: the refund may pay %d, and the node takes its replacement at %d shors a vB for %d virtual bytes or more", ErrRaiseCap, limit, floor, size)
		}
		rate = top
	}
	return buildSpend(p, funded, nil, destination, rate, bulk, party.Signer, party.Address)
}

// replacementFloor returns the least rate, in shors per virtual byte of
// priced, at which a spend priced at priced virtual bytes and sent at own
// replaces a waiting one at a node (soqucoin src/validation.cpp, the
// replacement checks): its fee covers conflicting, the fees of the waiting
// spend and of what the mempool holds below it, and incrementalRelayRate for
// priced; and its fee for own is a higher rate than fee for size, the
// waiting spend's, compared as the node compares rates, in shors per 1,000
// virtual bytes rounded down. A waiting rate above BulkFeeRate, fees above
// tx.MaxMoney or a size below one give math.MaxInt64, which every ceiling
// refuses.
func replacementFloor(conflicting, fee, size, priced, own int64) int64 {
	if size < 1 || priced < 1 || own < 1 || conflicting > tx.MaxMoney || fee/size > BulkFeeRate {
		return math.MaxInt64
	}
	floor := (conflicting+priced-1)/priced + incrementalRelayRate
	old := fee/size*1000 + fee%size*1000/size
	byRate := ((old+1)*own + 999) / 1000 // the least fee for own above old
	return max(floor, (byRate+priced-1)/priced)
}

// spendDestination returns the address of the party's network whose script
// the spend pays. With own set it refuses a script the party's signer holds
// no key for: the child of a claim spends that output.
func spendDestination(party Party, script []byte, own bool) (string, error) {
	if len(script) != 34 || script[0] != 0x51 || script[1] != 0x20 {
		return "", fmt.Errorf("%w: the spend pays a script that is not a payment address", ErrDestination)
	}
	addr, err := address.Encode(party.Network.HRP, 1, script[2:])
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDestination, err)
	}
	if own {
		if err := signsFor(party.Signer, addr, script[2:]); err != nil {
			return "", fmt.Errorf("%w: %w", ErrDestination, err)
		}
	}
	return addr, nil
}

// signsFor refuses an address unless the key the signer gives for it hashes
// to the address's program: a signer may give its key for any address.
func signsFor(signer tx.Signer, addr string, program []byte) error {
	key, err := signer.PublicKeyFor(addr)
	if err != nil {
		return fmt.Errorf("the signer holds no key for %s: %w", addr, err)
	}
	hash, err := KeyHash(key)
	if err != nil {
		return fmt.Errorf("the signer's key for %s: %w", addr, err)
	}
	if !bytes.Equal(hash[:], program) {
		return fmt.Errorf("the signer's key for %s is not the key the address pays", addr)
	}
	return nil
}

// displayID returns a transaction id held in internal byte order as the node
// prints it.
func displayID(id [32]byte) string {
	b := make([]byte, len(id))
	for i := range id {
		b[i] = id[len(id)-1-i]
	}
	return hex.EncodeToString(b)
}

// largestRelayedVSize returns the virtual size of a claim or a refund with
// its key item and trailer at the largest lengths a node relays: the size
// BuildClaim and BuildRefund price.
func largestRelayedVSize(spend *tx.Transaction) int64 {
	large := *spend
	in := spend.Inputs[0]
	items := make([][]byte, len(in.WitnessData))
	copy(items, in.WitnessData)
	items[1] = make([]byte, relayedKeyItemSize)
	items[len(items)-1] = make([]byte, relayedTrailerSize)
	in.WitnessData = items
	large.Inputs = []tx.TxInput{in}
	return large.VSize()
}

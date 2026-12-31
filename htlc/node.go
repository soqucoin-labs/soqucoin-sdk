// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Node is what the functions of this file ask of a node. *rpc.Client
// satisfies it. The node is the party's own: its answers on the state of the
// chain are taken as given once it reports the party's network and that it is
// synchronised.
type Node interface {
	GetBlockchainInfo(ctx context.Context) (*rpc.BlockchainInfo, error)
	GetTxOut(ctx context.Context, txid string, vout uint32, includeMempool bool) (*rpc.TxOut, error)
	Broadcast(ctx context.Context, rawTxHex, txid string) (string, error)
	GetBlockHash(ctx context.Context, height int64) (string, error)
	GetBlock(ctx context.Context, hash string, verbosity int) (json.RawMessage, error)
	FeeRateShorsPerVB(ctx context.Context, confTarget int) (rpc.FeeEstimate, error)
	GetMempoolEntry(ctx context.Context, txid string) (*rpc.MempoolEntry, error)
	MempoolSpender(ctx context.Context, txid string, vout uint32, minSize int64) (*rpc.MempoolSpend, error)
}

// Party is the caller of a function of this file: its network, its signer,
// and the payment address of its own key in that signer.
type Party struct {
	Network types.Network
	Signer  tx.Signer
	Address string
}

// Terms are what the two parties agreed about one contract on Soqucoin.
type Terms struct {
	Params Params
	// Amount is the value of the contract's output in shors.
	Amount int64
	// Depth is the number of confirmations the party waits for. Zero selects
	// MinDepth(Amount, Line30, Line120), and a depth below it is refused with
	// ErrDepth.
	Depth int64
	// Line30 and Line120 are the party's value lines in shors: an amount at
	// or below Line30 waits 30 confirmations, one at or below Line120 waits
	// 120, and every other amount 288 (MinDepth). Zero sets no line, so terms
	// with neither wait 288. A negative line, or a Line30 above a set
	// Line120, is refused with ErrDepth.
	Line30, Line120 int64
}

// Funding is what Fund needs beyond the terms.
type Funding struct {
	// Inputs are payment outputs of keys the party's signer holds.
	Inputs []types.UTXO
	// ChangeAddress receives what the inputs hold above the amount and the fee.
	ChangeAddress string
	// FeeRate is in shors per virtual byte. Zero takes the node's estimate
	// (FeeRate of Spend), held to the limits of package tx.
	FeeRate int64
	// LockMargin is the least number of blocks between the node's tip and
	// the lock height. Below 1 it is read as 1.
	LockMargin int64
	// First states that the party funds first: it holds the secret and no
	// other lock of the swap exists yet. Initiator is the lock the initiator
	// funded first on the other chain, as the party read it, when the party
	// funds second: the lock height, that chain's tip and the time it was
	// read, and the inclusion the party will claim with (lockpair.Lock). A
	// funding sets exactly one of the two.
	First     bool
	Initiator *lockpair.Lock
}

// Spend is the destination and the fee rate of a claim or a refund.
type Spend struct {
	PayToAddress string
	// FeeRate is in shors per virtual byte. Zero takes the node's estimate
	// for confirmation within two blocks (estimatesmartfee), and never less
	// than types.RecommendedFeeRate. The node answers with the rate its next
	// block's standard lane asks of a spend this size, so a lane bid above
	// the default rate is priced when the spend is sent. An estimate above
	// the ceiling in force is held to it.
	FeeRate int64
	// Bulk raises the ceiling of the spend from the limits of package tx
	// (tx.MaxFeeRateShorsPerVB and tx.MaxFeeShors) to BulkFeeRate, which
	// holds the fee to that rate for the spend's size alone: 16.76 SOQ for
	// the largest claim, 16.67 SOQ for a refund. A spend at that rate leaves
	// the lane: a default producer takes it whenever its block has room.
	Bulk bool
}

// BulkFeeRate is the highest rate a claim, a refund or a raise may pay, in
// shors per virtual byte: the bulk rate of a default block producer, 10 SOQ
// a kilobyte (node src/policy/policy.h, DEFAULT_BLOCK_BULK_TX_FEE). From node
// 2.7.0 a producer fills a lane of 200,000 weight with transactions below
// that rate and takes one at it whenever its block has room, so a claim at
// this rate is held out of a block only by a block full at or above it.
// Payments and every other builder keep the limits of package tx.
const BulkFeeRate int64 = 1_000_000

// estimateTarget is the confirmation target asked of the node's estimate: a
// claim and a refund each have a deadline.
const estimateTarget = 2

// feeRate returns the rate a step pays: given when it is not zero, the
// node's estimate when it is. A negative rate is left to the builder, which
// refuses it. The estimate is never below
// types.RecommendedFeeRate and is held to the ceiling in force: BulkFeeRate
// when bulk is set, tx.MaxFeeRateShorsPerVB otherwise. A given rate is left
// to the builder, which refuses one above the ceiling.
func feeRate(ctx context.Context, node Node, given int64, bulk bool) (int64, error) {
	if given != 0 {
		return given, nil
	}
	est, err := node.FeeRateShorsPerVB(ctx, estimateTarget)
	if err != nil {
		return 0, fmt.Errorf("fee estimate: %w", err)
	}
	ceiling := tx.MaxFeeRateShorsPerVB
	if bulk {
		ceiling = BulkFeeRate
	}
	return min(max(est.NodeRate, types.RecommendedFeeRate), ceiling), nil
}

// Funded is the contract's output as the node holds it.
type Funded struct {
	// Output names the outpoint with the value the node holds.
	Output types.UTXO
	// Confirmations is the node's count for the output, and Tip the height
	// of the block it was counted at.
	Confirmations int64
	Tip           int64
}

// Record receives a signed transaction before it is broadcast: its id and its
// raw bytes in hexadecimal. An error stops the broadcast. The bytes of a claim
// hold the secret.
type Record func(txid, rawHex string) error

// Errors of the functions that ask a node.
var (
	// ErrNoActivationHeights marks a node whose getblockchaininfo does not
	// print the activation height of each deployment the contract needs.
	ErrNoActivationHeights = errors.New("htlc: the node does not report the activation heights the contract needs")

	// ErrNotActive marks a tip that is not yet the swap's depth above the
	// activation height of each deployment the contract needs.
	ErrNotActive = errors.New("htlc: the contract's rules have not been active for the swap's depth")

	// ErrDepth marks a depth below MinDepth of the amount, and value lines
	// MinDepth does not take.
	ErrDepth = errors.New("htlc: depth is below the floor for the amount")

	// ErrNetwork marks an address that is not of the party's network.
	ErrNetwork = errors.New("htlc: address is not of the party's network")

	// ErrNotFunded marks an outpoint that holds no unspent output, a spend
	// in the node's mempool counted.
	ErrNotFunded = errors.New("htlc: no unspent output at the outpoint")

	// ErrFundedOutput marks an output that is not the agreed contract: another
	// script, or a value below the amount.
	ErrFundedOutput = errors.New("htlc: the output is not the agreed contract")

	// ErrShallow marks a funding with fewer confirmations than the depth.
	ErrShallow = errors.New("htlc: the funding is below the depth")

	// ErrLockTooNear marks a lock height with too few blocks left above the
	// tip for the step asked, and a blocksToLock below 1 asked of Audit.
	// Beside a transaction it comes from the second audit of Claim, which
	// gives it, with the cause, for every refusal: the claim was not sent.
	// The bytes of a claim that shows the secret for the first time are not
	// sent later; a payee whose secret is already public sends them at once,
	// or calls ClaimPublicSecret (Claim).
	ErrLockTooNear = errors.New("htlc: the lock height is too near the tip")

	// ErrBeforeLockHeight marks a refund asked while the tip is below the
	// lock height.
	ErrBeforeLockHeight = errors.New("htlc: the tip is below the lock height")

	// ErrOutpoint marks a transaction id that is not 64 hexadecimal digits.
	ErrOutpoint = errors.New("htlc: transaction id is not 64 hexadecimal digits")

	// ErrTipMoved marks two replies of the node that were given at different
	// tips. It is transient: ask again.
	ErrTipMoved = fmt.Errorf("%w: the tip moved between two replies", rpc.ErrTransient)

	// ErrRecord marks a transaction the record refused. Nothing was sent.
	ErrRecord = errors.New("htlc: the record refused the transaction")

	// ErrNoSpend marks a range of blocks in which nothing spends the output.
	ErrNoSpend = errors.New("htlc: no block in the range spends the output")

	// ErrRole marks a Funding that sets both First and Initiator, or
	// neither.
	ErrRole = errors.New("htlc: the funding states neither that the party funds first nor the initiator's lock, or states both")

	// ErrNoWitness marks a spend of the output that the node prints with no
	// witness items. A node started with -witnessprune discards the witness
	// data of old blocks; ask a node that keeps it.
	ErrNoWitness = errors.New("htlc: the node printed the spend without its witness")
)

// LargestClaimVSize is the virtual size BuildClaim prices a claim at from a
// lock height of 32,768 up to MaxLockHeight: the largest form a node relays
// and tx.FeeMarginVBytes. Below that lock height the script holds the height
// in fewer bytes and the claim is one virtual byte smaller.
const LargestClaimVSize int64 = 1_676

// MinAmountFeeRate is the rate, in shors per virtual byte, at which a claim
// of MinAmount still leaves its output tx.SoftDustLimit: twice
// types.RecommendedFeeRate. A claim at the recommended rate then has room to
// replace a refund waiting at that rate, which needs the refund's fee and 10
// shors a virtual byte of the claim's size (ClaimPublicSecret), and a refund
// has room to be replaced at a higher rate (Raise).
const MinAmountFeeRate = 2 * types.RecommendedFeeRate

// MinAmount is the least amount of a contract, in shors: a claim of
// LargestClaimVSize at MinAmountFeeRate, 3,352,000, and tx.SoftDustLimit,
// which the claim's one output must hold. At the recommended rate a claim
// pays 1,676,000 at most and a refund 1,667,000.
const MinAmount = LargestClaimVSize*MinAmountFeeRate + tx.SoftDustLimit

// deployments are the node's names of the three height-gated deployments the
// contract needs: the witness version 6 script path, the key hash opcode and
// the control flow opcodes (src/versionbits.cpp, src/validation.cpp).
var deployments = [...]string{"p2wsh_dilithium", "dilithium_keyhash", "v6_controlflow"}

// keyHash returns the hash of the party's own key after the checks every
// function below starts with: the address is of the party's network and the
// key the signer holds for it passes KeyHash, which refuses a key the node
// refuses in every spend.
func (party Party) keyHash() ([32]byte, error) {
	if party.Signer == nil || party.Network.ChainID == "" {
		return [32]byte{}, fmt.Errorf("%w: a party names its network and its signer", ErrNetwork)
	}
	hrp, err := address.HRPOf(party.Address)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	if hrp != party.Network.HRP {
		return [32]byte{}, fmt.Errorf("%w: prefix %q, want %q", ErrNetwork, hrp, party.Network.HRP)
	}
	publicKey, err := party.Signer.PublicKeyFor(party.Address)
	if err != nil {
		return [32]byte{}, fmt.Errorf("public key for %s: %w", party.Address, err)
	}
	return KeyHash(publicKey)
}

// check returns the depth of the terms and the contract's output script
// after refusing parameters Validate refuses, an amount outside the node's
// range or below MinAmount, value lines MinDepth does not take, and a depth
// below the floor.
func (t Terms) check() (depth int64, script []byte, err error) {
	if script, err = t.Params.OutputScript(); err != nil {
		return 0, nil, err
	}
	if t.Amount <= 0 || t.Amount > tx.MaxMoney {
		return 0, nil, fmt.Errorf("%w: amount %d", tx.ErrInvalidAmount, t.Amount)
	}
	if t.Amount < MinAmount {
		return 0, nil, fmt.Errorf("%w: amount %d, and a claim at MinAmountFeeRate spends no output below MinAmount, %d", tx.ErrBelowDust, t.Amount, int64(MinAmount))
	}
	if linesInvalid(t.Line30, t.Line120) {
		return 0, nil, fmt.Errorf("%w: value lines %d and %d, want neither negative and the first at or below a set second", ErrDepth, t.Line30, t.Line120)
	}
	floor := MinDepth(t.Amount, t.Line30, t.Line120)
	switch {
	case t.Depth == 0:
		return floor, script, nil
	case t.Depth < floor:
		return 0, nil, fmt.Errorf("%w: depth %d, floor %d for %d shors", ErrDepth, t.Depth, floor, t.Amount)
	}
	return t.Depth, script, nil
}

// chain asks the node for its state and refuses a node on another chain than
// the party's (rpc.ErrWrongChain) and one that is in initial block download
// or behind its headers (rpc.ErrNodeSyncing).
func chain(ctx context.Context, node Node, network types.Network) (*rpc.BlockchainInfo, error) {
	info, err := node.GetBlockchainInfo(ctx)
	if err != nil {
		return nil, err
	}
	if info.Chain != network.ChainID {
		return nil, fmt.Errorf("%w: node reports %q, the party is on %q", rpc.ErrWrongChain, info.Chain, network.ChainID)
	}
	if info.InitialSync || info.Headers > info.Blocks {
		return nil, fmt.Errorf("%w (blocks %d, headers %d, initialblockdownload %v)",
			rpc.ErrNodeSyncing, info.Blocks, info.Headers, info.InitialSync)
	}
	return info, nil
}

// active requires the tip to be at least depth blocks above the activation
// height of each deployment the contract needs. A node that does not report
// one of the three is refused: nothing else says whether it runs the script.
// A deployment with no height is reported as 2147483647 and fails the
// comparison like any height the tip has not reached.
func active(info *rpc.BlockchainInfo, depth int64) error {
	for _, name := range deployments {
		height, ok := info.ActivationHeights[name]
		if !ok || height < 0 {
			return fmt.Errorf("%w: %s", ErrNoActivationHeights, name)
		}
		if info.Blocks-depth < height {
			return fmt.Errorf("%w: %s is active from height %d, the tip is at %d and the depth is %d",
				ErrNotActive, name, height, info.Blocks, depth)
		}
	}
	return nil
}

// outpointID refuses a transaction id that is not 64 hexadecimal digits. A
// node reads more spellings than that as one id: "0x" before it, and
// characters after it.
func outpointID(txid string) error {
	if id, err := hex.DecodeString(txid); err != nil || len(id) != sha256.Size {
		return fmt.Errorf("%w: %q", ErrOutpoint, txid)
	}
	return nil
}

// output returns what the node holds at the outpoint, its mempool counted
// when mempool is set and the blocks alone when it is not, and refuses an id that is not 64 hexadecimal digits before the node is
// asked for the output (ErrOutpoint), an absent or spent output
// (ErrNotFunded) and one whose script is not want, the contract's 34 bytes
// (ErrFundedOutput).
func output(ctx context.Context, node Node, want []byte, txid string, vout uint32, mempool bool) (*rpc.TxOut, error) {
	if err := outpointID(txid); err != nil {
		return nil, err
	}
	out, err := node.GetTxOut(ctx, txid, vout, mempool)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("%w: %s:%d", ErrNotFunded, txid, vout)
	}
	if out.ScriptPubKey.Hex != hex.EncodeToString(want) {
		return nil, fmt.Errorf("%w: the script at %s:%d is not the one derived from the parameters", ErrFundedOutput, txid, vout)
	}
	return out, nil
}

// keep hands the signed transaction to the record, when one is set.
func keep(t *tx.Transaction, record Record) error {
	if record == nil {
		return nil
	}
	if err := record(t.TxID(), t.SerializeHex()); err != nil {
		return fmt.Errorf("%w: %w", ErrRecord, err)
	}
	return nil
}

// send hands the signed transaction to the record and then to the node.
func send(ctx context.Context, node Node, t *tx.Transaction, record Record) error {
	if err := keep(t, record); err != nil {
		return err
	}
	_, err := node.Broadcast(ctx, t.SerializeHex(), t.TxID())
	return err
}

// Fund builds, signs and broadcasts the transaction that funds the contract
// and returns its output. The party is the payer.
//
// Below the height at which the node starts to run the contract's script, an
// output of this form is spendable by anyone, and a funding that a node took
// above the height can confirm below it when the tip moves back. Fund
// therefore sends nothing unless the node reports the activation height of
// each of the three deployments the contract needs and its tip is at least
// the depth of the terms above every one of them (ErrNotActive,
// ErrNoActivationHeights).
//
// Refused before the node is asked: a party whose own key begins 0xff
// (keys.ErrInvalidPublicKey) or does not hash to Params.PayerKeyHash
// (ErrWrongKey), since the payer of such a contract can never refund; terms
// with parameters Validate refuses, an amount outside the node's range or
// below MinAmount (tx.ErrBelowDust), which no claim at MinAmountFeeRate
// could spend, or a depth below MinDepth; a change
// address of another network; a Funding that sets both First and Initiator,
// or neither (ErrRole). Refused on the
// node's reply: another chain, a node that is not synchronised, the
// activation rule above, a lock height fewer than LockMargin blocks above
// the tip (ErrLockTooNear), and, for a party that funds second, a lock height
// that does not end early enough before the initiator's (lockpair.ErrPair):
// the initiator could then claim this contract late and still refund its
// own. Then BuildFunding, and every input is signed and verified. The signer
// and the record are not bounded in time, so a party that funds second has
// the pair checked again after the record, just before the broadcast; when
// it no longer holds, Fund returns lockpair.ErrPair beside the signed
// funding, and nothing was sent.
//
// record, when set, receives the signed transaction before it is sent. The
// transaction is returned whenever one was signed and verified, also beside
// an error of the record or of the broadcast. After rpc.ErrUnknownOutcome the caller
// sends those bytes again and does not call Fund again: a second call builds
// a second funding. Fund cannot see an earlier funding of the same contract.
func Fund(ctx context.Context, node Node, party Party, terms Terms, f Funding, record Record) (types.UTXO, *tx.Transaction, error) {
	own, err := party.keyHash()
	if err != nil {
		return types.UTXO{}, nil, err
	}
	if own != terms.Params.PayerKeyHash {
		return types.UTXO{}, nil, fmt.Errorf("%w: the payer of the contract is not the party", ErrWrongKey)
	}
	depth, _, err := terms.check()
	if err != nil {
		return types.UTXO{}, nil, err
	}
	if err := sameNetwork(f.ChangeAddress, party.Address); err != nil {
		return types.UTXO{}, nil, fmt.Errorf("change address: %w", err)
	}
	if f.First == (f.Initiator != nil) {
		return types.UTXO{}, nil, ErrRole
	}
	info, err := chain(ctx, node, party.Network)
	if err != nil {
		return types.UTXO{}, nil, err
	}
	if err := active(info, depth); err != nil {
		return types.UTXO{}, nil, err
	}
	if left := int64(terms.Params.LockHeight) - info.Blocks; left < max(f.LockMargin, 1) {
		return types.UTXO{}, nil, fmt.Errorf("%w: %d blocks from the tip at %d, want %d", ErrLockTooNear, left, info.Blocks, max(f.LockMargin, 1))
	}
	ours := lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: int64(terms.Params.LockHeight), Tip: info.Blocks}
	if f.Initiator != nil {
		if err := lockpair.Check(*f.Initiator, ours, time.Now()); err != nil {
			return types.UTXO{}, nil, err
		}
	}
	rate, err := feeRate(ctx, node, f.FeeRate, false)
	if err != nil {
		return types.UTXO{}, nil, err
	}
	t, err := BuildFunding(terms.Params, f.Inputs, terms.Amount, f.ChangeAddress, rate)
	if err != nil {
		return types.UTXO{}, nil, err
	}
	if err := t.SignAll(party.Signer); err != nil {
		return types.UTXO{}, nil, err
	}
	if err := t.VerifyAll(); err != nil {
		return types.UTXO{}, nil, err
	}
	if err := keep(t, record); err != nil {
		return types.UTXO{}, t, err
	}
	if f.Initiator != nil {
		if err := lockpair.Check(*f.Initiator, ours, time.Now()); err != nil {
			return types.UTXO{}, t, fmt.Errorf("%w, at the second check after the record; nothing was sent", err)
		}
	}
	if _, err := node.Broadcast(ctx, t.SerializeHex(), t.TxID()); err != nil {
		return types.UTXO{}, t, err
	}
	return types.UTXO{TxID: t.TxID(), Vout: 0, Value: terms.Amount}, t, nil
}

// Audit checks the output at an outpoint against the terms, as the party that
// is about to act on it does: the payee before it claims or funds its own
// side, the payer after it funded. It returns the output with the value the
// node holds.
//
// The party's own key must hash to one of the two key hashes of the
// parameters (ErrWrongKey), under the 0xff rule of KeyHash. The node must be
// on the party's chain and synchronised, and must satisfy the activation rule
// of Fund for the depth of the terms. The output must be unspent with no
// spend in the node's mempool (ErrNotFunded), carry exactly the 34 bytes
// derived from the parameters and a value at or above the amount
// (ErrFundedOutput), and have at least the depth in confirmations, a
// coinbase output at least the network's maturity as well (ErrShallow). The
// tip must leave at least blocksToLock blocks before the lock height
// (ErrLockTooNear). ErrTipMoved means the node's two replies were given at
// different tips; ask again.
//
// From a tip at the lock height on, the funder's refund is final in the next
// block, so a blocksToLock below 1 is refused with ErrLockTooNear before the
// node is asked. A party that locks its own coin or claims on the answer
// passes the blocks it needs to finish before that height.
//
// An address string a counterparty sent takes no part: the script is derived
// from the parameters and compared with the bytes the node holds.
func Audit(ctx context.Context, node Node, party Party, terms Terms, txid string, vout uint32, blocksToLock int64) (Funded, error) {
	if blocksToLock < 1 {
		return Funded{}, fmt.Errorf("%w: %d blocks before the lock height asked, want 1 or more", ErrLockTooNear, blocksToLock)
	}
	own, err := party.keyHash()
	if err != nil {
		return Funded{}, err
	}
	if own != terms.Params.PayeeKeyHash && own != terms.Params.PayerKeyHash {
		return Funded{}, fmt.Errorf("%w: the contract names no key of the party", ErrWrongKey)
	}
	depth, script, err := terms.check()
	if err != nil {
		return Funded{}, err
	}
	return audit(ctx, node, party.Network, terms, depth, script, txid, vout, blocksToLock, true)
}

func audit(ctx context.Context, node Node, network types.Network, terms Terms, depth int64, script []byte, txid string, vout uint32, blocksToLock int64, mempool bool) (Funded, error) {
	info, err := chain(ctx, node, network)
	if err != nil {
		return Funded{}, err
	}
	if err := active(info, depth); err != nil {
		return Funded{}, err
	}
	out, err := output(ctx, node, script, txid, vout, mempool)
	if err != nil {
		return Funded{}, err
	}
	if out.BestBlock != info.BestBlockHash {
		return Funded{}, ErrTipMoved
	}
	if out.Value < terms.Amount {
		return Funded{}, fmt.Errorf("%w: value %d, agreed %d", ErrFundedOutput, out.Value, terms.Amount)
	}
	need := depth
	if out.Coinbase {
		maturity := network.CoinbaseMaturity
		if maturity <= 0 {
			maturity = types.Mainnet.CoinbaseMaturity
		}
		need = max(need, maturity)
	}
	if out.Confirmations < need {
		return Funded{}, fmt.Errorf("%w: %d confirmations, want %d", ErrShallow, out.Confirmations, need)
	}
	if left := int64(terms.Params.LockHeight) - info.Blocks; left < blocksToLock {
		return Funded{}, fmt.Errorf("%w: %d blocks from the tip at %d, want %d", ErrLockTooNear, left, info.Blocks, blocksToLock)
	}
	return Funded{
		Output:        types.UTXO{TxID: txid, Vout: vout, Value: out.Value, Height: info.Blocks - out.Confirmations + 1},
		Confirmations: out.Confirmations,
		Tip:           info.Blocks,
	}, nil
}

// DefaultInclusion is the inclusion soq-htlc's claim takes when -inclusion
// is not given: 30 blocks for a claim to get into a block. Within them Raise
// at no rate pays the node's estimate, then BulkFeeRate in the last
// BulkBlocks.
const DefaultInclusion int64 = 30

// Claim audits the contract's output, then builds, signs and broadcasts the
// claim that takes it with the secret. The party is the payee.
//
// A claim shows the secret to every node it reaches, so each check comes
// before the signer is asked: the party's own key under the 0xff rule and
// against Params.PayeeKeyHash (ErrWrongKey); the preimage against Params.Hash
// (ErrPreimage); a destination the party's signer holds a key for
// (ErrDestination), since only that key can sign a child that raises the
// claim's fee (Raise); every check of Audit, with depth + inclusion as the
// blocks the tip must leave before the lock height. inclusion is the number
// of blocks allowed for the claim to get into a block, at least 1; the claim
// then lies at least the depth below the lock height, from which the payer's
// refund is valid. Past that point Claim refuses (ErrLockTooNear), and a
// secret that no chain shows yet stays private. An inclusion whose sum with
// the depth leaves int64 is refused with the same error before the node is
// asked.
//
// The claim is built by BuildClaim on the value the node holds. record, when
// set, receives it before it is sent; its bytes hold the secret. The
// transaction is returned whenever one was signed and verified, also beside
// an error of the record, of the second audit below or of the broadcast. A
// claim does not signal replacement: Raise raises its fee with a child that
// spends its output.
//
// Neither the signer nor the record is bounded in time, so every check of
// Audit runs a second time after the record returned and just before the
// broadcast: the tip, the margin and the output, unspent, at the depth and
// of the value. When that audit refuses, Claim returns ErrLockTooNear with
// the cause beside the signed claim. Nothing was sent.
//
// What the caller does with those bytes depends on the secret. The rule is
// for a claim that shows the secret for the first time: its bytes are not
// sent later, by Claim or by the caller, since they show the secret and from
// the lock height on the payer's refund is valid. A caller that still wants
// the output calls Claim again, which audits again and refuses before the
// signer once the margin is gone. A payee whose secret is already public,
// because the other chain or a mempool shows it, has nothing to keep
// private: its claim has to be mined before the payer's refund, and
// ClaimPublicSecret sends it inside the margin.
func Claim(ctx context.Context, node Node, party Party, terms Terms, txid string, vout uint32, preimage [32]byte, s Spend, inclusion int64, record Record) (*tx.Transaction, error) {
	depth, script, err := claimChecks(party, terms, preimage, s)
	if err != nil {
		return nil, err
	}
	if inclusion < 1 || inclusion > math.MaxInt64-depth {
		return nil, fmt.Errorf("%w: inclusion of %d blocks, want 1 or more and a sum with the depth that int64 holds", ErrLockTooNear, inclusion)
	}
	funded, err := audit(ctx, node, party.Network, terms, depth, script, txid, vout, depth+inclusion, true)
	if err != nil {
		return nil, err
	}
	rate, err := feeRate(ctx, node, s.FeeRate, s.Bulk)
	if err != nil {
		return nil, err
	}
	t, err := buildSpend(terms.Params, funded.Output, &preimage, s.PayToAddress, rate, s.Bulk, party.Signer, party.Address)
	if err != nil {
		return nil, err
	}
	if err := keep(t, record); err != nil {
		return t, err
	}
	if _, err := audit(ctx, node, party.Network, terms, depth, script, txid, vout, depth+inclusion, true); err != nil {
		if errors.Is(err, ErrLockTooNear) {
			return t, fmt.Errorf("%w, at the second audit after the record; nothing was sent", err)
		}
		return t, fmt.Errorf("%w: the second audit after the record refused, and nothing was sent: %w", ErrLockTooNear, err)
	}
	_, err = node.Broadcast(ctx, t.SerializeHex(), t.TxID())
	return t, err
}

// ClaimPublicSecret is Claim for a payee whose secret is already public: the
// other chain shows it, or a mempool holds a claim that shows it. Such a
// payee loses the output to the payer's refund unless its claim is mined
// first, and showing the secret again costs it nothing. ClaimPublicSecret
// therefore sends inside the margin, at the lock height and past it, while
// the output is unspent.
//
// Every check of Claim but the margin comes before the signer is asked: the
// party, the preimage, the destination, the terms, the node's chain and
// synchronisation, the activation rules, and the output unspent in a block
// (ErrNotFunded), of the script, the value and the depth. A spend the mempool
// holds does not stop it. A node replaces the payer's refund with a claim
// that pays what the node asks of a replacement (replacementFloor): the
// refund this package builds signals replacement, and from node 2.7.0 a
// refund under any sequence is replaced, since a mempool spend of the
// contract's output that sets a lock time has no opt-out there and a refund
// sets one. ClaimPublicSecret reads the waiting spend from the node
// (rpc.Client.MempoolSpender) and pays at least the floor. It refuses with
// ErrNoReplacement a waiting spend that neither signals replacement nor sets
// a lock time, as a claim this package built does not, and a claim that
// cannot pay the floor within its ceiling and keep tx.MinPaymentValue in its
// output. ErrNoReplacement is returned before anything is sent. A node before
// 2.7.0 keeps a refund that does not signal, and a node started with
// replacement off keeps every waiting spend: either refuses the claim, and
// the answer is then the node's refusal beside the claim.
// There is no second audit: the secret is public, so a send after the tip
// moves shows nothing new, and a node refuses a claim of a spent output.
// The fee is the rate of s, the node's estimate at none, and at least the
// replacement floor over a waiting spend; Raise raises it.
//
// The caller states the fact this function cannot check: a payee whose
// secret no chain shows yet, and that calls it inside the margin, shows the
// secret at a tip from which the payer's refund can win.
func ClaimPublicSecret(ctx context.Context, node Node, party Party, terms Terms, txid string, vout uint32, preimage [32]byte, s Spend, record Record) (*tx.Transaction, error) {
	depth, script, err := claimChecks(party, terms, preimage, s)
	if err != nil {
		return nil, err
	}
	// No margin: math.MinInt64 blocks before the lock height is no bound. The
	// output is read from the blocks alone: a refund that waits in the mempool
	// does not hold the output against a claim that pays more (waitingSpend).
	funded, err := audit(ctx, node, party.Network, terms, depth, script, txid, vout, math.MinInt64, false)
	if err != nil {
		return nil, err
	}
	rate, err := feeRate(ctx, node, s.FeeRate, s.Bulk)
	if err != nil {
		return nil, err
	}
	waiting, err := waitingSpend(ctx, node, txid, vout)
	if err != nil {
		return nil, err
	}
	t, err := buildSpend(terms.Params, funded.Output, &preimage, s.PayToAddress, rate, s.Bulk, party.Signer, party.Address)
	if err != nil {
		return nil, err
	}
	if waiting != nil {
		e := waiting.Entry
		priced := largestRelayedVSize(t) + tx.FeeMarginVBytes
		if floor := replacementFloor(e.DescendantFees, e.ModifiedFee, e.Size, priced, t.VSize()); floor > rate {
			if t, err = buildSpend(terms.Params, funded.Output, &preimage, s.PayToAddress, floor, s.Bulk, party.Signer, party.Address); err != nil {
				return nil, fmt.Errorf("%w: the waiting spend %s pays %d with what the mempool holds below it, and the claim would pay %d shors a vB: %w",
					ErrNoReplacement, waiting.TxID, e.DescendantFees, floor, err)
			}
		}
	}
	return t, send(ctx, node, t, record)
}

// waitingSpend returns the spend of txid:vout that the node's mempool holds,
// or nil when the mempool spends the output in no transaction. A node
// replaces a waiting spend that signals replacement, a sequence below
// ClaimSequence on any input. From 2.7.0 it also replaces one that sets a
// lock time, whatever its sequences, when the contested output is a witness
// version 6 program and the version 6 rules run in the next block (soqucoin
// src/validation.cpp, the check for conflicts in AcceptToMemoryPoolWorker).
// ClaimPublicSecret has audited those two before it calls: the script at the
// outpoint is the contract's, and the tip is the depth above the activation
// heights. A waiting spend that does neither, as the claim this package
// builds does not, is refused with ErrNoReplacement: a node replaces it with
// no other spend.
func waitingSpend(ctx context.Context, node Node, txid string, vout uint32) (*rpc.MempoolSpend, error) {
	w, t, _, err := mempoolSpend(ctx, node, txid, vout)
	if err != nil || w == nil {
		return nil, err
	}
	signals := false
	for _, in := range t.Inputs {
		signals = signals || in.Sequence < ClaimSequence
	}
	if !signals && t.LockTime == 0 {
		return nil, fmt.Errorf("%w: the waiting spend %s neither signals replacement nor sets a lock time; a claim of the party's own is raised with Raise", ErrNoReplacement, w.TxID)
	}
	return w, nil
}

// mempoolSpend returns the spend of txid:vout that the node's mempool holds,
// decoded, with the index of its input that spends the outpoint, or nil when
// the node shows the output unspent with its mempool counted. An output that
// no block holds unspent is a caller's check: for it the node's mempool spends
// nothing, and the answer is rpc.ErrTransient.
func mempoolSpend(ctx context.Context, node Node, txid string, vout uint32) (*rpc.MempoolSpend, *tx.Transaction, int, error) {
	out, err := node.GetTxOut(ctx, txid, vout, true)
	if err != nil || out != nil {
		return nil, nil, 0, err
	}
	w, err := node.MempoolSpender(ctx, txid, vout, leastSpendVSize)
	if err != nil {
		return nil, nil, 0, err
	}
	if w == nil {
		return nil, nil, 0, fmt.Errorf("%w: the mempool spends %s:%d and no transaction read from it does", rpc.ErrTransient, txid, vout)
	}
	t, err := tx.DeserializeHex(w.Hex)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("the waiting spend %s: %w", w.TxID, err)
	}
	index := slices.IndexFunc(t.Inputs, func(in tx.TxInput) bool {
		return strings.EqualFold(displayID(in.TxID), txid) && in.Vout == vout
	})
	if index < 0 || w.Entry.Size <= 0 {
		return nil, nil, 0, fmt.Errorf("%w: the node gave %s as the spend of %s:%d, and it is not one of %d virtual bytes that spends it", rpc.ErrTransient, w.TxID, txid, vout, w.Entry.Size)
	}
	return w, t, index, nil
}

// claimChecks are the checks of Claim and ClaimPublicSecret that ask no node:
// the party, the preimage, the destination and the terms.
func claimChecks(party Party, terms Terms, preimage [32]byte, s Spend) (depth int64, script []byte, err error) {
	own, err := party.keyHash()
	if err != nil {
		return 0, nil, err
	}
	if own != terms.Params.PayeeKeyHash {
		return 0, nil, fmt.Errorf("%w: the payee of the contract is not the party", ErrWrongKey)
	}
	if sha256.Sum256(preimage[:]) != terms.Params.Hash {
		return 0, nil, ErrPreimage
	}
	// Only the destination's key can sign the child that raises the claim.
	destination, err := address.ScriptFor(s.PayToAddress)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrDestination, err)
	}
	if len(destination) != 34 || destination[0] != 0x51 || destination[1] != 0x20 {
		return 0, nil, fmt.Errorf("%w: the destination is not a payment address", ErrDestination)
	}
	if err := signsFor(party.Signer, s.PayToAddress, destination[2:]); err != nil {
		return 0, nil, fmt.Errorf("%w: no child could raise the claim's fee: %w", ErrDestination, err)
	}
	return terms.check()
}

// Refund builds, signs and broadcasts the refund that takes the contract's
// output back. The party is the payer.
//
// Refused: a party whose own key is not the payer's (ErrWrongKey); a node on
// another chain or not synchronised; a tip below the lock height
// (ErrBeforeLockHeight), since a node takes a refund into its mempool from
// the lock height on and the first block that can hold it is the one after;
// an outpoint with no unspent output or with a spend in the mempool
// (ErrNotFunded); an output with another script (ErrFundedOutput). The refund
// is built by BuildRefund on the value the node holds. It shows no secret, so
// no depth and no activation rule is asked of it. Refund sends once. From the
// next block on the payer calls RefundAgain once a block, until a refund is in
// a block at the depth.
func Refund(ctx context.Context, node Node, party Party, p Params, txid string, vout uint32, s Spend, record Record) (*tx.Transaction, error) {
	own, err := party.keyHash()
	if err != nil {
		return nil, err
	}
	if own != p.PayerKeyHash {
		return nil, fmt.Errorf("%w: the payer of the contract is not the party", ErrWrongKey)
	}
	script, err := p.OutputScript()
	if err != nil {
		return nil, err
	}
	info, err := chain(ctx, node, party.Network)
	if err != nil {
		return nil, err
	}
	if info.Blocks < int64(p.LockHeight) {
		return nil, fmt.Errorf("%w: tip %d, lock height %d", ErrBeforeLockHeight, info.Blocks, p.LockHeight)
	}
	out, err := output(ctx, node, script, txid, vout, true)
	if err != nil {
		return nil, err
	}
	rate, err := feeRate(ctx, node, s.FeeRate, s.Bulk)
	if err != nil {
		return nil, err
	}
	t, err := buildSpend(p, types.UTXO{TxID: txid, Vout: vout, Value: out.Value}, nil, s.PayToAddress, rate, s.Bulk, party.Signer, party.Address)
	if err != nil {
		return nil, err
	}
	return t, send(ctx, node, t, record)
}

// FindSecret reads the blocks from fromHeight to the node's tip for the
// transaction that spends the outpoint and returns the secret its witness
// shows (SecretFromWitness) with the transaction's id. A spend whose witness
// shows no secret, as a refund's does not, gives ErrNoSecret with the id; no
// spend in the range gives ErrNoSpend. The node's mempool is not read:
// WaitingSecret reads it.
//
// A spend the node prints with no witness items gives ErrNoWitness with the
// id, and says nothing about the secret: a node started with -witnessprune
// discards the witness data of blocks below its reorganisation depth limit,
// and prints a claim there as it prints a refund. Ask a node that keeps the
// data.
//
// The transaction id is 64 hexadecimal digits in either case, as a node takes
// it (ErrOutpoint otherwise, before the node is asked). The secret is accepted
// by its hash alone, so a node cannot supply a wrong one, and a spend found
// on a node that is still synchronising is returned. Where such a node holds
// no spend the answer is rpc.ErrNodeSyncing, which is transient, in place of
// ErrNoSpend. The node's chain is not compared with a network: ErrNoSpend
// from a node of another chain says nothing about the party's.
//
// ErrNoSpend and ErrNoSecret are answers for one chain. Each block read must
// name the block read before it, and the last one read, or the one that holds
// the refund, must still be at its height when the answer is given;
// otherwise the chain was reorganised under the read and the answer is
// ErrTipMoved, which is transient.
func FindSecret(ctx context.Context, node Node, p Params, txid string, vout uint32, fromHeight int64) (secret [32]byte, spender string, err error) {
	return findSecret(ctx, node, p, txid, vout, fromHeight, &Spent{}, new(error))
}

// Spent is the spend of a contract's output as the node holds it: the
// transaction's id, the height and the hash of its block, the secret the
// witness shows, which is set only when the function returned no error, and
// Refund, the branch the spend took (RefundFromWitness), which is set with no
// error and beside ErrNoSecret. A refund can show the secret.
type Spent struct {
	TxID   string
	Height int64
	Block  string
	Secret [32]byte
	Refund bool
}

// FindSpend is FindSecret with the block that holds the spend and the branch
// it took, also beside ErrNoSecret, and with the block beside ErrNoWitness;
// with any other error it names no spend. A spend whose witness names neither
// key of the contract gives ErrNoBranch, whether or not it shows the secret.
// A spend with the secret is returned from a node that is still synchronising
// and from a block that has left the chain since, so its Height and Block say
// where the node read it and nothing about the chain. A caller that acts on
// the block asks a synchronised node whether it still holds that block at
// that height.
func FindSpend(ctx context.Context, node Node, p Params, txid string, vout uint32, fromHeight int64) (Spent, error) {
	var s Spent
	var branch error
	secret, spender, err := findSecret(ctx, node, p, txid, vout, fromHeight, &s, &branch)
	if err != nil && !errors.Is(err, ErrNoSecret) && !errors.Is(err, ErrNoWitness) {
		return Spent{}, err
	}
	if branch != nil {
		return Spent{}, fmt.Errorf("%w: %s in block %d", branch, spender, s.Height)
	}
	s.TxID, s.Secret = spender, secret
	return s, err
}

// findSecret is FindSecret, and writes to where the block of the spend it read
// and the branch it took, and to branch what RefundFromWitness refused.
func findSecret(ctx context.Context, node Node, p Params, txid string, vout uint32, fromHeight int64, where *Spent, branch *error) (secret [32]byte, spender string, err error) {
	if err := outpointID(txid); err != nil {
		return [32]byte{}, "", err
	}
	info, err := node.GetBlockchainInfo(ctx)
	if err != nil {
		return [32]byte{}, "", err
	}
	var below string // the hash of the block read before this one
	for height := fromHeight; height <= info.Blocks; height++ {
		hash, err := node.GetBlockHash(ctx, height)
		if err != nil {
			return [32]byte{}, "", err
		}
		raw, err := node.GetBlock(ctx, hash, 2)
		if err != nil {
			return [32]byte{}, "", err
		}
		var block struct {
			Previous string `json:"previousblockhash"`
			Tx       []struct {
				TxID string `json:"txid"`
				Vin  []struct {
					TxID    string   `json:"txid"`
					Vout    uint32   `json:"vout"`
					Witness []string `json:"txinwitness"`
				} `json:"vin"`
			} `json:"tx"`
		}
		if err := json.Unmarshal(raw, &block); err != nil {
			return [32]byte{}, "", fmt.Errorf("block %d: %w", height, err)
		}
		moved := below != "" && block.Previous != below
		below = hash
		for _, t := range block.Tx {
			for _, in := range t.Vin {
				if !strings.EqualFold(in.TxID, txid) || in.Vout != vout {
					continue
				}
				where.Height, where.Block = height, hash
				if len(in.Witness) == 0 {
					return [32]byte{}, t.TxID, fmt.Errorf("%w: %s in block %d", ErrNoWitness, t.TxID, height)
				}
				items := make([][]byte, len(in.Witness))
				for i, item := range in.Witness {
					if items[i], err = hex.DecodeString(item); err != nil {
						return [32]byte{}, t.TxID, fmt.Errorf("witness item %d of %s: %w", i, t.TxID, err)
					}
				}
				where.Refund, *branch = RefundFromWitness(items, p)
				secret, err := SecretFromWitness(items, p)
				if err == nil {
					return secret, t.TxID, nil
				}
				if !moved {
					still, askErr := node.GetBlockHash(ctx, height)
					if askErr != nil {
						return [32]byte{}, "", askErr
					}
					moved = still != hash
				}
				if moved {
					return [32]byte{}, "", fmt.Errorf("%w: block %d was replaced while the blocks were read", ErrTipMoved, height)
				}
				return secret, t.TxID, err
			}
		}
		if moved {
			return [32]byte{}, "", fmt.Errorf("%w: block %d does not name the block read at %d", ErrTipMoved, height, height-1)
		}
	}
	if below != "" {
		tip, err := node.GetBlockHash(ctx, info.Blocks)
		if err != nil {
			return [32]byte{}, "", err
		}
		if tip != below {
			return [32]byte{}, "", fmt.Errorf("%w: block %d was replaced while the blocks were read", ErrTipMoved, info.Blocks)
		}
	}
	if info.InitialSync || info.Headers > info.Blocks {
		return [32]byte{}, "", fmt.Errorf("%w: no spend of %s:%d up to height %d, and the node has not read its chain to the end (headers %d, initialblockdownload %v)",
			rpc.ErrNodeSyncing, txid, vout, info.Blocks, info.Headers, info.InitialSync)
	}
	return [32]byte{}, "", fmt.Errorf("%w: %s:%d from height %d to %d", ErrNoSpend, txid, vout, fromHeight, info.Blocks)
}

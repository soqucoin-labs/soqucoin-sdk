package otherchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

var (
	// ErrShallow reports a funding output with fewer confirmations than
	// MinDepth requires, and to Refund a funding not yet confirmed.
	ErrShallow = errors.New("otherchain: the funding output is not deep enough")
	// ErrWrongScript reports a funding output that does not pay to the
	// agreed contract: another hash, key or lock gives another script.
	ErrWrongScript = errors.New("otherchain: the funding output does not pay to the agreed contract")
	// ErrAmount reports a funding output worth less than the agreed amount.
	ErrAmount = errors.New("otherchain: the funding output holds less than the agreed amount")
	// ErrCoinbase reports a funding output made by a coinbase transaction,
	// which no one can spend until it matures, whatever the contract's lock
	// height: 100 blocks on Bitcoin and Litecoin, 240 on Dogecoin's main
	// network (src/chainparams.cpp line 131 at v1.14.9).
	ErrCoinbase = errors.New("otherchain: the funding output is a coinbase output")
	// ErrSpent reports an output the node does not hold as unspent: it was
	// spent, or it never reached the node's chain or mempool.
	ErrSpent = errors.New("otherchain: the output is not unspent on the node")
	// ErrLocked reports a refund asked for while the node's tip is below the
	// contract's lock height.
	ErrLocked = errors.New("otherchain: the contract's lock height has not been reached")
	// ErrWrongChain reports a node of another chain or network than the
	// Params name, read from its chain name and its genesis block.
	ErrWrongChain = errors.New("otherchain: the node is on another chain or network")
	// ErrNodeSyncing reports a node in initial block download or behind its
	// headers, whose answers are not the chain's.
	ErrNodeSyncing = errors.New("otherchain: the node is in initial block download or behind its headers")
	// ErrTipMoved reports a node whose answers were given at two different
	// tips; ask again. To Initiate and Participate it reports a tip that was
	// lower once the wallet had signed than before, and to Redeem one that
	// was lower once the record had returned; nothing was sent.
	ErrTipMoved = errors.New("otherchain: the node's tip moved between two answers")
	// ErrLockTooNear reports a funding, an audit or a claim asked for when
	// the tip leaves fewer blocks before the lock height than the call
	// requires: MinDepth + 1 for Initiate and Participate, before the wallet
	// signs and again before the funding is sent, Audit's blocksToLock, or
	// MinDepth + inclusion for Redeem, before the claim is signed and again
	// before it is sent. It also
	// reports a blocksToLock below 1, an inclusion below the chain's
	// lockpair.MinInclusion, and an inclusion whose sum with MinDepth leaves
	// int64.
	ErrLockTooNear = errors.New("otherchain: the lock height is too near to claim")
	// ErrNotHeight reports a contract locked to a time, which the package
	// does not audit or spend; asking again does not change the answer.
	ErrNotHeight = errors.New("otherchain: the package spends only a contract locked to a height")
	// ErrEstimate reports, to Redeem, RedeemPublicSecret, Refund or Raise at
	// a rate of zero, a node whose fee estimate the package does not use:
	// none, an error, a rate of zero or below, one found for more blocks
	// than the chain's lockpair.MinInclusion, or one above the chain's
	// ceiling of 1,000,000 base units per 1,000 bytes on Bitcoin and
	// Litecoin and 100,000,000 on Dogecoin. To Raise on Bitcoin at a rate of
	// zero it also reports a replacement the node would take only above that
	// ceiling. Nothing was built or sent; pass a rate.
	ErrEstimate = errors.New("otherchain: the node gave no fee estimate the package uses")
	// ErrRecord reports a transaction the record refused. Nothing was sent.
	ErrRecord = errors.New("otherchain: the record refused the transaction")
)

// Record receives a signed transaction before it is sent, with its bytes in
// hexadecimal. For a funding at is the outpoint that will hold the contract.
// For a spend, which Redeem, RedeemPublicSecret, Refund and Raise send, at
// names the spend and its one output, index 0. An error stops the broadcast
// (ErrRecord). Each of those calls, and Initiate, InitiateByHash and
// Participate, calls it at most once.
type Record func(at OutPoint, rawHex string) error

// Node is the JSON-RPC of a Bitcoin Core, Litecoin Core or Dogecoin Core node.
// The SDK's *rpc.Client is one. Initiate and Participate fund from the
// node's wallet, which is the caller's own; the other calls read the node
// and send to it.
type Node interface {
	Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error)
}

// Initiate funds a contract on the hash of secret, from the wallet of the
// node, with amount base units; see Participate. Draw the secret with
// NewSecret and store it before calling Initiate: the refund needs the
// contract script, and the script holds the secret's hash, so a process that
// stops after the funding reaches the node can refund only with a secret it
// stored first. A secret of 32 zero bytes, the value of one never set, is
// refused before the node is asked. A lock height the tip leaves MinDepth
// blocks or fewer before is refused with ErrLockTooNear, as Participate
// refuses it, before the wallet signs and again before the funding is sent.
// The initiator funds first, so no other lock is checked. record is
// Participate's.
func Initiate(ctx context.Context, n Node, p Params, secret [32]byte, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32, record Record) (Lock, error) {
	if secret == ([32]byte{}) {
		return Lock{}, errors.New("otherchain: the secret is 32 zero bytes")
	}
	return fund(ctx, n, p, sha256.Sum256(secret[:]), claimKeyHash, refundKeyHash, amount, lockHeight, nil, record)
}

// InitiateByHash is Initiate for a caller that holds the secret elsewhere
// and hands over its SHA-256 alone, as a program does that keeps the secret
// sealed until its claim. The secret is stored before the call, as for
// Initiate: nothing here can tell whether the caller holds it. A hash of 32
// zero bytes, the value of one never set, is refused before the node is
// asked, and so is the hash of a secret of 32 zero bytes, which Initiate
// refuses: everyone knows that secret.
func InitiateByHash(ctx context.Context, n Node, p Params, secretHash [32]byte, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32, record Record) (Lock, error) {
	if secretHash == ([32]byte{}) {
		return Lock{}, errors.New("otherchain: the secret's hash is 32 zero bytes")
	}
	if secretHash == sha256.Sum256(make([]byte, 32)) {
		return Lock{}, errors.New("otherchain: the hash is that of a secret of 32 zero bytes")
	}
	return fund(ctx, n, p, secretHash, claimKeyHash, refundKeyHash, amount, lockHeight, nil, record)
}

// Participate funds a contract on secretHash from the wallet of the node:
// createrawtransaction with one pay-to-script-hash output of amount base
// units, fundrawtransaction, then signrawtransactionwithwallet (on Dogecoin,
// signrawtransaction) and sendrawtransaction. The output's position is read
// from the signed transaction; a signed form ParseTx cannot read, such as a
// Litecoin transaction that carries MWEB data, is refused before it is sent.
//
// A counterparty audits the funding at MinDepth confirmations and needs at
// least one block left before the lock height, so when the lock height less
// the node's tip is below MinDepth + 1 every honest Audit refuses the funding
// and it only spends fees. Participate refuses it with ErrLockTooNear before
// anything is signed.
//
// initiator is the lock the initiator funded first, as the caller read it:
// for a Soqucoin lock, the lock height, the depth of the terms, the tip of
// htlc.Audit and the time of that audit, and the inclusion the caller will
// claim with. With the node's tip, Participate refuses with lockpair.ErrPair,
// before anything is signed, a lock height that does not end early enough
// before the initiator's (lockpair.Check): the initiator could then claim
// this contract late and still refund its own.
//
// record, when set, receives the funding's outpoint and its signed bytes
// before anything is sent. Store both: after a stop they are how the funding
// is found on a node. An error from record stops the broadcast (ErrRecord).
//
// The node's wallet and the record are not bounded in time, so the node is
// read a second time once record has returned, just before the broadcast.
// Participate then refuses a tip that leaves MinDepth blocks or fewer
// before the lock height (ErrLockTooNear), a tip below the first
// (ErrTipMoved), a node that no longer passes the chain check, and a pair
// that does not hold at that tip and that moment (lockpair.ErrPair). Nothing
// was sent and the Lock returned is empty. The bytes the record holds are
// then a signed funding that was not sent. Make the same checks before any
// later send of recorded bytes, also after a broadcast that failed.
//
// The returned Lock names the funding's identifier, computed before it is
// sent, and the tip of the second read. When sendrawtransaction fails the
// Lock is returned with the error: the node may have taken the funding all
// the same, so Audit that outpoint before funding again. A second call
// builds a second funding; Participate cannot see an earlier one. On
// Dogecoin, whose wallet signs legacy inputs, the same payment can confirm
// under another identifier; the package does not search for it in this
// release, and a caller whose Audit of the returned outpoint keeps failing
// with ErrSpent finds the confirmed transaction itself.
func Participate(ctx context.Context, n Node, p Params, secretHash [32]byte, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32, initiator lockpair.Lock, record Record) (Lock, error) {
	return fund(ctx, n, p, secretHash, claimKeyHash, refundKeyHash, amount, lockHeight, &initiator, record)
}

// fund is Participate, checking the pair when initiator is set.
func fund(ctx context.Context, n Node, p Params, secretHash [32]byte, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32, initiator *lockpair.Lock, record Record) (Lock, error) {
	if amount <= 0 {
		return Lock{}, fmt.Errorf("otherchain: amount %d is not positive", amount)
	}
	c := Contract{SecretHash: secretHash, ClaimKeyHash: claimKeyHash, RefundKeyHash: refundKeyHash, LockTime: lockHeight, LockUnit: Height}
	hash, err := c.scriptHash(p, P2SH)
	if err != nil {
		return Lock{}, err
	}
	addr := base58Check(p.scriptVersion, hash)
	script := append(append([]byte{opHash160, 20}, hash...), opEqual)
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return Lock{}, err
	}
	if err := lockMargin(p, lockHeight, tip.height); err != nil {
		return Lock{}, err
	}
	own := lockpair.Lock{Chain: lockpair.Chain(p.chain), LockHeight: int64(lockHeight), Tip: tip.height}
	if initiator != nil {
		if err := lockpair.Check(*initiator, own, time.Now()); err != nil {
			return Lock{}, err
		}
	}

	var raw string
	if err := call(ctx, n, &raw, "createrawtransaction", []interface{}{}, map[string]json.Number{addr: coins(amount)}); err != nil {
		return Lock{}, err
	}
	var funded struct {
		Hex string `json:"hex"`
	}
	if err := call(ctx, n, &funded, "fundrawtransaction", raw); err != nil {
		return Lock{}, err
	}
	sign := "signrawtransactionwithwallet"
	if p.chain == Dogecoin {
		sign = "signrawtransaction"
	}
	var signed struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := call(ctx, n, &signed, sign, funded.Hex); err != nil {
		return Lock{}, err
	}
	if !signed.Complete {
		return Lock{}, errors.New("otherchain: the node's wallet did not sign every input of the funding")
	}
	tx, err := parseHex(signed.Hex)
	if err != nil {
		return Lock{}, err
	}
	vout := -1
	for i, out := range tx.Outputs {
		if bytes.Equal(out.Script, script) {
			if vout >= 0 {
				return Lock{}, errors.New("otherchain: the funding pays to the contract twice")
			}
			vout = i
		}
	}
	if vout < 0 || tx.Outputs[vout].Value != amount {
		return Lock{}, errors.New("otherchain: the funding the wallet signed has no output of the amount to the contract")
	}

	legacy, err := tx.Bytes()
	if err != nil {
		return Lock{}, err
	}
	at := OutPoint{TxID: idOf(legacy), Index: uint32(vout)}
	if record != nil {
		if err := record(at, signed.Hex); err != nil {
			return Lock{}, fmt.Errorf("%w: %w", ErrRecord, err)
		}
	}
	// The wallet and the record are not bounded in time, so the node is read
	// a second time here, with only the broadcast after it.
	again, err := checkNode(ctx, n, p)
	if err != nil {
		return Lock{}, fmt.Errorf("%w, at the second read after the wallet signed; nothing was sent", err)
	}
	if again.height < tip.height {
		return Lock{}, fmt.Errorf("%w: at %d, then at %d after the wallet signed; nothing was sent", ErrTipMoved, tip.height, again.height)
	}
	if err := lockMargin(p, lockHeight, again.height); err != nil {
		return Lock{}, fmt.Errorf("%w, at the second read after the wallet signed; nothing was sent", err)
	}
	if initiator != nil {
		own.Tip = again.height
		if err := lockpair.Check(*initiator, own, time.Now()); err != nil {
			return Lock{}, fmt.Errorf("%w, at the second check after the wallet signed; nothing was sent", err)
		}
	}
	l := Lock{Contract: c, OutPoint: at, Value: amount, Tip: again.height}
	return l, broadcast(ctx, n, l.OutPoint.TxID, signed.Hex)
}

// lockMargin refuses with ErrLockTooNear a lock height that the tip leaves
// MinDepth blocks or fewer before: a funding sent then has MinDepth
// confirmations no earlier than the lock height.
func lockMargin(p Params, lockHeight uint32, tip int64) error {
	if left, depth := int64(lockHeight)-tip, MinDepth(p.chain); left <= depth {
		return fmt.Errorf("%w: %d blocks from the tip at %d, want %d for a counterparty to audit at the depth", ErrLockTooNear, left, tip, depth+1)
	}
	return nil
}

// Audit reads the output at from the node (gettxout, the mempool included)
// and returns the Lock it funds, with the tip it was read at, when it pays to
// want's pay-to-script-hash
// output, holds at least amount base units, has at least MinDepth
// confirmations, and the tip leaves at least blocksToLock blocks before the
// lock height. It first refuses a node of another chain or network than p
// (ErrWrongChain) and one that is not synchronised (ErrNodeSyncing), then
// refuses with ErrSpent, ErrTipMoved, ErrWrongScript, ErrCoinbase, ErrAmount,
// ErrShallow or ErrLockTooNear, in that order.
//
// From a tip at the lock height on, the funder's refund is final in the
// next block, so a blocksToLock below 1 is refused with ErrLockTooNear. A
// party that locks its own coin on the answer passes the blocks it needs to
// claim before that height. A contract not locked to a height, and a
// blocksToLock below 1, are refused before the node is asked.
func Audit(ctx context.Context, n Node, p Params, want Contract, amount int64, at OutPoint, blocksToLock int64) (Lock, error) {
	if blocksToLock < 1 {
		return Lock{}, fmt.Errorf("%w: %d blocks before the lock height, want 1 or more", ErrLockTooNear, blocksToLock)
	}
	l, tip, err := audit(ctx, n, p, want, amount, at, true)
	if err != nil {
		return Lock{}, err
	}
	if left := int64(want.LockTime) - tip; left < blocksToLock {
		return Lock{}, fmt.Errorf("%w: %d blocks from the tip at %d, want %d", ErrLockTooNear, left, tip, blocksToLock)
	}
	return l, nil
}

// audit is Audit, also returning the tip the output was read at. With mempool
// false it reads the output from the node's confirmed set alone.
func audit(ctx context.Context, n Node, p Params, want Contract, amount int64, at OutPoint, mempool bool) (Lock, int64, error) {
	if want.LockUnit != Height {
		return Lock{}, 0, ErrNotHeight
	}
	if amount <= 0 {
		return Lock{}, 0, fmt.Errorf("otherchain: amount %d is not positive", amount)
	}
	script, err := want.OutputScript(p, P2SH)
	if err != nil {
		return Lock{}, 0, err
	}
	if _, err := txidBytes(at.TxID); err != nil {
		return Lock{}, 0, err
	}
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return Lock{}, 0, err
	}
	out, err := unspent(ctx, n, at, script, tip, mempool)
	if err != nil {
		return Lock{}, 0, err
	}
	if out.Coinbase {
		return Lock{}, 0, fmt.Errorf("%w: %s:%d", ErrCoinbase, at.TxID, at.Index)
	}
	value, err := baseUnits(out.Value)
	if err != nil {
		return Lock{}, 0, err
	}
	if value < amount {
		return Lock{}, 0, fmt.Errorf("%w: %d, agreed %d", ErrAmount, value, amount)
	}
	if out.Confirmations < MinDepth(p.chain) {
		return Lock{}, 0, fmt.Errorf("%w: %d confirmations of %d", ErrShallow, out.Confirmations, MinDepth(p.chain))
	}
	return Lock{Contract: want, OutPoint: at, Value: value, Tip: tip.height}, tip.height, nil
}

// Redeem audits l's output again, then builds the claim with BuildClaim on
// the value the node holds and sends it, returning its identifier, also with
// an error from the node: the claim may have reached it, and a claim that
// reached any node has shown the secret.
//
// The claim shows the secret, and from the lock height on the funder's
// refund is valid. So before anything is signed, Redeem refuses whatever
// Audit refuses for l's contract and value, and refuses with
// ErrLockTooNear when the tip leaves fewer than MinDepth + inclusion blocks
// before the lock height. inclusion is the number of blocks allowed for the
// claim to get into a block, at least lockpair.MinInclusion for the chain (3
// on Bitcoin, 6 on Litecoin, 10 on Dogecoin), the allowance the pair check
// of the swap counts; the claim then lies at least MinDepth deep when the
// refund becomes valid. A smaller inclusion, or one whose sum with MinDepth
// leaves int64, is refused with the same error before the node is asked.
//
// inclusion counts on feePerKB getting the claim into a block. On Dogecoin
// that is at least 1,000,000 base units per 1,000 bytes. A feePerKB of zero
// takes the node's estimate for 2 blocks, after the audit; a node with no
// estimate the package uses is refused with ErrEstimate and nothing is
// built (see ErrEstimate for the bounds). A claim that waits
// is raised with Raise, before the lock height: from it on, the funder's
// refund is valid, and on Bitcoin it can take the claim's place. On Litecoin
// and Dogecoin Raise spends the claim's output, so Redeem refuses there,
// after signing and before sending, a payTo other than k's key-hash script
// (ErrDestination).
//
// record, when set, receives the claim before it is sent; its bytes hold the
// secret. The record is the caller's code and is not bounded in time, so the
// node is read a second time once it has returned, just before the
// broadcast: every check of Audit for l's contract and value, a tip below
// the first (ErrTipMoved), and the margin at that tip. A refusal there sends
// nothing and returns no identifier. The bytes the record holds are then a
// claim that was not sent, and they show the secret: send them later only
// under these checks, or once a chain shows the secret.
func Redeem(ctx context.Context, n Node, p Params, l Lock, secret [32]byte, k Key, payTo []byte, feePerKB, inclusion int64, record Record) (string, error) {
	if _, ok := legs[p.chain]; !ok {
		return "", errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	depth := MinDepth(p.chain)
	least := lockpair.MinInclusion(lockpair.Chain(p.chain))
	if inclusion < least || inclusion > math.MaxInt64-depth {
		return "", fmt.Errorf("%w: inclusion of %d blocks, want %d or more and a sum with the depth that int64 holds", ErrLockTooNear, inclusion, least)
	}
	margin := func(tip int64) error {
		if left := int64(l.Contract.LockTime) - tip; left < depth+inclusion {
			return fmt.Errorf("%w: %d blocks from the tip at %d, want %d", ErrLockTooNear, left, tip, depth+inclusion)
		}
		return nil
	}
	funded, tip, err := audit(ctx, n, p, l.Contract, l.Value, l.OutPoint, true)
	if err == nil {
		err = margin(tip)
	}
	if err != nil {
		return "", err
	}
	if feePerKB, err = feeRate(ctx, n, p.chain, feePerKB); err != nil {
		return "", err
	}
	return sendClaim(ctx, n, p, funded, secret, k, payTo, feePerKB, record, func() error {
		_, again, err := audit(ctx, n, p, l.Contract, l.Value, l.OutPoint, true)
		if err == nil && again < tip {
			err = fmt.Errorf("%w: at %d, then at %d", ErrTipMoved, tip, again)
		}
		if err == nil {
			err = margin(again)
		}
		return err
	})
}

// sendClaim builds the claim of funded with BuildClaim at feePerKB and sends
// it (send). On Litecoin and Dogecoin it refuses, after signing and before
// sending, a payTo other than k's key-hash script (ErrDestination).
func sendClaim(ctx context.Context, n Node, p Params, funded Lock, secret [32]byte, k Key, payTo []byte, feePerKB int64, record Record, again func() error) (string, error) {
	tx, err := BuildClaim(p, funded, secret, k, payTo, feePerKB)
	if err != nil {
		return "", err
	}
	if p.chain != Bitcoin && !bytes.Equal(payTo, keyHashScript(k.KeyHash())) {
		return "", fmt.Errorf("%w: on %s only a claim to it can be raised", ErrDestination, p.chain)
	}
	return send(ctx, n, tx, record, again)
}

// RedeemPublicSecret is Redeem for a claimer whose secret is already public:
// the other chain shows it, or a mempool holds a claim that shows it. Nothing
// is then left to keep private, and the claim has to be in a block before the
// funder's refund. It makes every check of Redeem but the margin, takes no
// inclusion, and sends while no block has spent the output: inside the
// margin, at the lock height and past it. A secret that is not public is
// claimed with Redeem, which keeps the margin.
//
// When the node does not hold the output with its mempool counted,
// RedeemPublicSecret reads the confirmed set alone and refuses with ErrSpent
// an output a block spends. An output the confirmed set still holds is spent
// by a transaction that waits in the mempool.
//
// On Bitcoin the node names that transaction (gettxspendingprevout, Bitcoin
// Core 24.0 and later). A claim that waits is refused with ErrClaimWaiting,
// which names it: raise it with Raise. A refund that waits is replaced, since
// Bitcoin Core 32.1 takes a claim that pays more in its place, whatever the
// refund's sequence. The claim pays feePerKB, or the node's estimate at zero,
// and at least the rate at which the node's fee rules take the replacement
// (replacementRate). The funder set the fees that rate answers, so the call
// bounds what it pays unasked. A rate above feePerKB and above 1,000,000 base
// units per 1,000 bytes is refused with ErrNoReplacement, which names it:
// pass that rate to pay it. An output that cannot pay the fee of that rate
// and keep the chain's floor is refused with ErrNoReplacement whatever
// feePerKB is. So is a replacement whose fee is above sendLimit for its
// size: the node refuses it from sendrawtransaction with no maxfeerate, as
// the call sends it. Such a claim is built with BuildClaim and sent with a
// maxfeerate that admits it. A refusal that says to pass a rate names one
// whose claim is under that limit.
//
// Litecoin Core 0.21.5.8 replaces no spend, Dogecoin Core 1.14.9 none that
// does not signal, and neither names the spend of an output. On those chains
// a spend that waits is refused with ErrNoReplacement, whichever it is; a
// claim of the caller's own that waits is raised with Raise. payTo is k's
// key-hash script there, as in Redeem (ErrDestination).
//
// Each refusal comes before anything is sent. The mempool is read once, at
// the caller's own node. A refund that reaches the node after the read is
// not counted. The node then applies its own rules: it takes the claim in
// the refund's place or refuses it, and a refusal comes with the claim's
// identifier, as Redeem's does. Call RedeemPublicSecret again while
// the output is unspent and no claim of it waits. A negative feePerKB is
// refused before the node is asked. record, when set, receives the claim
// before it is sent; no margin is kept, so the node is not read again.
func RedeemPublicSecret(ctx context.Context, n Node, p Params, l Lock, secret [32]byte, k Key, payTo []byte, feePerKB int64, record Record) (string, error) {
	rule, ok := legs[p.chain]
	if !ok {
		return "", errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	if feePerKB < 0 {
		return "", fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is negative", feePerKB)
	}
	funded, _, err := audit(ctx, n, p, l.Contract, l.Value, l.OutPoint, true)
	waits := errors.Is(err, ErrSpent)
	if waits {
		// The confirmed set tells a spend that waits from one in a block.
		funded, _, err = audit(ctx, n, p, l.Contract, l.Value, l.OutPoint, false)
	}
	if err != nil {
		return "", err
	}
	var waiting string // the refund that waits in a Bitcoin node's mempool
	var priced, needed int64
	if waits {
		if p.chain != Bitcoin {
			return "", fmt.Errorf("%w: a spend of %s:%d waits in the node's mempool, and a %s node names none and replaces none that does not signal; a claim of the caller's own is raised with Raise", ErrNoReplacement, l.OutPoint.TxID, l.OutPoint.Index, p.chain)
		}
		var claim bool
		if waiting, claim, err = waitingSpend(ctx, n, funded); err != nil {
			return "", err
		}
		if claim {
			return "", fmt.Errorf("%w: %s; raise it with Raise", ErrClaimWaiting, waiting)
		}
	}
	if waiting != "" {
		// BuildClaim prices the size it measures with the longest signature.
		if priced, err = claimSize(funded, secret, k, payTo); err != nil {
			return "", err
		}
		if needed, err = replacementRate(ctx, n, p, waiting, priced, countedSize(priced, payTo)); err != nil {
			return "", err
		}
		// The claim pays that rate or more, so no rate given changes this.
		// The fee is counted as the builder counts it.
		if needed > (math.MaxInt64-999)/priced || funded.Value-(priced*needed+999)/1000 < rule.floor {
			return "", fmt.Errorf("%w: the waiting spend %s is replaced at %d per 1,000 bytes, and the output of %d does not pay that and keep the floor of %d", ErrNoReplacement, waiting, needed, funded.Value, rule.floor)
		}
	}
	if feePerKB, err = feeRate(ctx, n, p.chain, feePerKB); err != nil {
		return "", err
	}
	if waiting != "" {
		if err := underSendLimit(p, funded, secret, k, payTo, max(needed, feePerKB), waiting); err != nil {
			return "", err
		}
	}
	if needed > feePerKB {
		if needed > rule.maxRate {
			return "", fmt.Errorf("%w: the waiting spend %s is replaced at %d per 1,000 bytes, above the rate of %d and above the ceiling of %d; pass that rate to pay it", ErrNoReplacement, waiting, needed, feePerKB, rule.maxRate)
		}
		feePerKB = needed
	}
	return sendClaim(ctx, n, p, funded, secret, k, payTo, feePerKB, record, nil)
}

// sendLimit is the rate above which a Bitcoin node refuses a transaction
// sent with sendrawtransaction and no maxfeerate, in base units per 1,000
// bytes: DEFAULT_MAX_RAW_TX_FEE_RATE, src/node/transaction.h:28 at v32.1. The
// node refuses a fee above the limit's fee for the transaction's virtual
// size, rounded up (src/rpc/mempool.cpp:144-147); a claim has no witness, so
// that size is its length.
const sendLimit = 10_000_000

// underSendLimit builds the claim RedeemPublicSecret sends at rate and
// refuses it with ErrNoReplacement when its fee is above sendLimit's for its
// length. The signature is deterministic, so the claim built here is the one
// sent.
func underSendLimit(p Params, funded Lock, secret [32]byte, k Key, payTo []byte, rate int64, waiting string) error {
	tx, err := BuildClaim(p, funded, secret, k, payTo, rate)
	if err != nil {
		return err
	}
	raw, err := tx.Bytes()
	if err != nil {
		return err
	}
	fee, size := funded.Value-tx.Outputs[0].Value, int64(len(raw))
	if fee > sendLimit/1000*size {
		return fmt.Errorf("%w: the waiting spend %s is replaced by a claim at %d per 1,000 bytes that pays %d for %d bytes, above the %d per 1,000 bytes a Bitcoin node takes from sendrawtransaction without a maxfeerate; send BuildClaim's claim with a maxfeerate that admits it", ErrNoReplacement, waiting, rate, fee, size, sendLimit)
	}
	return nil
}

// Refund builds the refund of l with BuildRefund and sends it, returning its
// identifier as Redeem does. It refuses a contract not locked to a height
// before the node is asked, then a node of another chain or not
// synchronised, as Audit does, and refuses with ErrLocked, building nothing,
// while the node's tip is below the lock height. It then reads l's output
// from the node's confirmed set (gettxout, the mempool not counted), refuses
// with ErrTipMoved or ErrWrongScript, refuses with ErrSpent an output spent
// in a block and with ErrShallow a funding not yet confirmed, and builds on
// the value the node holds, not on l.Value. A feePerKB of zero takes the
// node's estimate, as in Redeem.
//
// A refund signals replacement (BIP 125), so a refund that waits at too low a
// rate is raised by a second Refund at a higher rate: Bitcoin Core 32.1 and
// Dogecoin Core 1.14.9 take the second in place of the first. Litecoin Core
// 0.21.5.8 replaces no spend and refuses the second while the first waits.
//
// Bitcoin Core 32.1 would also take a refund in place of a waiting claim,
// whose secret is then public. On Bitcoin, Refund asks the node which spend
// of the output waits (gettxspendingprevout, Bitcoin Core 24.0 and later) and
// refuses with ErrClaimWaiting, sending nothing, when it is a claim: read the
// secret from that claim with ExtractSecret and claim the other lock. The
// question reads the caller's own node before the refund is built and, since
// the record is not bounded in time, a second time once it has returned,
// just before the broadcast: a claim that reaches the node after that, or
// that waits only at other nodes, is still replaced there. On Litecoin and
// Dogecoin the node refuses such a refund itself, since a claim does not
// signal. record, when set, receives the refund before it is sent. A
// refusal at the second read sends nothing and returns no identifier; the
// bytes the record holds are then a refund that was not sent. Sent later as
// they are, they still replace a claim that waits: ask Refund again instead.
func Refund(ctx context.Context, n Node, p Params, l Lock, k Key, payTo []byte, feePerKB int64, record Record) (string, error) {
	if l.Contract.LockUnit != Height {
		return "", ErrNotHeight
	}
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return "", err
	}
	if tip.height < int64(l.Contract.LockTime) {
		return "", fmt.Errorf("%w: the tip is %d and the lock height %d", ErrLocked, tip.height, l.Contract.LockTime)
	}
	script, err := l.Contract.OutputScript(p, P2SH)
	if err != nil {
		return "", err
	}
	out, err := unspent(ctx, n, l.OutPoint, script, tip, false)
	if errors.Is(err, ErrSpent) {
		if _, err := unspent(ctx, n, l.OutPoint, script, tip, true); err == nil {
			return "", fmt.Errorf("%w: %s:%d is not yet confirmed", ErrShallow, l.OutPoint.TxID, l.OutPoint.Index)
		} else if !errors.Is(err, ErrSpent) {
			return "", err
		}
	}
	if err != nil {
		return "", err
	}
	if p.chain == Bitcoin {
		if err := claimWaiting(ctx, n, l); err != nil {
			return "", err
		}
	}
	value, err := baseUnits(out.Value)
	if err != nil {
		return "", err
	}
	l.Value = value
	if feePerKB, err = feeRate(ctx, n, p.chain, feePerKB); err != nil {
		return "", err
	}
	tx, err := BuildRefund(p, l, k, payTo, feePerKB)
	if err != nil {
		return "", err
	}
	var again func() error
	if p.chain == Bitcoin {
		again = func() error { return claimWaiting(ctx, n, l) }
	}
	return send(ctx, n, tx, record, again)
}

// claimWaiting refuses with ErrClaimWaiting when the spend of l's output that
// waits in a Bitcoin node's mempool is a claim (waitingSpend).
func claimWaiting(ctx context.Context, n Node, l Lock) error {
	id, claim, err := waitingSpend(ctx, n, l)
	if err != nil {
		return err
	}
	if claim {
		return fmt.Errorf("%w: %s", ErrClaimWaiting, id)
	}
	return nil
}

// waitingSpend asks a Bitcoin node which transaction of its mempool spends
// l's output (gettxspendingprevout, Bitcoin Core 24.0 and later). It returns
// that transaction's identifier, empty when none spends the output, and
// whether the spend is a claim: one that takes the contract's claim branch
// (claimBranch), which a refund that carries the secret does not.
func waitingSpend(ctx context.Context, n Node, l Lock) (string, bool, error) {
	contract, err := l.Contract.Script()
	if err != nil {
		return "", false, err
	}
	id, err := spendingPrevout(ctx, n, l.OutPoint)
	if err != nil || id == "" {
		return "", false, err
	}
	var raw string
	if err := call(ctx, n, &raw, "getrawtransaction", id); err != nil {
		return "", false, err
	}
	tx, err := parseHex(raw)
	if err != nil {
		return "", false, err
	}
	for _, in := range tx.Inputs {
		if strings.EqualFold(in.Prev.TxID, l.OutPoint.TxID) && in.Prev.Index == l.OutPoint.Index {
			claim, err := claimBranch(in.ScriptSig, contract)
			if err != nil {
				return "", false, fmt.Errorf("otherchain: the waiting spend %s: %w", id, err)
			}
			return id, claim, nil
		}
	}
	return "", false, fmt.Errorf("otherchain: the node named %s as the spend of %s:%d, which does not spend it", id, l.OutPoint.TxID, l.OutPoint.Index)
}

// spendingPrevout asks a Bitcoin node which transaction of its mempool
// spends the output at (gettxspendingprevout, Bitcoin Core 24.0 and later)
// and returns its identifier, empty when none does. An answer that does not
// name that output alone is refused.
func spendingPrevout(ctx context.Context, n Node, at OutPoint) (string, error) {
	var spends []*struct {
		TxID         string  `json:"txid"`
		Vout         *uint32 `json:"vout"`
		SpendingTxID string  `json:"spendingtxid"`
	}
	asked := []map[string]interface{}{{"txid": at.TxID, "vout": at.Index}}
	if err := call(ctx, n, &spends, "gettxspendingprevout", asked); err != nil {
		return "", err
	}
	if len(spends) != 1 || spends[0] == nil || !strings.EqualFold(spends[0].TxID, at.TxID) || spends[0].Vout == nil || *spends[0].Vout != at.Index {
		return "", fmt.Errorf("otherchain: the node's answer to gettxspendingprevout does not name %s:%d alone", at.TxID, at.Index)
	}
	return spends[0].SpendingTxID, nil
}

// ExtractSecret reads the transaction spendTxID from the node
// (getrawtransaction: the node needs -txindex unless the transaction is in
// its mempool) and returns the secret its spend of l's output revealed. It
// refuses a node of another chain or not synchronised, as Audit does, and
// refuses with ErrNoSecret a transaction that does not spend that output and
// a spend that pushes no secret, as the refund BuildRefund signs does not.
func ExtractSecret(ctx context.Context, n Node, p Params, spendTxID string, l Lock) ([32]byte, error) {
	if _, err := checkNode(ctx, n, p); err != nil {
		return [32]byte{}, err
	}
	var raw string
	if err := call(ctx, n, &raw, "getrawtransaction", spendTxID); err != nil {
		return [32]byte{}, err
	}
	tx, err := parseHex(raw)
	if err != nil {
		return [32]byte{}, err
	}
	for _, in := range tx.Inputs {
		if in.Prev.Index == l.OutPoint.Index && strings.EqualFold(in.Prev.TxID, l.OutPoint.TxID) {
			return SecretFromScriptSig(in.ScriptSig, l.Contract.SecretHash)
		}
	}
	return [32]byte{}, fmt.Errorf("%w: %s does not spend %s:%d", ErrNoSecret, spendTxID, l.OutPoint.TxID, l.OutPoint.Index)
}

// nodeTip is the tip a node reported when its chain was checked.
type nodeTip struct {
	height  int64
	hash    string
	genesis string
}

// NodeTip is the tip of a node that passed the chain check: the height and
// the hash of its best block, and the hash of its genesis block, each hash as
// the node prints it. The genesis hash tells apart the networks that one
// Params accepts (GenesisHashes).
type NodeTip struct {
	Height  int64
	Hash    string
	Genesis string
}

// Tip asks the node which chain it is on and returns its tip. It refuses a
// node of another chain or network than p (ErrWrongChain) and one that is
// not synchronised (ErrNodeSyncing), as every function of the package that
// reads a node does first, and returns no tip beside an error.
func Tip(ctx context.Context, n Node, p Params) (NodeTip, error) {
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return NodeTip{}, err
	}
	return NodeTip{Height: tip.height, Hash: tip.hash, Genesis: tip.genesis}, nil
}

// checkNode asks the node which chain it is on (getblockchaininfo and
// getblockhash 0) and refuses one whose chain name and genesis block are
// not a pair p's network accepts (ErrWrongChain), and one in initial block
// download, behind its headers or not saying (ErrNodeSyncing). Every call
// that reads the node makes it first. It returns the node's tip, also beside
// ErrNodeSyncing: a function that sends nothing reads such a node (reading).
func checkNode(ctx context.Context, n Node, p Params) (nodeTip, error) {
	accepted, ok := nodeChains[p.chain][p.network]
	if !ok {
		return nodeTip{}, errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	var info struct {
		Chain                string `json:"chain"`
		Blocks               int64  `json:"blocks"`
		Headers              int64  `json:"headers"`
		BestBlockHash        string `json:"bestblockhash"`
		InitialBlockDownload *bool  `json:"initialblockdownload"`
	}
	if err := call(ctx, n, &info, "getblockchaininfo"); err != nil {
		return nodeTip{}, err
	}
	var genesis string
	if err := call(ctx, n, &genesis, "getblockhash", 0); err != nil {
		return nodeTip{}, err
	}
	known := false
	for _, c := range accepted {
		known = known || (info.Chain == c.name && genesis == c.genesis)
	}
	if !known {
		return nodeTip{}, fmt.Errorf("%w: the node reports chain %q with genesis %s; the parameters are %s %s", ErrWrongChain, info.Chain, genesis, p.chain, p.network)
	}
	if info.InitialBlockDownload == nil || *info.InitialBlockDownload || info.Headers > info.Blocks {
		return nodeTip{height: info.Blocks, hash: info.BestBlockHash, genesis: genesis}, fmt.Errorf("%w (blocks %d, headers %d)", ErrNodeSyncing, info.Blocks, info.Headers)
	}
	return nodeTip{height: info.Blocks, hash: info.BestBlockHash, genesis: genesis}, nil
}

// txOut is a node's gettxout answer.
type txOut struct {
	BestBlock     string      `json:"bestblock"`
	Confirmations int64       `json:"confirmations"`
	Value         json.Number `json:"value"`
	Coinbase      bool        `json:"coinbase"`
	ScriptPubKey  struct {
		Hex string `json:"hex"`
	} `json:"scriptPubKey"`
}

// unspent reads the output at from the node (gettxout, the mempool counted
// when mempool is true, the confirmed set alone when it is false) and
// refuses with ErrSpent an output the node does not hold, with ErrTipMoved
// an answer given at another tip than the one checkNode returned, and with
// ErrWrongScript an output that does not pay to script.
func unspent(ctx context.Context, n Node, at OutPoint, script []byte, tip nodeTip, mempool bool) (*txOut, error) {
	var out *txOut
	if err := call(ctx, n, &out, "gettxout", at.TxID, at.Index, mempool); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("%w: %s:%d", ErrSpent, at.TxID, at.Index)
	}
	if out.BestBlock != tip.hash {
		return nil, fmt.Errorf("%w: %s, then %s", ErrTipMoved, tip.hash, out.BestBlock)
	}
	if out.ScriptPubKey.Hex != hex.EncodeToString(script) {
		return nil, fmt.Errorf("%w: %s:%d pays to %s", ErrWrongScript, at.TxID, at.Index, out.ScriptPubKey.Hex)
	}
	return out, nil
}

// send hands a spend to the record, when one is set, then asks again, when
// that is set, and sends the spend. It returns the spend's identifier, also
// with an error of the broadcast, since a failed call may still have reached
// the node. With an error of the record (ErrRecord) or of again nothing was
// sent, and no identifier is returned.
func send(ctx context.Context, n Node, tx *Tx, record Record, again func() error) (string, error) {
	raw, err := tx.Bytes()
	if err != nil {
		return "", err
	}
	id, rawHex := idOf(raw), hex.EncodeToString(raw)
	if record != nil {
		if err := record(OutPoint{TxID: id}, rawHex); err != nil {
			return "", fmt.Errorf("%w: %w", ErrRecord, err)
		}
	}
	if again != nil {
		if err := again(); err != nil {
			return "", fmt.Errorf("%w, at the second read before the broadcast; nothing was sent", err)
		}
	}
	return id, broadcast(ctx, n, id, rawHex)
}

// broadcast sends a transaction whose identifier id is already known. A
// node that answers with another identifier is reported: the package would
// then be naming transactions the chain does not.
func broadcast(ctx context.Context, n Node, id, rawHex string) error {
	var txid string
	if err := call(ctx, n, &txid, "sendrawtransaction", rawHex); err != nil {
		return fmt.Errorf("otherchain: %s may have reached the node: %w", id, err)
	}
	if !strings.EqualFold(txid, id) {
		return fmt.Errorf("otherchain: the node gave %s for %s", txid, id)
	}
	return nil
}

// estimateTarget is the confirmation target asked of the node's estimate:
// the least Bitcoin Core and Litecoin Core answer for, and below every
// chain's lockpair.MinInclusion (3, 6, 10).
const estimateTarget = 2

// feeRate returns given when it is not zero, and the node's estimate when it
// is. A negative given rate is left to the builder, which refuses it.
//
// The estimate is estimatesmartfee for estimateTarget blocks: with the mode
// CONSERVATIVE on Bitcoin Core 32.1 and Litecoin Core 0.21.5.8, which take a
// mode (src/rpc/fees.cpp line 52 and src/rpc/mining.cpp line 1050), and alone
// on Dogecoin Core 1.14.9, which takes one argument (src/rpc/mining.cpp line
// 903). Its feerate, in coins per 1,000 bytes, is read as baseUnits reads a
// value. feeRate refuses with ErrEstimate an answer with errors or no
// feerate, a feerate of zero or below (Dogecoin's -1, line 933), one found
// for more blocks than the chain's lockpair.MinInclusion (Dogecoin's
// estimator searches upward from the target, src/policy/fees.cpp lines
// 437-442), and one above the chain's maxRate. An estimate below the chain's
// minRate pays minRate: on Dogecoin 1,000,000 base units, the rate from which
// its block template takes a spend by fee (src/policy/policy.h line 32).
func feeRate(ctx context.Context, n Node, chain Chain, given int64) (int64, error) {
	if given != 0 {
		return given, nil
	}
	params := []interface{}{estimateTarget, "CONSERVATIVE"}
	if chain == Dogecoin {
		params = params[:1]
	}
	var est struct {
		FeeRate *json.Number `json:"feerate"`
		Errors  []string     `json:"errors"`
		Blocks  int64        `json:"blocks"`
	}
	if err := call(ctx, n, &est, "estimatesmartfee", params...); err != nil {
		return 0, err
	}
	if len(est.Errors) > 0 || est.FeeRate == nil {
		return 0, fmt.Errorf("%w: %q", ErrEstimate, est.Errors)
	}
	rate, err := baseUnits(*est.FeeRate)
	if err != nil || rate <= 0 {
		return 0, fmt.Errorf("%w: a feerate of %q", ErrEstimate, *est.FeeRate)
	}
	if most := lockpair.MinInclusion(lockpair.Chain(chain)); est.Blocks < 1 || est.Blocks > most {
		return 0, fmt.Errorf("%w: found for %d blocks, more than %d or below 1", ErrEstimate, est.Blocks, most)
	}
	rule := legs[chain]
	if rate > rule.maxRate {
		return 0, fmt.Errorf("%w: %d per 1,000 bytes, above the ceiling of %d", ErrEstimate, rate, rule.maxRate)
	}
	return max(rate, rule.minRate), nil
}

func call(ctx context.Context, n Node, into interface{}, method string, params ...interface{}) error {
	res, err := n.Call(ctx, method, params...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(res, into); err != nil {
		return fmt.Errorf("otherchain: the node's answer to %s: %w", method, err)
	}
	return nil
}

func parseHex(s string) (*Tx, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedTx, err)
	}
	return ParseTx(b)
}

// coins writes base units as the decimal coin amount the nodes read, with
// eight places: all three chains divide a coin into 100,000,000 units.
func coins(units int64) json.Number {
	return json.Number(fmt.Sprintf("%d.%08d", units/100_000_000, units%100_000_000))
}

// baseUnits reads a coin amount as the nodes write it, digits with at most
// eight places after the point, into base units, without a float.
func baseUnits(n json.Number) (int64, error) {
	whole, frac, _ := strings.Cut(n.String(), ".")
	if len(frac) > 8 || whole == "" || strings.Trim(whole+frac, "0123456789") != "" {
		return 0, fmt.Errorf("otherchain: the node gave the value %q", n)
	}
	frac += strings.Repeat("0", 8-len(frac))
	v, err := strconv.ParseInt(whole+frac, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("otherchain: the node gave the value %q", n)
	}
	return v, nil
}

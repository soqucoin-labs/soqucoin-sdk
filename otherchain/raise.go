package otherchain

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// Errors of Raise, Redeem and Refund.
var (
	// ErrNotWaiting reports a transaction to raise that the node's mempool
	// does not hold. Nothing was sent.
	ErrNotWaiting = errors.New("otherchain: the node's mempool does not hold the transaction to raise")
	// ErrRaised reports a waiting claim, with any child, that already pays
	// the rate asked. Nothing was sent.
	ErrRaised = errors.New("otherchain: the waiting transactions already pay the rate")
	// ErrDescendants reports a transaction to raise with a transaction below
	// it in the mempool, or one that is not a claim Redeem built or a child
	// Raise built. Raise the newest; nothing was sent.
	ErrDescendants = errors.New("otherchain: the transaction to raise is not the newest of the claim's")
	// ErrDestination reports, on Litecoin and Dogecoin, a claim that does not
	// pay the claim key's key-hash script: the child that raises it spends
	// that output, and the package signs it with that key.
	ErrDestination = errors.New("otherchain: the claim does not pay the claim key's key-hash script")
	// ErrClaimWaiting reports, to Refund and to RedeemPublicSecret on Bitcoin,
	// a claim of the output that waits in the node's mempool. To Refund its
	// secret is public: read it with ExtractSecret and claim the other lock.
	// RedeemPublicSecret sends no second claim: raise the one that waits with
	// Raise. Nothing was sent.
	ErrClaimWaiting = errors.New("otherchain: a claim of the output waits in the mempool")
	// ErrNoReplacement reports, to RedeemPublicSecret, a spend of the output
	// that waits in the node's mempool and that its claim does not replace.
	// On Litecoin and Dogecoin that is any waiting spend. On Bitcoin it is a
	// refund whose replacement is priced above the rate given and above the
	// chain's ceiling of 1,000,000 base units per 1,000 bytes, at a fee the
	// output cannot pay and keep the chain's floor, or at a fee above what
	// the node takes from sendrawtransaction without a maxfeerate; the error
	// names the rate. Nothing was sent.
	ErrNoReplacement = errors.New("otherchain: the claim does not replace the spend that waits in the mempool")
)

// maxChain is the most transactions Raise counts from a claim to the child
// it sends, the claim and the new child included: the ancestor limit of the
// three nodes' defaults (Bitcoin Core v32.1 src/policy/policy.h,
// DEFAULT_ANCESTOR_LIMIT; Litecoin Core v0.21.5.8 src/validation.h line 58;
// Dogecoin Core v1.14.9 src/validation.h line 74).
const maxChain = 25

// Raise raises the fee of a claim of l that waits in the node's mempool,
// sending a transaction that pays feePerKB for each 1,000 bytes, and returns
// its identifier, also with an error from the node, as Redeem does. A
// feePerKB of zero takes the node's estimate, as in Redeem. A negative
// feePerKB, and a k from NewKey that is not the contract's claim key, are
// refused before the node is asked; a Key that did not come from NewKey is
// refused before anything is signed.
//
// waiting names the newest transaction of the claim: the claim Redeem sent,
// or what the last Raise returned. Before anything is signed Raise refuses a
// node of another chain or not synchronised; an output a block already spends
// (ErrSpent); a waiting transaction the mempool does not hold (ErrNotWaiting);
// one with a transaction below it in the mempool, or not a claim of l and the
// children Raise builds (ErrDescendants); and a claim that already pays the
// rate (ErrRaised). A claim in a mempool has shown its secret, so Raise has
// no margin: it raises at the lock height and past it.
//
// On Bitcoin the claim is signed again at the rate, to the same destination:
// Bitcoin Core 32.1 replaces a waiting spend with one that pays the fees it
// replaces and the node's incremental rate for its own size
// (getmempoolinfo's incrementalrelayfee), and Raise pays at least that, for
// the size the node counts the claim at (countedSize). The new claim
// replaces every form of the old, a re-encoded one too. waiting is
// the claim itself; Raise does not send a child on Bitcoin. Raise refuses a
// node whose incremental rate is above 1,000,000 base units per 1,000 bytes,
// and at a rate of zero, with ErrEstimate, a replacement the node takes only
// above that rate.
//
// Litecoin Core 0.21.5.8 replaces no spend, and Dogecoin Core 1.14.9 none
// that does not signal, which a claim does not. On those chains Raise sends a
// child: a spend of waiting's one output, signed by k, to the same script,
// which pays feePerKB for the size of the claim, the children before it and
// itself together, less what they pay, and at least feePerKB for its own
// size. A block producer of either chain takes the chain by its rate as a
// package. Each raise spends the last; the nodes take 25 transactions in such
// a chain. The child is refused when its output would fall below the chain's
// floor (5,460 base units on Litecoin, 1,000,000 on Dogecoin). The claim must
// pay k's key-hash script (ErrDestination), which Redeem requires on those
// chains.
//
// Anyone who relays a claim can re-encode the selector in its signature
// script, which changes its identifier and not its fee. A block producer that
// holds such a copy cannot take a child of the original. On Litecoin and
// Dogecoin the defence is a claim rate that gets it into a block within its
// inclusion.
//
// record, when set, receives the transaction Raise sends before it is sent:
// on Bitcoin the claim signed again, elsewhere the child.
func Raise(ctx context.Context, n Node, p Params, l Lock, waiting string, k Key, feePerKB int64, record Record) (string, error) {
	rule, ok := legs[p.chain]
	if !ok {
		return "", errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	if l.Contract.LockUnit != Height {
		return "", ErrNotHeight
	}
	if feePerKB < 0 {
		return "", fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is negative", feePerKB)
	}
	if k.priv != nil && k.KeyHash() != l.Contract.ClaimKeyHash {
		return "", errors.New("otherchain: the key is not the contract's claim key")
	}
	if _, err := txidBytes(waiting); err != nil {
		return "", err
	}
	script, err := l.Contract.OutputScript(p, P2SH)
	if err != nil {
		return "", err
	}
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return "", err
	}
	out, err := unspent(ctx, n, l.OutPoint, script, tip, false)
	if err != nil {
		return "", err
	}
	if l.Value, err = baseUnits(out.Value); err != nil {
		return "", err
	}
	if err := newest(ctx, n, waiting); err != nil {
		return "", err
	}
	chain, sizes, fees, err := ancestry(ctx, n, l, waiting)
	if err != nil {
		return "", err
	}
	ceiling := int64(math.MaxInt64)
	if feePerKB == 0 {
		ceiling = rule.maxRate
	}
	if feePerKB, err = feeRate(ctx, n, p.chain, feePerKB); err != nil {
		return "", err
	}
	if p.chain == Bitcoin {
		if len(chain) != 1 {
			return "", fmt.Errorf("%w: on Bitcoin Raise replaces the claim itself, and %s is a child of it", ErrDescendants, waiting)
		}
		return replaceClaim(ctx, n, p, l, chain[0], sizes[0], fees[0], k, feePerKB, ceiling, record)
	}
	return sendChild(ctx, n, rule, chain, sizes, fees, k, feePerKB, record)
}

// newest refuses a transaction the node's mempool does not hold
// (ErrNotWaiting) and one with a transaction below it there (ErrDescendants).
func newest(ctx context.Context, n Node, id string) error {
	var below []string
	err := call(ctx, n, &below, "getmempooldescendants", id)
	var rpcErr *rpc.Error
	if errors.As(err, &rpcErr) && rpcErr.Code == rpc.CodeInvalidAddressOrKey {
		return fmt.Errorf("%w: %s", ErrNotWaiting, id)
	}
	if err != nil {
		return err
	}
	if len(below) != 0 {
		return fmt.Errorf("%w: %d transactions below %s", ErrDescendants, len(below), id)
	}
	return nil
}

// ancestry reads waiting and the transactions above it from the node
// (getrawtransaction, which finds a transaction of the mempool without an
// index) up to the claim of l, and returns them from the claim down with the
// size and the fee of each. Each is to have one input and one output and be
// in the legacy form; the first spends l's output with the claim branch
// (claimBranch) and each other spends the output of the one above. A refund
// that carries the secret is not the claim: Raise signs to the destination of
// the claim it reads, which only the claim key has signed. l.Value is the
// output's value as the node holds it.
func ancestry(ctx context.Context, n Node, l Lock, waiting string) ([]*Tx, []int64, []int64, error) {
	contract, err := l.Contract.Script()
	if err != nil {
		return nil, nil, nil, err
	}
	var chain []*Tx
	var sizes []int64
	for id := waiting; ; {
		if len(chain) == maxChain-1 {
			return nil, nil, nil, fmt.Errorf("%w: %d transactions above %s and no claim of the contract", ErrDescendants, len(chain), waiting)
		}
		var raw string
		if err := call(ctx, n, &raw, "getrawtransaction", id); err != nil {
			return nil, nil, nil, err
		}
		tx, err := parseHex(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		legacy, err := tx.Bytes()
		if err != nil {
			return nil, nil, nil, err
		}
		if !strings.EqualFold(hex.EncodeToString(legacy), raw) || !strings.EqualFold(idOf(legacy), id) {
			return nil, nil, nil, fmt.Errorf("otherchain: the node gave another transaction, or one with witness data, for %s", id)
		}
		if len(tx.Inputs) != 1 || len(tx.Outputs) != 1 {
			return nil, nil, nil, fmt.Errorf("%w: %s has %d inputs and %d outputs", ErrDescendants, id, len(tx.Inputs), len(tx.Outputs))
		}
		chain = append([]*Tx{tx}, chain...)
		sizes = append([]int64{int64(len(legacy))}, sizes...)
		prev := tx.Inputs[0].Prev
		if prev.Index == l.OutPoint.Index && strings.EqualFold(prev.TxID, l.OutPoint.TxID) {
			claim, err := claimBranch(tx.Inputs[0].ScriptSig, contract)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%w: %s spends the contract with a scriptSig that cannot be read: %v", ErrDescendants, id, err)
			}
			if !claim {
				return nil, nil, nil, fmt.Errorf("%w: %s spends the contract and not by its claim branch", ErrDescendants, id)
			}
			if _, err := SecretFromScriptSig(tx.Inputs[0].ScriptSig, l.Contract.SecretHash); err != nil {
				return nil, nil, nil, fmt.Errorf("%w: %s spends the contract without its secret: %v", ErrDescendants, id, err)
			}
			break
		}
		if prev.Index != 0 {
			return nil, nil, nil, fmt.Errorf("%w: %s spends output %d of %s", ErrDescendants, id, prev.Index, prev.TxID)
		}
		id = prev.TxID
	}
	fees := make([]int64, len(chain))
	in := l.Value
	for i, tx := range chain {
		if tx.Outputs[0].Value < 0 || tx.Outputs[0].Value > in {
			return nil, nil, nil, fmt.Errorf("otherchain: transaction %d of the claim pays %d out of %d", i, tx.Outputs[0].Value, in)
		}
		fees[i] = in - tx.Outputs[0].Value
		in = tx.Outputs[0].Value
	}
	return chain, sizes, fees, nil
}

// replaceClaim signs the claim of l again to claim's destination, at
// feePerKB and at least at what the node takes as its replacement. It refuses
// a node's incremental rate above the chain's maxRate, and with ErrEstimate a
// replacement whose rate would pass ceiling: Raise passes the chain's maxRate
// when the caller gave a rate of zero.
func replaceClaim(ctx context.Context, n Node, p Params, l Lock, claim *Tx, size, paid int64, k Key, feePerKB, ceiling int64, record Record) (string, error) {
	secret, err := SecretFromScriptSig(claim.Inputs[0].ScriptSig, l.Contract.SecretHash)
	if err != nil {
		return "", err
	}
	if size > 0 && feePerKB > (math.MaxInt64-999)/size {
		return "", fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is too high", feePerKB)
	}
	if paid >= (size*feePerKB+999)/1000 {
		return "", fmt.Errorf("%w: the claim pays %d for %d bytes, %d per 1,000 asked", ErrRaised, paid, size, feePerKB)
	}
	payTo := claim.Outputs[0].Script
	// BuildClaim prices the size it measures with the longest signature.
	priced, err := claimSize(l, secret, k, payTo)
	if err != nil {
		return "", err
	}
	// The node asks its increment for the size it counts the claim at.
	step, err := increment(ctx, n, p, countedSize(priced, payTo))
	if err != nil {
		return "", err
	}
	if paid > (math.MaxInt64-priced)/1000-step {
		return "", fmt.Errorf("otherchain: the waiting claim's fee of %d is too high", paid)
	}
	least := paid + step
	rate := max(feePerKB, (least*1000+priced-1)/priced)
	if rate > ceiling {
		return "", fmt.Errorf("%w: the replacement needs %d per 1,000 bytes, above the ceiling of %d", ErrEstimate, rate, ceiling)
	}
	tx, err := BuildClaim(p, l, secret, k, payTo, rate)
	if err != nil {
		return "", err
	}
	return send(ctx, n, tx, record, nil)
}

// increment asks a Bitcoin node its incremental rate (getmempoolinfo's
// incrementalrelayfee) and returns what the node adds at that rate for a
// replacement of size bytes, at least 1. It refuses a rate above the chain's
// maxRate.
func increment(ctx context.Context, n Node, p Params, size int64) (int64, error) {
	var info struct {
		Incremental json.Number `json:"incrementalrelayfee"`
	}
	if err := call(ctx, n, &info, "getmempoolinfo"); err != nil {
		return 0, err
	}
	incremental, err := baseUnits(info.Incremental)
	if err != nil {
		return 0, err
	}
	if most := legs[p.chain].maxRate; incremental > most {
		return 0, fmt.Errorf("otherchain: the node's incremental rate of %d per 1,000 bytes is above %d", incremental, most)
	}
	// incremental is at most maxRate, and size at most 400 times the length
	// of a transaction held in memory (countedSize), so their product fits
	// in int64.
	return max((incremental*size+999)/1000, 1), nil
}

// replacementRate returns a rate, in base units per 1,000 bytes of the size
// bytes the builder prices a claim at, at which the fee rules of Bitcoin Core
// take the claim in place of the transaction id of its mempool and of every
// transaction below it there (src/policy/rbf.cpp). The rules are met for
// counted bytes, the size the node counts the claim at (countedSize). Every
// version asks the fees of all the claim replaces, which the entry of id
// gives as fees.descendant, and the incremental rate for the claim's own
// size (PaysForRBF, increment).
// Bitcoin Core 30.0 and earlier ask as well a rate above that of id alone,
// its fees.modified over its size (PaysMoreThanConflicts). Versions before
// 30.0 round both rates down to whole units per 1,000 bytes
// (src/policy/feerate.cpp), so the claim pays one such unit above id's.
//
// 31.0 and later ask in that rule's place a feerate diagram that is higher
// and nowhere lower (ImprovesFeerateDiagram). A claim counted at most 60
// bytes larger than id has that diagram once it meets the rules above. No
// transaction is smaller than 60 bytes, so id with any transaction below it
// is at least the claim's size, and pays no more than the claim. The rate
// returned is then the least that all of those rules take, with an increment
// of at least 1. A larger claim is priced above fees.descendant over the
// size of id, which is no less and has that diagram at any size.
//
// The size of id is its weight over 4 (src/rpc/mempool.cpp, entryToJSON):
// the node counts a transaction at no less, so the rate is not set too low.
// The reasoning on the diagram takes every fee the node counts as zero or
// more. An operator can set one below zero with prioritisetransaction, and
// the node may then refuse the claim.
func replacementRate(ctx context.Context, n Node, p Params, id string, size, counted int64) (int64, error) {
	var entry struct {
		Weight int64 `json:"weight"`
		Fees   struct {
			Modified   *json.Number `json:"modified"`
			Descendant *json.Number `json:"descendant"`
		} `json:"fees"`
	}
	if err := call(ctx, n, &entry, "getmempoolentry", id); err != nil {
		return 0, err
	}
	// No block holds more weight than 4,000,000 (BIP 141).
	if entry.Weight < 1 || entry.Weight > 4_000_000 || entry.Fees.Modified == nil || entry.Fees.Descendant == nil {
		return 0, fmt.Errorf("otherchain: the node's entry for %s has a weight of %d, or no fees.modified or no fees.descendant", id, entry.Weight)
	}
	own, err := baseUnits(*entry.Fees.Modified)
	if err != nil {
		return 0, err
	}
	paid, err := baseUnits(*entry.Fees.Descendant)
	if err != nil {
		return 0, err
	}
	if own > paid {
		return 0, fmt.Errorf("otherchain: the node's entry for %s has a fee of %d, above its fees of %d with all below it", id, own, paid)
	}
	step, err := increment(ctx, n, p, counted)
	if err != nil {
		return 0, err
	}
	// The bound keeps 4,000*paid*counted, and 1,000 times the fee below, in
	// int64.
	if paid > ((math.MaxInt64-counted)/1000-step-1)/(4*counted) {
		return 0, fmt.Errorf("otherchain: the waiting spend's fees of %d are too high", paid)
	}
	// 240 is the weight of 60 bytes.
	against := paid
	if 4*counted <= entry.Weight+240 {
		against = own
	}
	// 4,000*against/weight is that fee's rate over the size of id, rounded
	// down as the node rounds it. The claim pays the fee of one unit more.
	least := max(paid+step, ((4000*against/entry.Weight+1)*counted+999)/1000)
	// The least rate at which the builder's fee, rounded up, is that fee or more.
	return (least-1)*1000/size + 1, nil
}

// countedSize is the size at which a Bitcoin node's mempool counts a claim of
// size bytes that pays payTo: its bytes, or 20 for each of its signature
// operations when that is more (GetVirtualTransactionSize,
// src/policy/policy.cpp, at the default -bytespersigop). The claim has the
// contract's one operation and those of payTo (GetTransactionSigOpCost,
// src/consensus/tx_verify.cpp).
func countedSize(size int64, payTo []byte) int64 {
	return max(size, 20*(1+sigOps(payTo)))
}

// sigOps counts the signature operations of an output script as Bitcoin Core
// counts them towards a transaction's size (CScript::GetSigOpCount with
// fAccurate false, src/script/script.cpp): 1 for OP_CHECKSIG and
// OP_CHECKSIGVERIFY, 20 for OP_CHECKMULTISIG and OP_CHECKMULTISIGVERIFY, and
// nothing in the data of a push or past a push that runs over the end.
func sigOps(script []byte) int64 {
	var n int64
	for i := 0; i < len(script); {
		op := script[i]
		i++
		switch {
		case op == opCheckSig || op == opCheckSigVerify:
			n++
		case op == opCheckMultiSig || op == opCheckMultiSigVerify:
			n += 20
		case op >= 1 && op <= opPushData4:
			size := uint64(op)
			if op >= opPushData1 {
				width := 1 << (op - opPushData1) // 1, 2 or 4 bytes of length
				if len(script)-i < width {
					return n
				}
				var length [4]byte
				copy(length[:], script[i:i+width])
				size = uint64(binary.LittleEndian.Uint32(length[:]))
				i += width
			}
			if uint64(len(script)-i) < size {
				return n
			}
			i += int(size)
		}
	}
	return n
}

// claimSize is the size BuildClaim measures a claim of l at, with a
// signature of sigSlot bytes.
func claimSize(l Lock, secret [32]byte, k Key, payTo []byte) (int64, error) {
	contract, err := l.Contract.Script()
	if err != nil {
		return 0, err
	}
	if k.priv == nil {
		return 0, errors.New("otherchain: the key did not come from NewKey")
	}
	tx := &Tx{
		Version:  spendVersion,
		Inputs:   []TxIn{{Prev: l.OutPoint, Sequence: claimSequence, ScriptSig: scriptSig(make([]byte, sigSlot), k.PublicKey(), append(pushData(secret[:]), op1), contract)}},
		Outputs:  []TxOut{{Script: payTo}},
		LockTime: 0,
	}
	raw, err := tx.Bytes()
	return int64(len(raw)), err
}

// keyHashScript is the pay-to-key-hash output script of a key hash.
func keyHashScript(h [20]byte) []byte {
	return append(append([]byte{opDup, opHash160, 20}, h[:]...), opEqualVerify, opCheckSig)
}

// sendChild signs and sends the child that spends the last transaction of
// chain, at feePerKB for the whole chain.
func sendChild(ctx context.Context, n Node, rule leg, chain []*Tx, sizes, fees []int64, k Key, feePerKB int64, record Record) (string, error) {
	if k.priv == nil {
		return "", errors.New("otherchain: the key did not come from NewKey")
	}
	script := keyHashScript(k.KeyHash())
	last := chain[len(chain)-1]
	if !bytes.Equal(chain[0].Outputs[0].Script, script) || !bytes.Equal(last.Outputs[0].Script, script) {
		return "", ErrDestination
	}
	parent, err := last.ID()
	if err != nil {
		return "", err
	}
	pub := k.PublicKey()
	child := &Tx{
		Version:  spendVersion,
		Inputs:   []TxIn{{Prev: OutPoint{TxID: parent, Index: 0}, Sequence: claimSequence, ScriptSig: append(pushData(make([]byte, sigSlot)), pushData(pub)...)}},
		Outputs:  []TxOut{{Script: script}},
		LockTime: 0,
	}
	raw, err := child.Bytes()
	if err != nil {
		return "", err
	}
	own := int64(len(raw))
	var size, paid int64 = own, 0
	for i := range chain {
		size += sizes[i]
		paid += fees[i]
	}
	if feePerKB > (math.MaxInt64-999)/size {
		return "", fmt.Errorf("otherchain: fee rate %d per 1,000 bytes is too high", feePerKB)
	}
	if paid >= ((size-own)*feePerKB+999)/1000 {
		return "", fmt.Errorf("%w: the claim and %d children pay %d for %d bytes, %d per 1,000 asked", ErrRaised, len(chain)-1, paid, size-own, feePerKB)
	}
	fee := max((size*feePerKB+999)/1000-paid, (own*feePerKB+999)/1000)
	value := last.Outputs[0].Value
	if value < fee || value-fee < rule.floor {
		return "", fmt.Errorf("otherchain: a value of %d less a fee of %d is below the floor of %d", value, fee, rule.floor)
	}
	child.Outputs[0].Value = value - fee
	digest, err := SignatureHash(child, 0, script)
	if err != nil {
		return "", err
	}
	child.Inputs[0].ScriptSig = append(pushData(k.Sign(digest)), pushData(pub)...)
	return send(ctx, n, child, record, nil)
}

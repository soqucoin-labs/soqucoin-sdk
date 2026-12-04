package otherchain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	// ErrShallow reports a funding output with fewer confirmations than
	// MinDepth requires.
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
)

// Node is the JSON-RPC of a Bitcoin Core, Litecoin Core or Dogecoin Core node.
// The SDK's *rpc.Client is one. Initiate and Participate fund from the
// node's wallet, which is the caller's own; the other calls read the node
// and send to it.
type Node interface {
	Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error)
}

// Initiate draws a new 32-byte secret and funds a contract on its hash, from
// the wallet of the node, with amount base units; see Participate. It returns
// the secret, which the caller keeps until it claims the other leg.
func Initiate(ctx context.Context, n Node, p Params, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32) ([32]byte, Lock, error) {
	var secret [32]byte
	_, _ = rand.Read(secret[:]) // never fails since Go 1.24; go.mod requires 1.26
	l, err := Participate(ctx, n, p, sha256.Sum256(secret[:]), claimKeyHash, refundKeyHash, amount, lockHeight)
	return secret, l, err
}

// Participate funds a contract on secretHash from the wallet of the node:
// createrawtransaction with one pay-to-script-hash output of amount base
// units, fundrawtransaction, then signrawtransactionwithwallet (on Dogecoin,
// signrawtransaction) and sendrawtransaction. The output's position is read
// from the signed transaction; a signed form ParseTx cannot read, such as a
// Litecoin transaction that carries MWEB data, is refused before it is sent.
//
// The returned Lock names the funding's identifier, computed before it is
// sent. When sendrawtransaction fails the Lock is returned with the error:
// the node may have taken the funding all the same, so Audit that outpoint
// before funding again. On Dogecoin, whose wallet signs legacy inputs, the same payment
// can confirm under another identifier; the package does not search for it in
// this release, and a caller whose Audit of the returned outpoint keeps
// failing with ErrSpent finds the confirmed transaction itself.
func Participate(ctx context.Context, n Node, p Params, secretHash [32]byte, claimKeyHash, refundKeyHash [20]byte, amount int64, lockHeight uint32) (Lock, error) {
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
	l := Lock{Contract: c, OutPoint: OutPoint{TxID: idOf(legacy), Index: uint32(vout)}, Value: amount}
	return l, broadcast(ctx, n, l.OutPoint.TxID, signed.Hex)
}

// Audit reads the output at from the node (gettxout, the mempool included)
// and returns the Lock it funds when it pays to want's pay-to-script-hash
// output, holds at least amount base units and has at least MinDepth
// confirmations. It refuses with ErrSpent, ErrWrongScript, ErrCoinbase,
// ErrAmount or ErrShallow, in that order, and refuses a contract not locked
// to a height.
func Audit(ctx context.Context, n Node, p Params, want Contract, amount int64, at OutPoint) (Lock, error) {
	if want.LockUnit != Height {
		return Lock{}, errors.New("otherchain: the package spends only a contract locked to a height")
	}
	if amount <= 0 {
		return Lock{}, fmt.Errorf("otherchain: amount %d is not positive", amount)
	}
	script, err := want.OutputScript(p, P2SH)
	if err != nil {
		return Lock{}, err
	}
	if _, err := txidBytes(at.TxID); err != nil {
		return Lock{}, err
	}
	var out *struct {
		Confirmations int64       `json:"confirmations"`
		Value         json.Number `json:"value"`
		Coinbase      bool        `json:"coinbase"`
		ScriptPubKey  struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	}
	if err := call(ctx, n, &out, "gettxout", at.TxID, at.Index, true); err != nil {
		return Lock{}, err
	}
	if out == nil {
		return Lock{}, fmt.Errorf("%w: %s:%d", ErrSpent, at.TxID, at.Index)
	}
	if out.ScriptPubKey.Hex != hex.EncodeToString(script) {
		return Lock{}, fmt.Errorf("%w: %s:%d pays to %s", ErrWrongScript, at.TxID, at.Index, out.ScriptPubKey.Hex)
	}
	if out.Coinbase {
		return Lock{}, fmt.Errorf("%w: %s:%d", ErrCoinbase, at.TxID, at.Index)
	}
	value, err := baseUnits(out.Value)
	if err != nil {
		return Lock{}, err
	}
	if value < amount {
		return Lock{}, fmt.Errorf("%w: %d, agreed %d", ErrAmount, value, amount)
	}
	if out.Confirmations < MinDepth(p.chain) {
		return Lock{}, fmt.Errorf("%w: %d confirmations of %d", ErrShallow, out.Confirmations, MinDepth(p.chain))
	}
	return Lock{Contract: want, OutPoint: at, Value: value}, nil
}

// Redeem builds the claim of l with BuildClaim and sends it, returning its
// identifier, also with an error from the node: the claim may have reached
// it, and a claim that reached any node has shown the secret.
func Redeem(ctx context.Context, n Node, p Params, l Lock, secret [32]byte, k Key, payTo []byte, feePerKB int64) (string, error) {
	tx, err := BuildClaim(p, l, secret, k, payTo, feePerKB)
	if err != nil {
		return "", err
	}
	return send(ctx, n, tx)
}

// Refund builds the refund of l with BuildRefund and sends it, returning its
// identifier as Redeem does. It refuses with ErrLocked, and builds nothing,
// while the node's tip is below the lock height.
func Refund(ctx context.Context, n Node, p Params, l Lock, k Key, payTo []byte, feePerKB int64) (string, error) {
	var tip int64
	if err := call(ctx, n, &tip, "getblockcount"); err != nil {
		return "", err
	}
	if tip < int64(l.Contract.LockTime) {
		return "", fmt.Errorf("%w: the tip is %d and the lock height %d", ErrLocked, tip, l.Contract.LockTime)
	}
	tx, err := BuildRefund(p, l, k, payTo, feePerKB)
	if err != nil {
		return "", err
	}
	return send(ctx, n, tx)
}

// ExtractSecret reads the transaction spendTxID from the node
// (getrawtransaction: the node needs -txindex unless the transaction is in
// its mempool) and returns the secret its spend of l's output revealed. It
// refuses with ErrNoSecret a transaction that does not spend that output and
// a spend that is a refund.
func ExtractSecret(ctx context.Context, n Node, spendTxID string, l Lock) ([32]byte, error) {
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

// send sends a spend and returns its identifier, also with an error, since
// a failed call may still have reached the node.
func send(ctx context.Context, n Node, tx *Tx) (string, error) {
	raw, err := tx.Bytes()
	if err != nil {
		return "", err
	}
	id := idOf(raw)
	return id, broadcast(ctx, n, id, hex.EncodeToString(raw))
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

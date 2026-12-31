// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The leg over package otherchain runs here against a scripted node of
// Bitcoin, Litecoin or Dogecoin: blocks, a mempool, a wallet and the answers
// a case sets, given as the JSON a node gives. Package otherchain makes
// nearly every call of it, so a case holds what the leg adds to that package
// and what it hands on. The package's own tests hold a node that answers each
// method from a table; it is unexported there, a node with a state is what a
// leg is read against, and a package both could read would be Go outside
// tests, so the node here is written for these tests alone.

const (
	ocAmount = 100_000_000 // one coin
	ocTip    = 1_000
	ocLock   = ocTip + 400
)

// ocTx is a transaction as the scripted node holds it.
type ocTx struct {
	id, raw string
	tx      *otherchain.Tx
}

type ocBlock struct {
	hash string
	txs  []*ocTx // the first is the block's coinbase transaction
}

type ocDraft struct {
	address string
	script  []byte
	value   int64
}

// ocNode is the scripted node.
type ocNode struct {
	t      *testing.T
	chain  otherchain.Chain
	name   string // what the node calls its chain
	blocks []ocBlock
	pool   []*ocTx
	// wallet holds the wallet's own transactions that reached the node, each
	// with the address it pays; a transaction the mempool dropped stays in it.
	wallet map[string]string
	signed map[string]string
	drafts map[string]ocDraft
	coins  int
	// behind is how many headers the node holds above its blocks, forks counts
	// the reorganisations, and index says the node serves every transaction of
	// its blocks.
	behind int64
	ibd    bool
	forks  int
	index  bool
	// ghosts are identifiers the mempool lists and the node serves no more,
	// hook runs once when a call of its name is asked, and read runs once a
	// block was read.
	ghosts []string
	hook   map[string]func()
	read   func(height int64)
	each   func(method string) // runs before every call
	// fail is the answer of a call by its name. taken is the answer of a
	// broadcast the node took all the same. stall makes every call wait for
	// its context to end.
	fail  map[string]error
	taken error
	stall bool
	alias string // the identifier the node gives for a transaction it took
	// rate is the fee rate the node estimates, in coins, and none when empty.
	// bare prints transactions with no bytes, garbled names a transaction
	// printed with a signature script that ends inside a push, pruned is the
	// height of a block the node no longer holds, and nohash gives no hash for
	// the best block.
	rate    string
	bare    bool
	garbled string
	pruned  int64
	nohash  bool
	// reward is added to the next coinbase transaction. sent are the
	// transactions that reached the node, and asks counts the calls by name.
	reward []otherchain.TxOut
	sent   []string
	asks   map[string]int
}

func newOcNode(t *testing.T, chain otherchain.Chain, name, genesis string) *ocNode {
	n := &ocNode{t: t, chain: chain, name: name, blocks: []ocBlock{{hash: genesis}}, wallet: map[string]string{}, signed: map[string]string{},
		drafts: map[string]ocDraft{}, hook: map[string]func(){}, fail: map[string]error{}, asks: map[string]int{}}
	n.mine(ocTip)
	return n
}

// made returns a transaction as the node holds one.
func (n *ocNode) made(t *otherchain.Tx) *ocTx {
	raw, err := t.Bytes()
	if err != nil {
		n.t.Fatal(err)
	}
	id, _ := t.ID()
	return &ocTx{id: id, raw: hex.EncodeToString(raw), tx: t}
}

func (n *ocNode) parsed(raw string) *ocTx {
	b, err := hex.DecodeString(raw)
	if err != nil {
		n.t.Fatal(err)
	}
	t, err := otherchain.ParseTx(b)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.made(t)
}

func (n *ocNode) tip() int64   { return int64(len(n.blocks)) - 1 }
func (n *ocNode) best() string { return n.blocks[n.tip()].hash }

// mine adds blocks. The first takes the mempool.
func (n *ocNode) mine(count int64) {
	for ; count > 0; count-- {
		h := len(n.blocks)
		coinbase := n.made(&otherchain.Tx{Version: 1, Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: strings.Repeat("00", 32), Index: 0xffffffff},
			ScriptSig: []byte{3, byte(h), byte(h >> 8), byte(n.forks)}, Sequence: 0xffffffff}},
			Outputs: append([]otherchain.TxOut{{Value: 50 * ocAmount, Script: []byte{0x51}}}, n.reward...)})
		n.blocks = append(n.blocks, ocBlock{hash: fmt.Sprintf("%056x%08x", n.forks, h), txs: append([]*ocTx{coinbase}, n.pool...)})
		n.pool, n.reward = nil, nil
	}
}

// replace reorganises the chain from a height to the same tip: the blocks
// from there are new and empty, and what they and the mempool held is gone.
func (n *ocNode) replace(from int64) {
	top := n.tip()
	n.blocks, n.pool = n.blocks[:from], nil
	n.forks++
	n.mine(top - from + 1)
}

// transaction returns a transaction the node holds, the height of its block,
// 0 in the mempool, and its place in the block.
func (n *ocNode) transaction(txid string) (*ocTx, int64, int) {
	for h, b := range n.blocks {
		for place, t := range b.txs {
			if t.id == txid {
				return t, int64(h), place
			}
		}
	}
	for _, t := range n.pool {
		if t.id == txid {
			return t, 0, 0
		}
	}
	return nil, -1, 0
}

func spendsOut(t *ocTx, txid string, vout uint32) bool {
	for _, in := range t.tx.Inputs {
		if in.Prev.TxID == txid && in.Prev.Index == vout {
			return true
		}
	}
	return false
}

// spender returns the transaction that spends an outpoint and the height of
// its block, 0 in the mempool.
func (n *ocNode) spender(txid string, vout uint32) (*ocTx, int64) {
	for h, b := range n.blocks {
		for _, t := range b.txs {
			if spendsOut(t, txid, vout) {
				return t, int64(h)
			}
		}
	}
	for _, t := range n.pool {
		if spendsOut(t, txid, vout) {
			return t, 0
		}
	}
	return nil, -1
}

// fee is what a transaction pays: its inputs' values, a wallet coin counted
// as what leaves 10,000 base units, less its outputs'.
func (n *ocNode) fee(t *ocTx) int64 {
	var in, out int64
	for _, o := range t.tx.Outputs {
		out += o.Value
	}
	for _, i := range t.tx.Inputs {
		prev, _, _ := n.transaction(i.Prev.TxID)
		if prev == nil {
			return 10_000
		}
		in += prev.tx.Outputs[i.Prev.Index].Value
	}
	return in - out
}

// below returns the transactions of the mempool that spend t or one below it.
func (n *ocNode) below(t *ocTx) []*ocTx {
	var out []*ocTx
	for _, p := range n.pool {
		for _, in := range p.tx.Inputs {
			if in.Prev.TxID == t.id {
				out = append(append(out, p), n.below(p)...)
				break
			}
		}
	}
	return out
}

// drop takes transactions out of the mempool, as a node that evicts them.
func (n *ocNode) drop(gone ...*ocTx) {
	var kept []*ocTx
	for _, p := range n.pool {
		keep := true
		for _, g := range gone {
			keep = keep && p != g
		}
		if keep {
			kept = append(kept, p)
		}
	}
	n.pool = kept
}

func ocRefusal(code int, message string) error { return &rpc.Error{Code: code, Message: message} }

func ocCoins(units int64) json.Number {
	return json.Number(fmt.Sprintf("%d.%08d", units/ocAmount, units%ocAmount))
}

// printed is a transaction as getblock and the verbose getrawtransaction
// print it.
func (n *ocNode) printed(t *ocTx) map[string]any {
	vin, vout := []map[string]any{}, []map[string]any{}
	for _, in := range t.tx.Inputs {
		script := hex.EncodeToString(in.ScriptSig)
		if t.id == n.garbled {
			script = "4c"
		}
		vin = append(vin, map[string]any{"txid": in.Prev.TxID, "vout": in.Prev.Index, "scriptSig": map[string]string{"hex": script}})
	}
	for _, out := range t.tx.Outputs {
		vout = append(vout, map[string]any{"value": ocCoins(out.Value), "scriptPubKey": map[string]string{"hex": hex.EncodeToString(out.Script)}})
	}
	p := map[string]any{"txid": t.id, "vin": vin, "vout": vout}
	if !n.bare {
		p["hex"] = t.raw
	}
	return p
}

// Call answers one JSON-RPC call. The parameters are read as the JSON a node
// would be sent.
func (n *ocNode) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	n.asks[method]++
	if n.each != nil {
		n.each(method)
	}
	if h := n.hook[method]; h != nil {
		delete(n.hook, method)
		h()
	}
	if n.stall {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := n.fail[method]; err != nil {
		return nil, err
	}
	sent, err := json.Marshal(params)
	if err != nil {
		n.t.Fatal(err)
	}
	var p []json.RawMessage
	_ = json.Unmarshal(sent, &p)
	answer, err := n.answer(method, p)
	if err != nil {
		return nil, err
	}
	return json.Marshal(answer)
}

func ocArg[T any](t *testing.T, p []json.RawMessage, i int) (v T) {
	t.Helper()
	if i >= len(p) || json.Unmarshal(p[i], &v) != nil {
		t.Fatalf("the scripted node: parameter %d of %s", i, p)
	}
	return v
}

func (n *ocNode) answer(method string, p []json.RawMessage) (any, error) {
	switch method {
	case "getblockchaininfo":
		return map[string]any{"chain": n.name, "blocks": n.tip(), "headers": n.tip() + n.behind, "bestblockhash": n.best(), "initialblockdownload": n.ibd}, nil
	case "getblockcount":
		return n.tip(), nil
	case "getbestblockhash":
		if n.nohash {
			return "", nil
		}
		return n.best(), nil
	case "getblockhash":
		h := ocArg[int64](n.t, p, 0)
		if h < 0 || h > n.tip() {
			return nil, ocRefusal(rpc.CodeInvalidParameter, "Block height out of range")
		}
		return n.blocks[h].hash, nil
	case "getblock":
		return n.block(ocArg[string](n.t, p, 0))
	case "getrawtransaction":
		t, height, _ := n.transaction(ocArg[string](n.t, p, 0))
		if t == nil || (height > 0 && !n.index) {
			return nil, ocRefusal(rpc.CodeInvalidAddressOrKey, "No such mempool or blockchain transaction")
		}
		if len(p) < 2 {
			return t.raw, nil
		}
		out := n.printed(t)
		if height > 0 {
			out["confirmations"] = n.tip() - height + 1
		}
		return out, nil
	case "gettxout":
		return n.txout(ocArg[string](n.t, p, 0), ocArg[uint32](n.t, p, 1), ocArg[bool](n.t, p, 2)), nil
	case "getrawmempool":
		ids := append([]string{}, n.ghosts...)
		for _, t := range n.pool {
			ids = append(ids, t.id)
		}
		return ids, nil
	case "gettxspendingprevout":
		at := ocArg[[]struct {
			TxID string `json:"txid"`
			Vout uint32 `json:"vout"`
		}](n.t, p, 0)[0]
		out := map[string]any{"txid": at.TxID, "vout": at.Vout}
		if t, height := n.spender(at.TxID, at.Vout); t != nil && height == 0 {
			out["spendingtxid"] = t.id
		}
		return []map[string]any{out}, nil
	case "listsinceblock":
		return n.since(ocArg[string](n.t, p, 0)), nil
	case "estimatesmartfee":
		if (n.chain == otherchain.Dogecoin) != (len(p) == 1) {
			return nil, ocRefusal(rpc.CodeInvalidParameter, "estimatesmartfee: the wrong number of parameters for this node")
		}
		if n.rate == "" {
			return map[string]any{"errors": []string{"Insufficient data or no feerate found"}, "blocks": 2}, nil
		}
		return map[string]any{"feerate": json.Number(n.rate), "blocks": 2}, nil
	case "getmempooldescendants", "getmempoolentry":
		t, height, _ := n.transaction(ocArg[string](n.t, p, 0))
		if t == nil || height != 0 {
			return nil, ocRefusal(rpc.CodeInvalidAddressOrKey, "Transaction not in mempool")
		}
		ids, fees := []string{}, n.fee(t)
		for _, b := range n.below(t) {
			ids, fees = append(ids, b.id), fees+n.fee(b)
		}
		if method == "getmempooldescendants" {
			return ids, nil
		}
		return map[string]any{"weight": 2 * len(t.raw), "fees": map[string]any{"modified": ocCoins(n.fee(t)), "descendant": ocCoins(fees)}}, nil
	case "getmempoolinfo":
		return map[string]any{"incrementalrelayfee": json.Number("0.00001000")}, nil
	case "createrawtransaction":
		for address, value := range ocArg[map[string]json.Number](n.t, p, 1) {
			var units int64
			whole, frac, _ := strings.Cut(value.String(), ".")
			_, _ = fmt.Sscan(whole+frac, &units)
			draft := fmt.Sprintf("%064x", 0xd0000+len(n.drafts))
			n.drafts[draft] = ocDraft{address: address, script: ocScriptOf(address), value: units}
			return draft, nil
		}
	case "fundrawtransaction":
		draft, ok := n.drafts[ocArg[string](n.t, p, 0)]
		if !ok {
			return nil, ocRefusal(-22, "TX decode failed")
		}
		// A change output first and the contract second, as a wallet may order them.
		n.coins++
		funded := n.made(&otherchain.Tx{Version: 2, LockTime: uint32(n.tip()),
			Inputs:  []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: fmt.Sprintf("%064x", 0xc0000+n.coins)}, Sequence: 0xfffffffd}},
			Outputs: []otherchain.TxOut{{Value: 7 * ocAmount, Script: []byte{0x51}}, {Value: draft.value, Script: draft.script}}})
		n.signed[funded.id] = draft.address
		return map[string]string{"hex": funded.raw}, nil
	case "signrawtransactionwithwallet", "signrawtransaction":
		if (n.chain == otherchain.Dogecoin) != (method == "signrawtransaction") {
			return nil, ocRefusal(-32601, "Method not found")
		}
		unsigned := n.parsed(ocArg[string](n.t, p, 0))
		unsigned.tx.Inputs[0].ScriptSig = []byte{1, 0x51}
		signed := n.made(unsigned.tx)
		n.signed[signed.id] = n.signed[unsigned.id]
		return map[string]any{"hex": signed.raw, "complete": true}, nil
	case "sendrawtransaction":
		return n.send(ocArg[string](n.t, p, 0))
	}
	n.t.Errorf("the scripted node was asked %s, which it does not answer", method)
	return nil, ocRefusal(-32601, "Method not found")
}

// ocScriptOf returns the pay-to-script-hash script of a base58 address.
func ocScriptOf(address string) []byte {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	v := new(big.Int)
	for _, c := range address {
		v.Mul(v, big.NewInt(58)).Add(v, big.NewInt(int64(strings.IndexRune(alphabet, c))))
	}
	b := v.Bytes() // a version byte, the hash of 20 bytes, a checksum of 4
	return append(append([]byte{0xa9, 20}, b[len(b)-24:len(b)-4]...), 0x87)
}

// block prints a block: its transactions on Bitcoin and Litecoin, their
// identifiers on Dogecoin.
func (n *ocNode) block(hash string) (any, error) {
	for h, b := range n.blocks {
		if b.hash != hash {
			continue
		}
		if int64(h) == n.pruned {
			return nil, ocRefusal(-1, "Block not available (pruned data)")
		}
		out := map[string]any{"hash": hash, "height": h}
		if h > 0 {
			out["previousblockhash"] = n.blocks[h-1].hash
		}
		txs := []any{}
		for _, t := range b.txs {
			if n.chain == otherchain.Dogecoin {
				txs = append(txs, t.id)
			} else {
				txs = append(txs, n.printed(t))
			}
		}
		out["tx"] = txs
		if n.read != nil {
			n.read(int64(h))
		}
		return out, nil
	}
	return nil, ocRefusal(rpc.CodeInvalidAddressOrKey, "Block not found")
}

// txout is gettxout: the output while no block spends it and, with the
// mempool counted, while nothing that waits spends it.
func (n *ocNode) txout(txid string, vout uint32, mempool bool) any {
	t, height, place := n.transaction(txid)
	spend, spentAt := n.spender(txid, vout)
	if t == nil || int(vout) >= len(t.tx.Outputs) || (height == 0 && !mempool) || (spend != nil && (spentAt > 0 || mempool)) {
		return nil
	}
	out := map[string]any{"bestblock": n.best(), "confirmations": 0, "value": ocCoins(t.tx.Outputs[vout].Value), "coinbase": height > 0 && place == 0,
		"scriptPubKey": map[string]string{"hex": hex.EncodeToString(t.tx.Outputs[vout].Script)}}
	if height > 0 {
		out["confirmations"] = n.tip() - height + 1
	}
	return out
}

// since is listsinceblock: the wallet's transactions with fewer
// confirmations than the block named has, and all of them for a block the
// node does not know.
func (n *ocNode) since(hash string) any {
	depth := int64(-1)
	for h, b := range n.blocks {
		if b.hash == hash && hash != "" {
			depth = n.tip() - int64(h) + 1
		}
	}
	list := []map[string]any{}
	for id, address := range n.wallet {
		confirmations := int64(0)
		if _, height, _ := n.transaction(id); height > 0 {
			confirmations = n.tip() - height + 1
		}
		if depth < 0 || confirmations < depth {
			list = append(list, map[string]any{"address": address, "category": "send", "txid": id, "confirmations": confirmations})
		}
	}
	return map[string]any{"transactions": list, "lastblock": n.best()}
}

// replaces reports whether the node takes a spend that pays more in the place
// of one that waits: Bitcoin Core whatever it is, Dogecoin Core one that
// signals, as a refund does and a claim does not, Litecoin Core none.
func (n *ocNode) replaces(waiting *ocTx) bool {
	return n.chain == otherchain.Bitcoin || (n.chain == otherchain.Dogecoin && waiting.tx.Inputs[0].Sequence < 0xfffffffe)
}

// send takes a transaction as a node does. One its mempool holds is no
// error, one in a block is refused by whether an output of it is unspent,
// one that is not final is refused, and one that spends what a waiting
// transaction spends takes its place at a higher fee where the node
// replaces, and is refused where it does not.
func (n *ocNode) send(raw string) (any, error) {
	t := n.parsed(raw)
	if _, height, _ := n.transaction(t.id); height == 0 {
		return t.id, nil
	} else if height > 0 {
		for vout := range t.tx.Outputs {
			if spend, _ := n.spender(t.id, uint32(vout)); spend == nil {
				return nil, ocRefusal(rpc.CodeTransactionAlreadyInChain, "Transaction already in block chain")
			}
		}
		return nil, ocRefusal(rpc.CodeVerifyError, "bad-txns-inputs-missingorspent")
	}
	if int64(t.tx.LockTime) > n.tip() {
		return nil, ocRefusal(rpc.CodeVerifyRejected, "non-final")
	}
	var replaced []*ocTx
	for _, in := range t.tx.Inputs {
		prev, _, _ := n.transaction(in.Prev.TxID)
		spend, height := n.spender(in.Prev.TxID, in.Prev.Index)
		switch {
		case spend != nil && height > 0, prev != nil && int(in.Prev.Index) >= len(prev.tx.Outputs):
			return nil, ocRefusal(rpc.CodeVerifyError, "bad-txns-inputs-missingorspent")
		case spend != nil && (!n.replaces(spend) || n.fee(t) <= n.fee(spend)):
			return nil, ocRefusal(rpc.CodeVerifyRejected, "txn-mempool-conflict")
		case spend != nil:
			replaced = append(append(replaced, spend), n.below(spend)...)
		}
	}
	n.drop(replaced...)
	n.pool, n.sent = append(n.pool, t), append(n.sent, t.id)
	if address, ok := n.signed[t.id]; ok {
		n.wallet[t.id] = address
	}
	if n.taken != nil {
		return nil, n.taken
	}
	if n.alias != "" {
		return n.alias, nil
	}
	return t.id, nil
}

// ocWorld is one lock of a swap on a scripted node, with the leg over it.
type ocWorld struct {
	t      *testing.T
	node   *ocNode
	set    Otherchain
	leg    Leg
	terms  Terms
	secret [32]byte
	// funder and claimer are the contract of the lock with the key of the
	// party that funds it and of the party that claims it.
	funder, claimer Contract
	// notes are the identifiers noted, in order, with each one's bytes and
	// index. inNote runs once inside the next note, and noteErr is its answer.
	notes   []string
	raws    map[string]string
	indexes map[string]uint32
	inNote  func()
	noteErr error
}

var ocRates = map[otherchain.Chain]int64{otherchain.Bitcoin: 2_000, otherchain.Litecoin: 2_000, otherchain.Dogecoin: 1_000_000}

// newOcWorld puts the lock of a chain's regtest network at which of a swap's
// two locks; the other lock is Soqucoin's.
func newOcWorld(t *testing.T, chain otherchain.Chain, which Which) *ocWorld {
	t.Helper()
	params, err := otherchain.ParamsFor(chain, otherchain.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	genesis := params.GenesisHashes()[0]
	w := &ocWorld{t: t, node: newOcNode(t, chain, "regtest", genesis), raws: map[string]string{}, indexes: map[string]uint32{},
		set: Otherchain{Chain: chain, Network: otherchain.Regtest, Genesis: genesis, FeePerKB: ocRates[chain]}}
	w.set.Node = w.node
	w.node.index = chain == otherchain.Dogecoin // its blocks are read one transaction a call, from the index
	if w.leg, err = w.set.Leg(); err != nil {
		t.Fatal(err)
	}
	copy(w.secret[:], fill(0x5e, 32))
	refund, claim := fill(0x11, 32), fill(0x22, 32)
	hashOf := func(key []byte) []byte {
		k, err := otherchain.NewKey(key)
		if err != nil {
			t.Fatal(err)
		}
		h := k.KeyHash()
		return h[:]
	}
	other := Lock{Side: Side{Chain: lockpair.Chain(chain), Network: genesis, Amount: ocAmount}, ClaimKeyHash: hashOf(claim), RefundKeyHash: hashOf(refund), LockHeight: ocLock}
	soq := Lock{Side: Side{Chain: lockpair.Soqucoin, Network: types.Regtest.GenesisHash, Amount: soqAmount}, ClaimKeyHash: fill(0x33, 32), RefundKeyHash: fill(0x44, 32), LockHeight: soqLock}
	w.terms = Terms{Version: Version, Hash: sha256.Sum256(w.secret[:]), Initiator: other, Responder: soq}
	if which == LockR {
		w.terms.Initiator, w.terms.Responder = soq, other
	}
	w.funder, w.claimer = Contract{Terms: w.terms, Lock: which, Key: refund}, Contract{Terms: w.terms, Lock: which, Key: claim}
	return w
}

func (w *ocWorld) note(txid string, index uint32, raw string) error {
	if f := w.inNote; f != nil {
		w.inNote = nil
		f()
	}
	if w.noteErr != nil {
		return w.noteErr
	}
	w.notes, w.raws[txid], w.indexes[txid] = append(w.notes, txid), raw, index
	return nil
}

// last is the identifier noted last.
func (w *ocWorld) last() string { return w.notes[len(w.notes)-1] }

func (w *ocWorld) side() Side {
	if w.funder.Lock == LockR {
		return w.terms.Responder.Side
	}
	return w.terms.Initiator.Side
}

// tip is the node's tip as the leg gives it.
func (w *ocWorld) tip() Tip {
	w.t.Helper()
	tip, err := w.leg.Tip(bg, w.side())
	if err != nil {
		w.t.Fatal(err)
	}
	return tip
}

// script is the output script of the lock.
func (w *ocWorld) script() []byte {
	w.t.Helper()
	l := w.leg.(timed).leg.(*other)
	contract, _, err := l.terms(w.funder)
	if err != nil {
		w.t.Fatal(err)
	}
	script, err := contract.OutputScript(l.params, otherchain.P2SH)
	if err != nil {
		w.t.Fatal(err)
	}
	return script
}

// pays puts a transaction of another wallet that pays the lock's script into
// the mempool.
func (w *ocWorld) pays(value int64) *ocTx {
	w.node.coins++
	t := w.node.made(&otherchain.Tx{Version: 2, Inputs: []otherchain.TxIn{{Prev: otherchain.OutPoint{TxID: fmt.Sprintf("%064x", 0xe0000+w.node.coins)}, ScriptSig: []byte{1, 0x51}, Sequence: 0xffffffff}},
		Outputs: []otherchain.TxOut{{Value: value, Script: w.script()}}})
	w.node.pool = append(w.node.pool, t)
	return t
}

// locked funds lock I through the leg, brings it to a depth and finds it.
func (w *ocWorld) locked(depth int64) Found {
	w.t.Helper()
	if err := w.leg.Fund(bg, w.funder, nil, w.tip(), w.note); err != nil {
		w.t.Fatalf("Fund: %v", err)
	}
	w.node.mine(depth)
	found, err := w.leg.Find(bg, w.funder, ocTip-10)
	if err != nil || len(found) != 1 || found[0].TxID != w.notes[0] {
		w.t.Fatalf("Find: %+v, %v", found, err)
	}
	return found[0]
}

// claimed claims the lock through the leg and returns the claim.
func (w *ocWorld) claimed(lock Found) string {
	w.t.Helper()
	if err := w.leg.Claim(bg, w.claimer, lock, w.secret, lockpair.MinInclusion(lockpair.Chain(w.set.Chain)), w.note); err != nil {
		w.t.Fatalf("Claim: %v", err)
	}
	return w.last()
}

// refunded brings the chain to the lock height and takes the lock back.
func (w *ocWorld) refunded(lock Found) string {
	w.t.Helper()
	if left := ocLock - w.node.tip(); left > 0 {
		w.node.mine(left)
	}
	if err := w.leg.Refund(bg, w.funder, lock, "", w.note); err != nil {
		w.t.Fatalf("Refund: %v", err)
	}
	return w.last()
}

// pair is lock I as a responder read it, under which a lock R of the world
// holds, and nil for a world whose lock is lock I.
func (w *ocWorld) pair() *lockpair.Lock {
	if w.funder.Lock != LockR {
		return nil
	}
	return &lockpair.Lock{Chain: lockpair.Soqucoin, LockHeight: soqTip + 20_000, Tip: soqTip, ReadAt: time.Now(), Depth: soqDepth, Inclusion: 10}
}

// at returns a leg of the world's settings at another fee rate.
func (w *ocWorld) at(rate int64) Leg {
	w.t.Helper()
	set := w.set
	set.FeePerKB = rate
	leg, err := set.Leg()
	if err != nil {
		w.t.Fatal(err)
	}
	return leg
}

// spendOf returns what package otherchain signs a spend of the lock with.
func (w *ocWorld) spendOf(c Contract, at Found) (otherchain.Params, otherchain.Lock, otherchain.Key, []byte) {
	w.t.Helper()
	l := w.leg.(timed).leg.(*other)
	lock, key, payTo, err := l.spend(c, at)
	if err != nil {
		w.t.Fatal(err)
	}
	lock.Value = at.Value
	return l.params, lock, key, payTo
}

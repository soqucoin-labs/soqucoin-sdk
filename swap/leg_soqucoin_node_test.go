// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The leg of Soqucoin runs here against a scripted node: blocks, a mempool
// and the answers a case sets. Package htlc makes every call of it, so a case
// holds what the leg adds to that package and what it hands on.

const (
	soqAmount = 250 * types.ShorsPerSOQ
	soqLine30 = 1_000 * types.ShorsPerSOQ // the amount waits 30 confirmations
	soqDepth  = 30
	soqTip    = 1_000
	soqLock   = soqTip + 400
)

type soqBlock struct {
	hash string
	txs  []*tx.Transaction
}

// soqNode is the scripted node.
type soqNode struct {
	chain  string
	blocks []soqBlock // by height
	pool   []*tx.Transaction
	// behind is how many headers the node holds above its blocks, forks counts
	// the reorganisations, and index says the node serves every transaction.
	behind int64
	forks  int
	index  bool
	ibd    bool
	// ghosts are identifiers the mempool lists and the node serves no more,
	// and hook runs once when a call of its name is asked.
	ghosts []string
	hook   map[string]func()
	// pruned says the node prints the spends of its blocks without their witnesses.
	pruned bool
	// fail is the answer of a call by its name. taken is the answer of a
	// broadcast the node took all the same. stall makes every call wait for
	// its context to end.
	fail  map[string]error
	taken error
	stall bool
	// stuck keeps the mempool out of every block, and rate is the fee rate
	// the node estimates, the recommended one at zero. bytes, when set, is
	// what the node serves as a transaction's bytes.
	stuck bool
	rate  int64
	bytes func(*tx.Transaction) string
	// sent are the transactions that reached the node, calls counts what it
	// was asked, and read runs once a block was read.
	sent  []string
	calls int
	asks  map[string]int // the calls by name
	read  func(height int64)
	ids   map[*tx.Transaction]string
}

// id is a transaction's identifier, computed once.
func (n *soqNode) id(t *tx.Transaction) string {
	if _, ok := n.ids[t]; !ok {
		n.ids[t] = t.TxID()
	}
	return n.ids[t]
}

func newSoqNode() *soqNode {
	n := &soqNode{chain: types.Regtest.ChainID, fail: map[string]error{}, hook: map[string]func(){}, asks: map[string]int{}, ids: map[*tx.Transaction]string{}, blocks: []soqBlock{{hash: types.Regtest.GenesisHash}}}
	n.mine(soqTip)
	return n
}

func (n *soqNode) tip() int64 { return int64(len(n.blocks)) - 1 }

// mine adds blocks. The first takes the mempool.
func (n *soqNode) mine(count int64) {
	for ; count > 0; count-- {
		b := soqBlock{hash: fmt.Sprintf("%056x%08x", n.forks, len(n.blocks))}
		if !n.stuck {
			b.txs, n.pool = n.pool, nil
		}
		n.blocks = append(n.blocks, b)
	}
}

// replace reorganises the chain from a height to the same tip: the blocks
// from there are new and empty, and what they and the mempool held is gone.
func (n *soqNode) replace(from int64) {
	top := n.tip()
	n.blocks, n.pool = n.blocks[:from], nil
	n.forks++
	n.mine(top - from + 1)
}

func (n *soqNode) ask(ctx context.Context, call string) error {
	n.calls++
	n.asks[call]++
	if h := n.hook[call]; h != nil {
		delete(n.hook, call)
		h()
	}
	if n.stall {
		<-ctx.Done()
		return ctx.Err()
	}
	return n.fail[call]
}

// transaction returns a transaction the node holds and the height of its
// block, 0 in the mempool.
func (n *soqNode) transaction(txid string) (*tx.Transaction, int64) {
	for h, b := range n.blocks {
		for _, t := range b.txs {
			if n.id(t) == txid {
				return t, int64(h)
			}
		}
	}
	for _, t := range n.pool {
		if n.id(t) == txid {
			return t, 0
		}
	}
	return nil, -1
}

// spender returns the transaction that spends an outpoint and the height of
// its block, 0 in the mempool.
func (n *soqNode) spender(txid string, vout uint32) (*tx.Transaction, int64) {
	spendsIt := func(t *tx.Transaction) bool {
		for _, in := range t.Inputs {
			if prevID(in) == txid && in.Vout == vout {
				return true
			}
		}
		return false
	}
	for h, b := range n.blocks {
		for _, t := range b.txs {
			if spendsIt(t) {
				return t, int64(h)
			}
		}
	}
	for _, t := range n.pool {
		if spendsIt(t) {
			return t, 0
		}
	}
	return nil, -1
}

func (n *soqNode) GetBlockchainInfo(ctx context.Context) (*rpc.BlockchainInfo, error) {
	if err := n.ask(ctx, "info"); err != nil {
		return nil, err
	}
	return &rpc.BlockchainInfo{Chain: n.chain, Blocks: n.tip(), Headers: n.tip() + n.behind, BestBlockHash: n.blocks[n.tip()].hash, InitialSync: n.ibd,
		ActivationHeights: map[string]int64{"p2wsh_dilithium": 0, "dilithium_keyhash": 0, "v6_controlflow": 0}}, nil
}

func (n *soqNode) GetTxOut(ctx context.Context, txid string, vout uint32, mempool bool) (*rpc.TxOut, error) {
	if err := n.ask(ctx, "txout"); err != nil {
		return nil, err
	}
	t, height := n.transaction(txid)
	spend, spentAt := n.spender(txid, vout)
	if t == nil || int(vout) >= len(t.Outputs) || (height == 0 && !mempool) || (spend != nil && (spentAt > 0 || mempool)) {
		return nil, nil
	}
	out := &rpc.TxOut{BestBlock: n.blocks[n.tip()].hash, Value: t.Outputs[vout].Value,
		ScriptPubKey: rpc.ScriptPubKey{Hex: hex.EncodeToString(t.Outputs[vout].ScriptPubKey)}}
	if height > 0 {
		out.Confirmations = n.tip() - height + 1
	}
	return out, nil
}

// Broadcast takes a transaction as a node does: one it holds is no error, one
// that is not final is refused, and one that spends what a waiting
// transaction spends takes its place.
func (n *soqNode) Broadcast(ctx context.Context, rawTxHex, txid string) (string, error) {
	if err := n.ask(ctx, "broadcast"); err != nil {
		return "", err
	}
	t, err := tx.DeserializeHex(rawTxHex)
	if err != nil || t.TxID() != txid {
		return "", fmt.Errorf("%w: not the transaction %s", rpc.ErrPermanent, txid)
	}
	if held, _ := n.transaction(txid); held != nil {
		return txid, nil
	}
	if int64(t.LockTime) > n.tip() {
		return "", fmt.Errorf("%w: non-final", rpc.ErrPermanent)
	}
	for _, in := range t.Inputs {
		old, height := n.spender(prevID(in), in.Vout)
		if height > 0 {
			return "", fmt.Errorf("%w: missing inputs", rpc.ErrPermanent)
		}
		if old != nil {
			n.drop(old)
		}
	}
	n.pool, n.sent = append(n.pool, t), append(n.sent, txid)
	if n.taken != nil {
		return "", n.taken
	}
	return txid, nil
}

// drop takes a transaction and what spends it out of the mempool.
func (n *soqNode) drop(old *tx.Transaction) {
	var kept []*tx.Transaction
	for _, t := range n.pool {
		if t != old {
			kept = append(kept, t)
		}
	}
	n.pool = kept
	for child, _ := n.spender(old.TxID(), 0); child != nil; child, _ = n.spender(old.TxID(), 0) {
		n.drop(child)
	}
}

func (n *soqNode) GetBlockHash(ctx context.Context, height int64) (string, error) {
	if err := n.ask(ctx, "hash"); err != nil {
		return "", err
	}
	if height < 0 || height > n.tip() {
		return "", fmt.Errorf("%w: no block at %d", rpc.ErrPermanent, height)
	}
	return n.blocks[height].hash, nil
}

func (n *soqNode) GetBlock(ctx context.Context, hash string, verbosity int) (json.RawMessage, error) {
	if err := n.ask(ctx, "block"); err != nil {
		return nil, err
	}
	type vin struct {
		TxID    string   `json:"txid"`
		Vout    uint32   `json:"vout"`
		Witness []string `json:"txinwitness"`
	}
	type vout struct {
		Value        json.Number       `json:"value"`
		ScriptPubKey map[string]string `json:"scriptPubKey"`
	}
	type entry struct {
		TxID string `json:"txid"`
		Vin  []vin  `json:"vin"`
		Vout []vout `json:"vout"`
	}
	for h, b := range n.blocks {
		if b.hash != hash || verbosity != 2 {
			continue
		}
		block := struct {
			Previous string  `json:"previousblockhash,omitempty"`
			Tx       []entry `json:"tx"`
		}{Tx: []entry{}}
		if h > 0 {
			block.Previous = n.blocks[h-1].hash
		}
		for _, t := range b.txs {
			e := entry{TxID: t.TxID()}
			for _, in := range t.Inputs {
				v := vin{TxID: prevID(in), Vout: in.Vout}
				for _, item := range in.WitnessData {
					if !n.pruned {
						v.Witness = append(v.Witness, hex.EncodeToString(item))
					}
				}
				e.Vin = append(e.Vin, v)
			}
			for _, o := range t.Outputs {
				e.Vout = append(e.Vout, vout{json.Number(fmt.Sprintf("%d.%08d", o.Value/types.ShorsPerSOQ, o.Value%types.ShorsPerSOQ)),
					map[string]string{"hex": hex.EncodeToString(o.ScriptPubKey)}})
			}
			block.Tx = append(block.Tx, e)
		}
		raw, err := json.Marshal(block)
		if n.read != nil {
			n.read(int64(h))
		}
		return raw, err
	}
	return nil, fmt.Errorf("%w: no block %q at verbosity %d", rpc.ErrPermanent, hash, verbosity)
}

func (n *soqNode) FeeRateShorsPerVB(ctx context.Context, _ int) (rpc.FeeEstimate, error) {
	return rpc.FeeEstimate{Rate: max(n.rate, types.RecommendedFeeRate), NodeRate: n.rate, Blocks: 2}, n.ask(ctx, "estimate")
}

// entry is the mempool entry of a waiting transaction, with what spends it.
func (n *soqNode) entry(t *tx.Transaction) *rpc.MempoolEntry {
	fee := -t.Outputs[0].Value
	for _, in := range t.Inputs {
		if funded, _ := n.transaction(prevID(in)); funded != nil {
			fee += funded.Outputs[in.Vout].Value
		}
	}
	e := &rpc.MempoolEntry{Size: t.VSize(), Fee: fee, ModifiedFee: fee, DescendantCount: 1, DescendantSize: t.VSize(), DescendantFees: fee}
	if child, height := n.spender(t.TxID(), 0); child != nil && height == 0 {
		below := n.entry(child)
		e.DescendantCount, e.DescendantSize, e.DescendantFees = e.DescendantCount+below.DescendantCount, e.DescendantSize+below.DescendantSize, e.DescendantFees+below.DescendantFees
	}
	return e
}

func (n *soqNode) GetMempoolEntry(ctx context.Context, txid string) (*rpc.MempoolEntry, error) {
	if err := n.ask(ctx, "entry"); err != nil {
		return nil, err
	}
	if t, height := n.transaction(txid); t != nil && height == 0 {
		return n.entry(t), nil
	}
	return nil, nil
}

func (n *soqNode) MempoolSpender(ctx context.Context, txid string, vout uint32, _ int64) (*rpc.MempoolSpend, error) {
	if err := n.ask(ctx, "spender"); err != nil {
		return nil, err
	}
	if t, height := n.spender(txid, vout); t != nil && height == 0 {
		return &rpc.MempoolSpend{TxID: t.TxID(), Hex: t.SerializeHex(), Entry: *n.entry(t)}, nil
	}
	return nil, nil
}

// Call answers getrawmempool and getrawtransaction. Without an index the node
// serves a transaction of a block only while one of its outputs is unspent.
func (n *soqNode) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if err := n.ask(ctx, method); err != nil {
		return nil, err
	}
	switch method {
	case "getrawmempool":
		ids := append([]string{}, n.ghosts...)
		for _, t := range n.pool {
			ids = append(ids, t.TxID())
		}
		return json.Marshal(ids)
	case "getrawtransaction":
		txid, _ := params[0].(string)
		t, height := n.transaction(txid)
		served := t != nil && (height == 0 || n.index)
		for i := 0; t != nil && !served && i < len(t.Outputs); i++ {
			_, spentAt := n.spender(txid, uint32(i))
			served = spentAt < 1
		}
		if served {
			if n.bytes != nil {
				return json.Marshal(n.bytes(t))
			}
			return json.Marshal(t.SerializeHex())
		}
		return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "No such mempool or blockchain transaction"}
	}
	return nil, fmt.Errorf("%w: %s %v", rpc.ErrPermanent, method, params)
}

// soqWorld is one contract on Soqucoin with its two parties over one node.
type soqWorld struct {
	t            *testing.T
	node         *soqNode
	payer, payee Leg
	payerAddress string
	terms        Terms
	contract     Contract
	secret       [32]byte
	// notes are the transactions the legs handed to their note, in order, and
	// noteErr is the note's answer.
	notes   []string
	indexes []uint32
	raws    map[string]string
	noteErr error
	onNote  func()
	paid    byte
	funded  int
}

// script is the lock's script, from the terms and not from the leg.
func (w *soqWorld) script() []byte {
	w.t.Helper()
	script, err := htlc.Params{Hash: w.terms.Hash, PayeeKeyHash: soqKeys.hashes[1], PayerKeyHash: soqKeys.hashes[0], LockHeight: soqLock}.OutputScript()
	if err != nil {
		w.t.Fatal(err)
	}
	return script
}

// pays puts into the mempool a transaction of anyone that pays a script a
// value, and one that spends an output.
func (w *soqWorld) pays(script []byte, value int64) *tx.Transaction {
	w.paid++
	return w.spends([32]byte{0x77, w.paid}, script, value)
}

func (w *soqWorld) spends(id [32]byte, script []byte, value int64) *tx.Transaction {
	t := &tx.Transaction{Version: 1, Inputs: []tx.TxInput{{TxID: id, Sequence: 0xffffffff}}, Outputs: []tx.TxOutput{{Value: value, ScriptPubKey: script}}}
	w.node.pool = append(w.node.pool, t)
	return t
}

// asLockR makes the contract lock R of a swap whose lock I is on Litecoin, with
// the same script, and returns lock I as a responder read it.
func (w *soqWorld) asLockR() *lockpair.Lock {
	w.terms.Initiator, w.terms.Responder = w.terms.Responder, w.terms.Initiator
	w.contract = Contract{Terms: w.terms, Lock: LockR}
	return &lockpair.Lock{Chain: lockpair.Litecoin, LockHeight: w.terms.Initiator.LockHeight, Tip: w.terms.Initiator.LockHeight - 1_200,
		ReadAt: time.Now(), Depth: 12, Inclusion: 6}
}

var soqKeys struct {
	once      sync.Once
	manager   *keys.Manager
	addresses [2]string
	hashes    [2][32]byte
	err       error
}

// newSoqWorld returns a contract of lock I on Soqucoin's regtest that nothing
// funds yet, over a node at soqTip. The two keys are made once a run.
func newSoqWorld(t *testing.T) *soqWorld {
	t.Helper()
	k := &soqKeys
	k.once.Do(func() {
		k.manager = keys.NewManager(filepath.Join(t.TempDir(), "keys.enc"), "the leg's tests")
		if k.err = k.manager.LoadOrCreate(); k.err != nil {
			return
		}
		for i := range k.addresses {
			var pair *keys.KeyPair
			for n := byte(0); ; n++ { // a seed whose key begins with the node's invalid-key marker derives nothing
				seed := [keys.SeedSize]byte{n, byte(i + 1)}
				if pair, k.err = keys.FromSeed(types.Regtest.HRP, seed); k.err == nil {
					break
				}
			}
			if k.err = k.manager.ImportPrivateKey(pair.PrivateKey, pair.PublicKey, pair.Address); k.err != nil {
				return
			}
			k.addresses[i] = pair.Address
			if k.hashes[i], k.err = htlc.KeyHash(pair.PublicKey); k.err != nil {
				return
			}
		}
	})
	if k.err != nil {
		t.Fatal(k.err)
	}
	w := &soqWorld{t: t, node: newSoqNode(), payerAddress: k.addresses[0], secret: [32]byte(fill(0x5e, 32)), raws: map[string]string{}}
	w.terms = Terms{Version: Version, Hash: sha256.Sum256(w.secret[:]),
		Initiator: Lock{Side: Side{Chain: lockpair.Soqucoin, Network: types.Regtest.GenesisHash, Amount: soqAmount},
			ClaimKeyHash: k.hashes[1][:], RefundKeyHash: k.hashes[0][:], LockHeight: soqLock},
		Responder: Lock{Side: Side{Chain: lockpair.Litecoin, Network: litecoinRegtest, Amount: 50_000_000},
			ClaimKeyHash: fill(0x10, 20), RefundKeyHash: fill(0xa0, 20), LockHeight: 3_200}}
	w.contract = Contract{Terms: w.terms, Lock: LockI}
	w.payer, w.payee = w.leg(k.addresses[0]), w.leg(k.addresses[1])
	return w
}

// leg returns a leg of the party that holds an address.
func (w *soqWorld) leg(address string) Leg { return w.legWithin(address, 5*time.Second) }

func (w *soqWorld) legWithin(address string, limit time.Duration) Leg {
	w.t.Helper()
	leg, err := Soqucoin{Node: w.node, Party: htlc.Party{Network: types.Regtest, Signer: soqKeys.manager, Address: address},
		Line30: soqLine30, Inputs: w.inputs, Limit: limit}.Leg()
	if err != nil {
		w.t.Fatal(err)
	}
	return leg
}

// inputs is one output of the payer's address, of twice the amount, that the
// node is never asked for: another one at every call.
func (w *soqWorld) inputs(context.Context) ([]types.UTXO, error) {
	w.funded++
	return []types.UTXO{{TxID: strings.Repeat(fmt.Sprintf("%02x", 0x3c+w.funded), 32), Vout: 0, Value: 2 * soqAmount, Address: w.payerAddress}}, nil
}

func (w *soqWorld) note(txid string, index uint32, raw string) error {
	if w.onNote != nil {
		w.onNote()
	}
	if w.noteErr != nil {
		return w.noteErr
	}
	w.notes, w.indexes, w.raws[txid] = append(w.notes, txid), append(w.indexes, index), raw
	return nil
}

// tip is the node's tip as a machine reads it before it searches for a lock.
// The node is not asked.
func (w *soqWorld) tip() Tip {
	return Tip{Height: w.node.tip(), Hash: w.node.blocks[w.node.tip()].hash}
}

// locked funds the contract and returns its lock at a depth.
func (w *soqWorld) locked(depth int64) Found {
	w.t.Helper()
	if err := w.payer.Fund(context.Background(), w.contract, nil, w.tip(), w.note); err != nil {
		w.t.Fatalf("Fund: %v", err)
	}
	w.node.mine(depth)
	found, err := w.payee.Find(context.Background(), w.contract, soqTip-soqDepth)
	if err != nil || len(found) != 1 {
		w.t.Fatalf("Find: %d outputs, %v", len(found), err)
	}
	return found[0]
}

// claimed has the payee claim the lock, and returns the claim's identifier.
func (w *soqWorld) claimed(lock Found) string {
	w.t.Helper()
	if err := w.payee.Claim(context.Background(), w.contract, lock, w.secret, 10, w.note); err != nil {
		w.t.Fatalf("Claim: %v", err)
	}
	return w.notes[len(w.notes)-1]
}

// refunded brings the tip to the lock height and has the payer refund.
func (w *soqWorld) refunded(lock Found) string {
	w.t.Helper()
	w.node.mine(soqLock - w.node.tip())
	if err := w.payer.Refund(context.Background(), w.contract, lock, "", w.note); err != nil {
		w.t.Fatalf("Refund: %v", err)
	}
	return w.notes[len(w.notes)-1]
}

package otherchain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// fakeChain is a fakeNode that answers a chain of blocks and a mempool in
// the nodes' printed forms.
type fakeChain struct {
	*fakeNode
	f fixture
	// blocks holds the printed transactions of each block by height; the
	// block at height h has the hash "hash-h" and names "hash-(h-1)".
	blocks map[int64][]map[string]interface{}
	// prev names, by height, a block whose previousblockhash is not the
	// hash of the block below it; moved names a height whose hash differs
	// from the second time it is asked for.
	prev  map[int64]string
	moved map[int64]string
	asked map[int64]int
	// lost names, by height, a block the node no longer has once it was
	// asked for that many times; count answers getblockcount.
	lost  map[int64]int
	count int64
	// pool is the mempool; gone are entries getrawtransaction no longer
	// finds.
	pool []map[string]interface{}
	gone map[string]bool
	// unspent answers gettxout by whether the mempool is counted. From its
	// ask number backAt on, when that is set, the output is unspent.
	unspent map[bool]bool
	backAt  int
	// best answers getbestblockhash; empty is the tip the node reports in
	// getblockchaininfo.
	best string
}

// newChain returns a synchronised regtest node of the fixture's chain whose
// tip is the highest block given.
func newChain(t *testing.T, f fixture, blocks map[int64][]map[string]interface{}) *fakeChain {
	t.Helper()
	c := &fakeChain{fakeNode: &fakeNode{}, f: f, blocks: blocks, asked: map[int64]int{}, unspent: map[bool]bool{}}
	var tip int64
	for h := range blocks {
		tip = max(tip, h)
	}
	onChain(c.fakeNode, regtestAt(f, tip))
	genesis := c.answers["getblockhash"]
	c.answers["getblockhash"] = func(p []interface{}) (interface{}, error) {
		h, ok := p[0].(int64)
		if !ok || h == 0 {
			return genesis(p)
		}
		if _, ok := c.blocks[h]; !ok {
			return nil, fmt.Errorf("fake node: no block at %d", h)
		}
		c.asked[h]++
		if times, ok := c.lost[h]; ok && c.asked[h] > times {
			return nil, errors.New("Block height out of range")
		}
		if hash, ok := c.moved[h]; ok && c.asked[h] > 1 {
			return hash, nil
		}
		return fmt.Sprintf("hash-%d", h), nil
	}
	c.answers["getblockcount"] = func([]interface{}) (interface{}, error) { return c.count, nil }
	c.answers["getblock"] = func(p []interface{}) (interface{}, error) {
		var h int64
		if _, err := fmt.Sscanf(p[0].(string), "hash-%d", &h); err != nil {
			return nil, fmt.Errorf("fake node: getblock %v", p)
		}
		prev, ok := c.prev[h]
		if !ok {
			prev = fmt.Sprintf("hash-%d", h-1)
		}
		block := map[string]interface{}{"previousblockhash": prev}
		switch {
		case f.p.chain == Dogecoin && p[1] == true:
			ids := []interface{}{}
			for _, tx := range c.blocks[h] {
				ids = append(ids, tx["txid"])
			}
			block["tx"] = ids
		case f.p.chain != Dogecoin && p[1] == 2:
			block["tx"] = c.blocks[h]
		default:
			return nil, fmt.Errorf("fake node: getblock of %s at verbosity %v", f.p.chain, p[1])
		}
		return block, nil
	}
	c.answers["getrawtransaction"] = func(p []interface{}) (interface{}, error) {
		if len(p) != 2 || p[1] != true {
			return nil, fmt.Errorf("fake node: getrawtransaction %v is not verbose", p)
		}
		if c.gone[p[0].(string)] {
			return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "No such mempool or blockchain transaction"}
		}
		for _, txs := range c.blocks {
			for _, tx := range txs {
				if tx["txid"] == p[0] {
					return tx, nil
				}
			}
		}
		for _, tx := range c.pool {
			if tx["txid"] == p[0] {
				return tx, nil
			}
		}
		return nil, errors.New("No such mempool or blockchain transaction")
	}
	c.answers["getbestblockhash"] = func([]interface{}) (interface{}, error) {
		if c.best != "" {
			return c.best, nil
		}
		return regtestAt(f, tip).best, nil
	}
	c.answers["getrawmempool"] = func([]interface{}) (interface{}, error) {
		ids := []interface{}{}
		for _, tx := range c.pool {
			ids = append(ids, tx["txid"])
		}
		return ids, nil
	}
	c.answers["gettxout"] = func(p []interface{}) (interface{}, error) {
		if !c.unspent[p[2].(bool)] && (c.backAt == 0 || c.asks("gettxout") < c.backAt) {
			return nil, nil
		}
		return txout(t, f, 1, "1.00000000", nil)(p)
	}
	return c
}

// asks counts the calls of one method.
func (c *fakeChain) asks(method string) int {
	n := 0
	for _, m := range c.calls {
		if m == method {
			n++
		}
	}
	return n
}

// id returns a transaction identifier that is b repeated.
func id(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

// pay prints a transaction with the given identifier that spends an output
// of no interest and pays each value to script, in order.
func pay(txid string, script []byte, values ...int64) map[string]interface{} {
	vout := []interface{}{}
	for i, v := range values {
		vout = append(vout, map[string]interface{}{"value": coins(v), "n": i, "scriptPubKey": map[string]string{"hex": hex.EncodeToString(script)}})
	}
	return map[string]interface{}{
		"txid": txid,
		"hex":  bytesOf(txid),
		"vin":  []interface{}{map[string]interface{}{"txid": id(0xee), "vout": 0, "scriptSig": map[string]string{"hex": "00"}}},
		"vout": vout,
	}
}

// bytesOf is what the fake chain prints as the bytes of a transaction. No
// reader parses them.
func bytesOf(txid string) string { return "0200" + txid }

// spendWith prints a transaction with the given identifier whose inputs
// spend the outpoints with the scriptSigs, in order.
func spendWith(txid string, ins ...interface{}) map[string]interface{} {
	vin := []interface{}{}
	for i := 0; i < len(ins); i += 2 {
		at := ins[i].(OutPoint)
		vin = append(vin, map[string]interface{}{"txid": at.TxID, "vout": at.Index, "scriptSig": map[string]string{"hex": hex.EncodeToString(ins[i+1].([]byte))}})
	}
	return map[string]interface{}{"txid": txid, "vin": vin, "vout": []interface{}{}}
}

func coinbase(txid string, script []byte, value int64) map[string]interface{} {
	tx := pay(txid, script, value)
	tx["vin"] = []interface{}{map[string]interface{}{"coinbase": "01"}}
	return tx
}

var threeChains = []Chain{Bitcoin, Litecoin, Dogecoin}

// The attack on the find: anyone who knows the script pays it less than the
// amount, before the real funding. That output is not the lock.
func TestFindLockPassesOverALowerValuePlacedFirst(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		script := contractOutput(t, f, 0).Script
		other := []byte{0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x87}
		amount := f.lock.Value
		c := newChain(t, f, map[int64][]map[string]interface{}{
			4: {coinbase(id(0x40), other, 50)},
			5: {coinbase(id(0x50), script, amount), pay(id(0x51), script, amount-1), pay(id(0x52), other, amount)},
			6: {coinbase(id(0x60), other, 50), pay(id(0x61), other, 7, 8), pay(id(0x62), other, 9, amount), pay(id(0x63), script, amount+5)},
			7: {coinbase(id(0x70), other, 50)},
		})
		// The real funding: the second output of the third transaction of block 6.
		c.blocks[6][2]["vout"].([]interface{})[1].(map[string]interface{})["scriptPubKey"] = map[string]string{"hex": hex.EncodeToString(script)}

		lock, others, err := FindLock(context.Background(), c, f.p, f.lock.Contract, amount, 4)
		if err != nil {
			t.Fatalf("%s: %v", chain, err)
		}
		// Each output comes with the bytes of its transaction as the node
		// printed them in the read: in the block on Bitcoin and Litecoin, in
		// the transaction asked for by its identifier on Dogecoin.
		if want := (Found{OutPoint: OutPoint{TxID: id(0x62), Index: 1}, Value: amount, Height: 6, Block: "hash-6", Raw: bytesOf(id(0x62))}); lock != want {
			t.Errorf("%s: the lock is %+v, want %+v", chain, lock, want)
		}
		want := []Found{
			{OutPoint{id(0x50), 0}, amount, 5, "hash-5", bytesOf(id(0x50))},     // a coinbase output, which Audit refuses
			{OutPoint{id(0x51), 0}, amount - 1, 5, "hash-5", bytesOf(id(0x51))}, // the attack
			{OutPoint{id(0x63), 0}, amount + 5, 6, "hash-6", bytesOf(id(0x63))}, // a second funding
		}
		if fmt.Sprint(others) != fmt.Sprint(want) {
			t.Errorf("%s: the others are %+v, want %+v", chain, others, want)
		}

		// With no output of the amount nothing is the lock, and the outputs
		// that pay the script are still named.
		lock, others, err = FindLock(context.Background(), c, f.p, f.lock.Contract, amount+6, 4)
		if !errors.Is(err, ErrNoLock) || lock != (Found{}) || len(others) != 4 {
			t.Errorf("%s: no output of the amount: got %+v, %d others and %v; want ErrNoLock and 4 others", chain, lock, len(others), err)
		}
		// A contract with another lock height has another script.
		apart := f.lock.Contract
		apart.LockTime++
		if _, others, err := FindLock(context.Background(), c, f.p, apart, 1, 4); !errors.Is(err, ErrNoLock) || len(others) != 0 {
			t.Errorf("%s: another contract: got %d others and %v, want ErrNoLock and none", chain, len(others), err)
		}
	}
}

func TestFindLockAnswersForOneChainAtOneTip(t *testing.T) {
	f := newFixture(t, Litecoin)
	script := contractOutput(t, f, 0).Script
	amount := f.lock.Value
	chain := func() *fakeChain {
		return newChain(t, f, map[int64][]map[string]interface{}{
			1: {coinbase(id(0x10), nil, 50), pay(id(0x11), script, amount)},
			2: {coinbase(id(0x20), nil, 50), pay(id(0x21), script, amount)},
			3: {coinbase(id(0x30), nil, 50)},
		})
	}
	find := func(c *fakeChain, from int64) (Found, []Found, error) {
		return FindLock(context.Background(), c, f.p, f.lock.Contract, amount, from)
	}

	// Two outputs of the amount: the earlier is the lock.
	lock, others, err := find(chain(), 1)
	if err != nil || lock.OutPoint.TxID != id(0x11) || len(others) != 1 || others[0].OutPoint.TxID != id(0x21) {
		t.Fatalf("two fundings: got %+v, %+v and %v", lock, others, err)
	}
	// A start below 1 reads from block 1, and block 0 is not asked for.
	c := chain()
	if lock, _, err := find(c, -40); err != nil || lock.OutPoint.TxID != id(0x11) || c.asked[1] != 1 {
		t.Errorf("a negative start: got %+v and %v", lock, err)
	}
	// A start above a lock's block does not find it.
	if lock, others, err := find(chain(), 2); err != nil || lock.OutPoint.TxID != id(0x21) || len(others) != 0 {
		t.Errorf("a start at 2: got %+v, %+v and %v", lock, others, err)
	}
	for _, from := range []int64{3, 4} {
		if _, _, err := find(chain(), from); !errors.Is(err, ErrNoLock) {
			t.Errorf("a start at %d: got %v, want ErrNoLock", from, err)
		}
	}

	c = chain()
	c.prev = map[int64]string{2: "hash-of-another-1"}
	if lock, others, err := find(c, 1); !errors.Is(err, ErrTipMoved) || lock != (Found{}) || others != nil {
		t.Errorf("block 2 does not name the block read at 1: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}
	// No transaction of a block that does not link is asked for: on
	// Dogecoin each is one call, and block 1 holds two.
	fd := newFixture(t, Dogecoin)
	d := newChain(t, fd, map[int64][]map[string]interface{}{
		1: {coinbase(id(0x10), nil, 50), pay(id(0x11), nil, 1)},
		2: {coinbase(id(0x20), nil, 50), pay(id(0x21), nil, 1)},
	})
	d.prev = map[int64]string{2: "hash-of-another-1"}
	if _, _, err := FindLock(context.Background(), d, fd.p, fd.lock.Contract, fd.lock.Value, 1); !errors.Is(err, ErrTipMoved) || d.asks("getrawtransaction") != 2 {
		t.Errorf("a block that does not link, on Dogecoin: got %v after %d transactions, want ErrTipMoved after 2", err, d.asks("getrawtransaction"))
	}
	c = chain()
	c.moved = map[int64]string{3: "hash-of-another-3"}
	if lock, others, err := find(c, 1); !errors.Is(err, ErrTipMoved) || lock != (Found{}) || others != nil {
		t.Errorf("the last block is no longer at its height: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}

	// A tip that fell below a height of the read is a chain being
	// reorganised: for the last block asked for again, and for a block of
	// the range. With the tip still at the height the node's error stands.
	c = chain()
	c.lost, c.count = map[int64]int{3: 1}, 3
	if _, _, err := find(c, 1); err == nil || errors.Is(err, ErrTipMoved) || errors.Is(err, ErrNoLock) {
		t.Errorf("the node fails on the last height and its tip has not moved: got %v, want the node's error", err)
	}
	c = chain()
	c.lost, c.count = map[int64]int{3: 1}, 2
	if lock, others, err := find(c, 1); !errors.Is(err, ErrTipMoved) || lock != (Found{}) || others != nil {
		t.Errorf("the tip fell below the last block read: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}
	c = chain()
	c.lost, c.count = map[int64]int{2: 0}, 1
	if _, _, err := find(c, 1); !errors.Is(err, ErrTipMoved) {
		t.Errorf("the tip fell below a block of the range: got %v, want ErrTipMoved", err)
	}

	behind := regtestAt(f, 3)
	behind.headers = 4
	if _, _, err := find(&fakeChain{fakeNode: onChain(chain().fakeNode, behind)}, 1); !errors.Is(err, ErrNodeSyncing) {
		t.Errorf("a node behind its headers: got %v, want ErrNodeSyncing", err)
	}
	c = chain()
	elsewhere := regtestAt(f, 3)
	elsewhere.genesis = bitcoinRegtestGenesis
	onChain(c.fakeNode, elsewhere)
	if _, _, err := find(c, 1); !errors.Is(err, ErrWrongChain) || c.asks("getblock") != 0 {
		t.Errorf("a node of another chain: got %v after %d blocks, want ErrWrongChain and none", err, c.asks("getblock"))
	}

	timed := f.lock.Contract
	timed.LockUnit = UnixTime
	c = chain()
	if _, _, err := FindLock(context.Background(), c, f.p, timed, amount, 1); !errors.Is(err, ErrNotHeight) || len(c.calls) != 0 {
		t.Errorf("a contract locked to a time: got %v after %d calls", err, len(c.calls))
	}
	if _, _, err := FindLock(context.Background(), c, f.p, f.lock.Contract, 0, 1); err == nil || len(c.calls) != 0 {
		t.Errorf("an amount of zero: got %v after %d calls", err, len(c.calls))
	}
}

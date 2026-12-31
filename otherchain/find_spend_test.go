package otherchain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// spendSigs returns the scriptSig of the fixture's claim and of its refund.
func spendSigs(t *testing.T, f fixture) (claim, refund []byte) {
	t.Helper()
	c, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	r, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	return c.Inputs[0].ScriptSig, r.Inputs[0].ScriptSig
}

// The attack on the secret: a spend of the lock that pushes 32 bytes with
// another hash, and the secret itself in the scripts of two inputs that
// spend something else: another output of the lock's transaction, and the
// output of the lock's index in another transaction. None is the secret of
// the spend. The spend of the lock names the claim key over 32 bytes that
// are not the secret, which is neither branch: no node holds it, and it is
// answered as no refund.
func TestTheSpendReadersTakeTheSecretByItsHashFromTheLocksInputAlone(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		claim, _ := spendSigs(t, f)
		wrong := bytes.Replace(claim, f.secret[:], bytes.Repeat([]byte{0x11}, 32), 1)
		elsewhere := OutPoint{TxID: f.lock.OutPoint.TxID, Index: f.lock.OutPoint.Index + 1}
		sameIndex := OutPoint{TxID: id(0x55), Index: f.lock.OutPoint.Index}
		forged := spendWith(id(0x71), elsewhere, claim, sameIndex, claim, f.lock.OutPoint, wrong)

		c := newChain(t, f, map[int64][]map[string]interface{}{5: {coinbase(id(0x50), nil, 50)}, 6: {coinbase(id(0x60), nil, 50), forged}, 7: {coinbase(id(0x70), nil, 50)}})
		got, err := FindSpend(context.Background(), c, f.p, f.lock, 5)
		if !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || got != (Spent{}) || !strings.Contains(err.Error(), id(0x71)) {
			t.Errorf("%s: a mined spend with a wrong secret: got %+v and %v, want no spend and ErrNoBranch that names it", chain, got, err)
		}
		c.blocks[6] = c.blocks[6][:1]
		c.pool = []map[string]interface{}{forged}
		if chain == Bitcoin {
			c.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": id(0x71)}})
		}
		got, err = WaitingSpend(context.Background(), c, f.p, f.lock, nil)
		if !errors.Is(err, ErrNoBranch) || errors.Is(err, ErrNoSecret) || got != (Spent{}) || !strings.Contains(err.Error(), id(0x71)) {
			t.Errorf("%s: a waiting spend with a wrong secret: got %+v and %v, want no spend and ErrNoBranch that names it", chain, got, err)
		}

		// The lock's input second, behind an input with other pushes: the
		// secret is read from the input that spends the lock.
		honest := spendWith(id(0x72), elsewhere, wrong, f.lock.OutPoint, claim)
		c.pool = []map[string]interface{}{honest}
		if chain == Bitcoin {
			c.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": id(0x72)}})
		}
		got, err = WaitingSpend(context.Background(), c, f.p, f.lock, nil)
		if err != nil || got != (Spent{TxID: id(0x72), Secret: f.secret}) {
			t.Errorf("%s: a waiting claim: got %+v and %v, want the secret", chain, got, err)
		}
		c.blocks[7] = append(c.blocks[7], honest)
		upper := f.lock
		upper.OutPoint.TxID = strings.ToUpper(upper.OutPoint.TxID)
		got, err = FindSpend(context.Background(), c, f.p, upper, 5)
		if err != nil || got != (Spent{TxID: id(0x72), Height: 7, Block: "hash-7", Secret: f.secret}) {
			t.Errorf("%s: a mined claim: got %+v and %v, want the secret", chain, got, err)
		}
	}
}

func TestFindSpendReadsBlocksOnlyOnceTheOutputIsGone(t *testing.T) {
	f := newFixture(t, Dogecoin)
	claim, refund := spendSigs(t, f)
	chain := func(spend map[string]interface{}) *fakeChain {
		blocks := map[int64][]map[string]interface{}{
			5: {coinbase(id(0x50), nil, 50), pay(id(0x51), nil, 1)},
			6: {coinbase(id(0x60), nil, 50), pay(id(0x61), nil, 1), pay(id(0x62), nil, 1)},
			7: {coinbase(id(0x70), nil, 50)},
		}
		if spend != nil {
			blocks[6] = append(blocks[6], spend)
		}
		return newChain(t, f, blocks)
	}
	find := func(c *fakeChain) (Spent, error) { return FindSpend(context.Background(), c, f.p, f.lock, 5) }

	// Unspent in the node's blocks: no spend, and no block is read.
	c := chain(spendWith(id(0x63), f.lock.OutPoint, claim))
	c.unspent[false] = true
	if _, err := find(c); !errors.Is(err, ErrNoSpend) || c.asks("getblock") != 0 || c.params["gettxout"][2] != false {
		t.Errorf("an unspent output: got %v after %d blocks, want ErrNoSpend and none", err, c.asks("getblock"))
	}
	// Gone from the unspent set: on Dogecoin one call a transaction, up to
	// the spend. Blocks 5 and 6 hold two and four.
	c = chain(spendWith(id(0x63), f.lock.OutPoint, claim))
	if got, err := find(c); err != nil || got.Secret != f.secret || c.asks("getblock") != 2 || c.asks("getrawtransaction") != 6 {
		t.Errorf("a claim in block 6: got %+v and %v after %d blocks and %d transactions", got, err, c.asks("getblock"), c.asks("getrawtransaction"))
	}
	// Gone, and no block of the range spends it: that is not "unspent".
	if _, err := find(chain(nil)); !errors.Is(err, ErrSpent) || errors.Is(err, ErrNoSpend) {
		t.Errorf("no spend in the range: got %v, want ErrSpent", err)
	}

	// A refund is returned with ErrNoSecret, and only from a block that is
	// still at its height: the chain that replaced it may hold the claim.
	c = chain(spendWith(id(0x64), f.lock.OutPoint, refund))
	if got, err := find(c); !errors.Is(err, ErrNoSecret) || got != (Spent{TxID: id(0x64), Height: 6, Block: "hash-6", Refund: true}) {
		t.Errorf("a refund: got %+v and %v, want the spend with ErrNoSecret", got, err)
	}
	c = chain(spendWith(id(0x64), f.lock.OutPoint, refund))
	c.moved = map[int64]string{6: "hash-of-another-6"}
	if got, err := find(c); !errors.Is(err, ErrTipMoved) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
		t.Errorf("a refund in a block that left the chain: got %+v and %v, want ErrTipMoved", got, err)
	}
	// A tip that fell below the refund's block is a chain that moved.
	c = chain(spendWith(id(0x64), f.lock.OutPoint, refund))
	c.lost, c.count = map[int64]int{6: 1}, 5
	if got, err := find(c); !errors.Is(err, ErrTipMoved) || got != (Spent{}) {
		t.Errorf("a refund in a block above the node's tip: got %+v and %v, want ErrTipMoved", got, err)
	}
	// Nor is a refund returned from a node that is behind: the chain its
	// headers name may hold the claim.
	behind := regtestAt(f, 7)
	behind.ibd = "true"
	c = chain(spendWith(id(0x64), f.lock.OutPoint, refund))
	onChainKeepingBlocks(c, behind)
	if got, err := find(c); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
		t.Errorf("a refund on a node that is behind: got %+v and %v, want ErrNodeSyncing", got, err)
	}
	// A node that fell behind while the blocks were read: a refund and
	// "gone, and no spend" are not answered, and a claim is.
	c = chain(spendWith(id(0x64), f.lock.OutPoint, refund))
	fallsBehind(c, f, 7)
	if got, err := find(c); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
		t.Errorf("a refund, and the node fell behind during the read: got %+v and %v, want ErrNodeSyncing", got, err)
	}
	c = chain(nil)
	fallsBehind(c, f, 7)
	if _, err := find(c); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrSpent) {
		t.Errorf("no spend, and the node fell behind during the read: got %v, want ErrNodeSyncing", err)
	}
	c = chain(spendWith(id(0x63), f.lock.OutPoint, claim))
	fallsBehind(c, f, 7)
	if got, err := find(c); err != nil || got.Secret != f.secret || c.asks("getblockchaininfo") != 1 {
		t.Errorf("a claim, and the node fell behind during the read: got %+v and %v, want the secret", got, err)
	}
	// The secret is taken by its hash, so a claim is returned from a block
	// that moved and from a node that is behind.
	c = chain(spendWith(id(0x63), f.lock.OutPoint, claim))
	c.moved, c.prev = map[int64]string{6: "hash-of-another-6"}, map[int64]string{6: "hash-of-another-5"}
	onChainKeepingBlocks(c, behind)
	if got, err := find(c); err != nil || got.Secret != f.secret {
		t.Errorf("a claim in a block that moved, on a node that is behind: got %+v and %v, want the secret", got, err)
	}
	// Where such a node holds no spend, that is no answer about the chain.
	c = chain(nil)
	onChainKeepingBlocks(c, behind)
	if _, err := find(c); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrSpent) {
		t.Errorf("no spend on a node that is behind: got %v, want ErrNodeSyncing", err)
	}
	c.unspent[false] = true
	if _, err := find(c); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrNoSpend) {
		t.Errorf("unspent on a node that is behind: got %v, want ErrNodeSyncing", err)
	}
	// A tip that changed since the output was asked for: a block that
	// arrived may hold the spend, so "gone, and no spend" is not answered.
	c = chain(nil)
	c.best = "hash-of-a-new-tip"
	if _, err := find(c); !errors.Is(err, ErrTipMoved) || errors.Is(err, ErrSpent) {
		t.Errorf("no spend in the range, and the tip changed: got %v, want ErrTipMoved", err)
	}
	// A chain that moved under a read that found nothing.
	c = chain(nil)
	c.prev = map[int64]string{7: "hash-of-another-6"}
	if _, err := find(c); !errors.Is(err, ErrTipMoved) {
		t.Errorf("block 7 does not name block 6: got %v, want ErrTipMoved", err)
	}
	// Another chain is refused before the output is asked for.
	c = chain(nil)
	elsewhere := regtestAt(f, 7)
	elsewhere.chain = "main"
	onChainKeepingBlocks(c, elsewhere)
	if _, err := find(c); !errors.Is(err, ErrWrongChain) || c.asks("gettxout") != 0 {
		t.Errorf("a node of another network: got %v, want ErrWrongChain", err)
	}
	bad := f.lock
	bad.OutPoint.TxID = "0x" + bad.OutPoint.TxID
	c = chain(nil)
	if _, err := FindSpend(context.Background(), c, f.p, bad, 5); err == nil || len(c.calls) != 0 {
		t.Errorf("an identifier that is not 64 digits: got %v after %d calls", err, len(c.calls))
	}
}

// onChainKeepingBlocks gives c the state s and keeps its answers for the
// heights above 0.
func onChainKeepingBlocks(c *fakeChain, s nodeState) {
	heights := c.answers["getblockhash"]
	onChain(c.fakeNode, s)
	c.answers["getblockhash"] = func(p []interface{}) (interface{}, error) {
		if h, ok := p[0].(int64); ok && h != 0 {
			return heights(p)
		}
		return s.genesis, nil
	}
}

// fallsBehind makes c answer its first getblockchaininfo as it does and
// every later one as a node behind its headers.
func fallsBehind(c *fakeChain, f fixture, tip int64) {
	first := c.answers["getblockchaininfo"]
	late := regtestAt(f, tip)
	late.headers = tip + 1
	then := onChain(&fakeNode{}, late).answers["getblockchaininfo"]
	asked := 0
	c.answers["getblockchaininfo"] = func(p []interface{}) (interface{}, error) {
		if asked++; asked == 1 {
			return first(p)
		}
		return then(p)
	}
}

func TestWaitingSpendOnBitcoinAsksTheNodeForTheSpend(t *testing.T) {
	f := newFixture(t, Bitcoin)
	claim, refund := spendSigs(t, f)
	c := newChain(t, f, map[int64][]map[string]interface{}{1: {coinbase(id(0x10), nil, 50)}})
	names := func(spender string) {
		c.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": spender}})
	}
	wait := func() (Spent, error) { return WaitingSpend(context.Background(), c, f.p, f.lock, &Seen{}) }

	// Unspent with the mempool counted: nothing waits, and the node is not
	// asked for a spend.
	c.unspent[true] = true
	if _, err := wait(); !errors.Is(err, ErrNoSpend) || c.asks("gettxspendingprevout") != 0 || c.params["gettxout"][2] != true {
		t.Errorf("an unspent output: got %v, want ErrNoSpend from gettxout alone", err)
	}
	// Not unspent, and the node names no spend: a block spends it or none
	// holds it, which is not "nothing waits on an unspent output".
	c.unspent[true] = false
	if _, err := wait(); !errors.Is(err, ErrSpent) || errors.Is(err, ErrNoSpend) || c.asks("gettxspendingprevout") != 1 || c.asks("getrawmempool") != 0 {
		t.Errorf("no spend is named for an output that is gone: got %v, want ErrSpent", err)
	}
	c.pool = []map[string]interface{}{pay(id(0x21), nil, 1), spendWith(id(0x22), f.lock.OutPoint, claim), spendWith(id(0x23), f.lock.OutPoint, refund)}
	names(id(0x22))
	if got, err := wait(); err != nil || got != (Spent{TxID: id(0x22), Secret: f.secret}) || c.asks("getrawtransaction") != 1 {
		t.Errorf("a waiting claim: got %+v and %v", got, err)
	}
	names(id(0x23))
	if got, err := wait(); !errors.Is(err, ErrNoSecret) || got != (Spent{TxID: id(0x23), Refund: true}) {
		t.Errorf("a waiting refund: got %+v and %v, want the spend with ErrNoSecret", got, err)
	}
	names(id(0x21))
	if got, err := wait(); err == nil || errors.Is(err, ErrNoSpend) || errors.Is(err, ErrSpent) || got != (Spent{}) {
		t.Errorf("the node names a transaction that does not spend the output: got %+v and %v, want an error", got, err)
	}
	c.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": id(0x99), "vout": 0, "spendingtxid": id(0x22)}})
	if got, err := wait(); err == nil || got != (Spent{}) {
		t.Errorf("the node answers about another output: got %+v and %v, want an error", got, err)
	}
	// A spend that waited left the mempool between the two calls, and the
	// output is unspent again: that is not "gone".
	c.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index}})
	c.backAt = c.asks("gettxout") + 2
	if _, err := wait(); !errors.Is(err, ErrNoSpend) || errors.Is(err, ErrSpent) {
		t.Errorf("the spend left the mempool between the calls: got %v, want ErrNoSpend", err)
	}
	c.backAt = 0
	// A node that is behind: a claim is returned, a refund is not.
	behind := regtestAt(f, 1)
	behind.headers = 2
	onChainKeepingBlocks(c, behind)
	names(id(0x22))
	if got, err := wait(); err != nil || got.Secret != f.secret {
		t.Errorf("a claim on a node that is behind: got %+v and %v, want the claim", got, err)
	}
	names(id(0x23))
	if got, err := wait(); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
		t.Errorf("a refund on a node that is behind: got %+v and %v, want ErrNodeSyncing", got, err)
	}
}

func TestWaitingSpendReadsAMempoolEntryOnceAndAtMostFiveThousandACall(t *testing.T) {
	for _, chain := range []Chain{Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		claim, refund := spendSigs(t, f)
		c := newChain(t, f, map[int64][]map[string]interface{}{1: {coinbase(id(0x10), nil, 50)}})
		ctx := context.Background()
		filler := func(i int) map[string]interface{} { return pay(fmt.Sprintf("%064x", i+1), nil, 1) }

		// Unspent with the mempool counted: nothing waits, no entry is read.
		c.pool = []map[string]interface{}{filler(0), filler(1)}
		c.unspent[true] = true
		if _, err := WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrNoSpend) || c.asks("getrawmempool") != 0 || c.params["gettxout"][2] != true {
			t.Errorf("%s: an unspent output: got %v, want ErrNoSpend with no entry read", chain, err)
		}
		c.unspent[true] = false
		// Spent, and no entry spends it.
		if _, err := WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrSpent) || c.asks("getrawtransaction") != 2 {
			t.Errorf("%s: no entry spends the output: got %v, want ErrSpent", chain, err)
		}

		// One entry more than a call reads, the claim last.
		c.pool = nil
		for i := 0; i < maxMempoolReads; i++ {
			c.pool = append(c.pool, filler(i))
		}
		c.pool = append(c.pool, spendWith(id(0x22), f.lock.OutPoint, claim))
		seen, before := &Seen{}, c.asks("getrawtransaction")
		got, err := WaitingSpend(ctx, c, f.p, f.lock, seen)
		if !errors.Is(err, ErrMempoolUnread) || got != (Spent{}) || c.asks("getrawtransaction")-before != maxMempoolReads {
			t.Fatalf("%s: 5,001 entries: got %+v and %v after %d reads, want ErrMempoolUnread after 5,000", chain, got, err, c.asks("getrawtransaction")-before)
		}
		before = c.asks("getrawtransaction")
		got, err = WaitingSpend(ctx, c, f.p, f.lock, seen)
		if err != nil || got != (Spent{TxID: id(0x22), Secret: f.secret}) || c.asks("getrawtransaction")-before != 1 {
			t.Errorf("%s: the next call with the same Seen: got %+v and %v after %d reads, want the claim after 1", chain, got, err, c.asks("getrawtransaction")-before)
		}
		// Entries that left the mempool leave the set, and the set is for
		// one lock: with another it starts empty.
		c.pool = c.pool[maxMempoolReads-3:]
		if _, err = WaitingSpend(ctx, c, f.p, f.lock, seen); err != nil || len(seen.ids) != 3 {
			t.Errorf("%s: after the mempool emptied the set holds %d entries and the answer is %v, want 3 and none", chain, len(seen.ids), err)
		}
		// A call that finds the output unspent lists no mempool and keeps
		// the set.
		c.unspent[true] = true
		if _, err = WaitingSpend(ctx, c, f.p, f.lock, seen); !errors.Is(err, ErrNoSpend) || len(seen.ids) != 3 {
			t.Errorf("%s: an unspent output: got %v and a set of %d, want ErrNoSpend and 3", chain, err, len(seen.ids))
		}
		c.unspent[true] = false
		other := f.lock
		other.OutPoint.Index++
		before = c.asks("getrawtransaction")
		if _, err = WaitingSpend(ctx, c, f.p, other, seen); !errors.Is(err, ErrSpent) || c.asks("getrawtransaction")-before != 4 {
			t.Errorf("%s: the set passed with another lock: got %v after %d reads, want ErrSpent after 4", chain, err, c.asks("getrawtransaction")-before)
		}

		// An entry that left between the two calls is not counted as read.
		c.pool = []map[string]interface{}{filler(7), spendWith(id(0x22), f.lock.OutPoint, claim)}
		c.gone = map[string]bool{id(0x22): true}
		seen = &Seen{}
		if _, err = WaitingSpend(ctx, c, f.p, f.lock, seen); err == nil || errors.Is(err, ErrSpent) || errors.Is(err, ErrNoSpend) || seen.has(id(0x22)) {
			t.Errorf("%s: an entry the node no longer finds: got %v, want the node's error", chain, err)
		}
		c.gone = nil
		if got, err = WaitingSpend(ctx, c, f.p, f.lock, seen); err != nil || got.Secret != f.secret {
			t.Errorf("%s: asked again: got %+v and %v, want the claim", chain, got, err)
		}
		// Any other error of the node ends the read at the first entry.
		down := c.answers["getrawtransaction"]
		c.answers["getrawtransaction"] = func([]interface{}) (interface{}, error) { return nil, errors.New("connection refused") }
		before = c.asks("getrawtransaction")
		if _, err = WaitingSpend(ctx, c, f.p, f.lock, nil); err == nil || !strings.Contains(err.Error(), "connection refused") || c.asks("getrawtransaction")-before != 1 {
			t.Errorf("%s: a node that fails: got %v after %d reads, want its error after 1", chain, err, c.asks("getrawtransaction")-before)
		}
		c.answers["getrawtransaction"] = down
		// A node that fell behind while the entries were read: "gone, and
		// no entry spends it" is not answered, nor is a refund.
		whole := c.pool
		for _, pool := range [][]map[string]interface{}{whole[:1], {whole[0], spendWith(id(0x23), f.lock.OutPoint, refund)}} {
			c.pool = pool
			synced := c.answers["getblockchaininfo"]
			fallsBehind(c, f, 1)
			if got, err := WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrNodeSyncing) || got != (Spent{}) {
				t.Errorf("%s: the node fell behind during the read of %d entries: got %+v and %v, want ErrNodeSyncing", chain, len(pool), got, err)
			}
			c.answers["getblockchaininfo"] = synced
		}
		c.pool = whole
		// A node that is behind: a claim is returned, and nothing found is
		// no answer.
		behind := regtestAt(f, 1)
		behind.headers = 2
		onChainKeepingBlocks(c, behind)
		if got, err = WaitingSpend(ctx, c, f.p, f.lock, nil); err != nil || got.Secret != f.secret {
			t.Errorf("%s: a claim on a node that is behind: got %+v and %v, want the claim", chain, got, err)
		}
		c.pool = c.pool[:1]
		if _, err = WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrSpent) {
			t.Errorf("%s: nothing found on a node that is behind: got %v, want ErrNodeSyncing", chain, err)
		}
		// A waiting refund: returned with ErrNoSecret by a synchronised
		// node, and not by one that is behind.
		c.pool = append(c.pool, spendWith(id(0x23), f.lock.OutPoint, refund))
		if got, err := WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrNodeSyncing) || errors.Is(err, ErrNoSecret) || got != (Spent{}) {
			t.Errorf("%s: a refund on a node that is behind: got %+v and %v, want ErrNodeSyncing", chain, got, err)
		}
		onChainKeepingBlocks(c, regtestAt(f, 1))
		if got, err := WaitingSpend(ctx, c, f.p, f.lock, nil); !errors.Is(err, ErrNoSecret) || got != (Spent{TxID: id(0x23), Refund: true}) {
			t.Errorf("%s: a waiting refund: got %+v and %v, want the spend with ErrNoSecret", chain, got, err)
		}
	}
}

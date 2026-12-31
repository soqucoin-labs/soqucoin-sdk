package otherchain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// mempoolNode is a node at tip whose confirmed set holds f's output at
// value, and whose mempool holds txs, each by its identifier, with below
// naming the transactions under each.
func mempoolNode(t *testing.T, f fixture, tip int64, value string, below map[string][]string, txs ...*Tx) *fakeNode {
	t.Helper()
	held := map[string]string{}
	for _, tx := range txs {
		id, err := tx.ID()
		if err != nil {
			t.Fatal(err)
		}
		held[id] = txHex(t, tx)
	}
	return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"gettxout": func(p []interface{}) (interface{}, error) {
			if p[2] == true && len(txs) > 0 {
				return json.RawMessage("null"), nil
			}
			return txout(t, f, 6, value, nil)(p)
		},
		"getrawtransaction": func(p []interface{}) (interface{}, error) {
			if raw, ok := held[p[0].(string)]; ok {
				return raw, nil
			}
			return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "No such mempool transaction"}
		},
		"getmempooldescendants": func(p []interface{}) (interface{}, error) {
			if _, ok := held[p[0].(string)]; !ok {
				return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "Transaction not in mempool"}
			}
			return append([]string{}, below[p[0].(string)]...), nil
		},
		"getmempoolinfo":     fixed(json.RawMessage(`{"incrementalrelayfee":0.00001000}`)),
		"sendrawtransaction": echoID,
	}}, regtestAt(f, tip))
}

func idOfTx(t *testing.T, tx *Tx) string {
	t.Helper()
	id, err := tx.ID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// sentTx reads back the transaction n was asked to send.
func sentTx(t *testing.T, n *fakeNode) *Tx {
	t.Helper()
	tx, err := parseHex(n.params["sendrawtransaction"][0].(string))
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// On a fake Bitcoin node a claim of the output waits in the mempool at the
// lock height. Bitcoin Core 32.1 takes a refund in place of a waiting claim
// whose secret is then public, so Refund refuses with ErrClaimWaiting and
// sends nothing. A refund that waits is still replaced, and with no spend
// waiting Refund sends as before.
func TestRefundOnBitcoinSendsNothingOverAWaitingClaim(t *testing.T) {
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	claim, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	spending := func(id string) func([]interface{}) (interface{}, error) {
		return func(p []interface{}) (interface{}, error) {
			at := p[0].([]map[string]interface{})
			if len(at) != 1 || at[0]["txid"] != f.lock.OutPoint.TxID || at[0]["vout"] != f.lock.OutPoint.Index {
				t.Fatalf("gettxspendingprevout %v", p)
			}
			out := map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index}
			if id != "" {
				out["spendingtxid"] = id
			}
			return []interface{}{out}, nil
		}
	}

	// The first read refuses before a refund is signed: the record stays
	// empty, so the read after the record is not what refused.
	n := mempoolNode(t, f, lock, "1.0", nil, claim)
	n.answers["gettxspendingprevout"] = spending(idOfTx(t, claim))
	recorded := 0
	_, err = Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, 20*testRate, func(OutPoint, string) error { recorded++; return nil })
	if !errors.Is(err, ErrClaimWaiting) || recorded != 0 || called(n, "sendrawtransaction") {
		t.Fatalf("a claim waits: got %v after %v with %d recorded, want ErrClaimWaiting, no record and nothing sent", err, n.calls, recorded)
	}

	// A claim that reaches the node while the caller's record holds the
	// signed refund is found by the read after the record.
	n = mempoolNode(t, f, lock, "1.0", nil, claim)
	n.answers["gettxspendingprevout"] = spending("")
	id, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, 20*testRate, func(OutPoint, string) error {
		recorded++
		n.answers["gettxspendingprevout"] = spending(idOfTx(t, claim))
		return nil
	})
	if !errors.Is(err, ErrClaimWaiting) || id != "" || recorded != 1 || called(n, "sendrawtransaction") {
		t.Fatalf("a claim arrives while the record runs: got %q, %v after %v, want ErrClaimWaiting, no identifier and nothing sent", id, err, n.calls)
	}

	n = mempoolNode(t, f, lock, "1.0", nil, refund)
	n.answers["gettxspendingprevout"] = spending(idOfTx(t, refund))
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, 20*testRate, nil); err != nil || !called(n, "sendrawtransaction") {
		t.Fatalf("a refund waits: got %v after %v, want the new refund sent", err, n.calls)
	}

	n = mempoolNode(t, f, lock, "1.0", nil)
	n.answers["gettxspendingprevout"] = spending("")
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil); err != nil || !called(n, "sendrawtransaction") {
		t.Fatalf("nothing waits: got %v after %v", err, n.calls)
	}

	// On Litecoin and Dogecoin the node itself refuses a refund over a claim
	// that does not signal, so Refund asks no mempool question there.
	for _, chain := range []Chain{Litecoin, Dogecoin} {
		g := newFixture(t, chain)
		n := mempoolNode(t, g, int64(g.lock.Contract.LockTime), "1.0", nil)
		if _, err := Refund(context.Background(), n, g.p, g.lock, g.refund, g.payTo, testRate, nil); err != nil || called(n, "gettxspendingprevout") {
			t.Fatalf("%s: got %v after %v", chain, err, n.calls)
		}
	}
}

// On Bitcoin, Raise signs the claim again at the rate, to its destination,
// and pays at least the fees it replaces and the node's incremental rate for
// its size. It raises at the lock height and past it: the secret is public.
func TestRaiseReplacesAWaitingClaimOnBitcoin(t *testing.T) {
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	claim, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	waiting := idOfTx(t, claim)
	paid := f.lock.Value - claim.Outputs[0].Value

	for _, tip := range []int64{lock - 42, lock, lock + 5} {
		n := mempoolNode(t, f, tip, "1.0", nil, claim)
		id, err := Raise(context.Background(), n, f.p, f.lock, waiting, f.claim, 10*testRate, nil)
		if err != nil {
			t.Fatalf("tip %d: %v", tip, err)
		}
		want, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, 10*testRate)
		if n.params["sendrawtransaction"][0] != txHex(t, want) || id != idOfTx(t, want) {
			t.Fatalf("tip %d: the replacement is not BuildClaim's at the rate", tip)
		}
	}

	// A rate one per cent above the claim's: the node's incremental rate
	// decides.
	n := mempoolNode(t, f, lock, "1.0", nil, claim)
	if _, err := Raise(context.Background(), n, f.p, f.lock, waiting, f.claim, testRate*101/100, nil); err != nil {
		t.Fatal(err)
	}
	sent := sentTx(t, n)
	raw, _ := sent.Bytes()
	fee := f.lock.Value - sent.Outputs[0].Value
	if fee < paid+(1_000*int64(len(raw))+999)/1000 {
		t.Fatalf("the replacement pays %d over a claim paying %d for %d bytes, under the incremental rate", fee, paid, len(raw))
	}
	if !bytes.Equal(sent.Outputs[0].Script, f.payTo) || sent.Inputs[0].Prev != f.lock.OutPoint || sent.Inputs[0].Sequence != claimSequence {
		t.Fatal("the replacement does not claim the same output to the same destination")
	}
	if got, err := SecretFromScriptSig(sent.Inputs[0].ScriptSig, f.lock.Contract.SecretHash); err != nil || got != f.secret {
		t.Fatalf("the replacement does not carry the secret: %v", err)
	}

	// A claim that pays a bare multisig script has at most 336 bytes. The
	// node counts 21 signature operations in it and 20 bytes for each, 420
	// (src/policy/policy.cpp at v32.1), and asks its increment for that size.
	g := f
	g.payTo = append(append([]byte{0x51, 33}, f.claim.PublicKey()...), 0x51, 0xae)
	multi, err := BuildClaim(g.p, g.lock, g.secret, g.claim, g.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	n = mempoolNode(t, g, lock, "1.0", nil, multi)
	if _, err := Raise(context.Background(), n, g.p, g.lock, idOfTx(t, multi), g.claim, testRate*101/100, nil); err != nil {
		t.Fatal(err)
	}
	sent = sentTx(t, n)
	raw, _ = sent.Bytes()
	fee, paid = g.lock.Value-sent.Outputs[0].Value, g.lock.Value-multi.Outputs[0].Value
	if len(raw) > 336 || fee < paid+420 || fee > paid+421 || !bytes.Equal(sent.Outputs[0].Script, g.payTo) {
		t.Fatalf("the replacement of %d bytes pays %d over a claim paying %d, want the increment for the 420 bytes the node counts", len(raw), fee, paid)
	}

	for name, c := range map[string]struct {
		node *fakeNode
		rate int64
		want error
	}{
		"the claim already pays the rate": {mempoolNode(t, f, lock, "1.0", nil, claim), testRate, ErrRaised},
		"not in the mempool":              {mempoolNode(t, f, lock, "1.0", nil), 10 * testRate, ErrNotWaiting},
		"a child below the claim":         {mempoolNode(t, f, lock, "1.0", map[string][]string{waiting: {"ef"}}, claim), 10 * testRate, ErrDescendants},
		"a block spends the output":       {mempoolNode(t, f, lock, "1.0", nil, claim), 10 * testRate, ErrSpent},
	} {
		if name == "a block spends the output" {
			c.node.answers["gettxout"] = fixed(json.RawMessage("null"))
		}
		_, err := Raise(context.Background(), c.node, f.p, f.lock, waiting, f.claim, c.rate, nil)
		if !errors.Is(err, c.want) || called(c.node, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v", name, err, c.node.calls, c.want)
		}
	}

	// A refund in the mempool is not a claim to raise.
	refund, _ := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	n = mempoolNode(t, f, lock, "1.0", nil, refund)
	if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, refund), f.claim, 10*testRate, nil); !errors.Is(err, ErrDescendants) || called(n, "sendrawtransaction") {
		t.Fatalf("a waiting refund: got %v after %v", err, n.calls)
	}
}

// On Litecoin and Dogecoin, whose nodes replace no claim, Raise sends a
// child of the newest transaction of the claim, signed by the claim key, that
// pays the rate for the whole chain. A second raise spends the first child.
func TestRaiseSendsAChildOnLitecoinAndDogecoin(t *testing.T) {
	for _, chain := range []Chain{Litecoin, Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			f := newFixture(t, chain)
			lock := int64(f.lock.Contract.LockTime)
			claim, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
			if err != nil {
				t.Fatal(err)
			}
			claimRaw, _ := claim.Bytes()
			paid := f.lock.Value - claim.Outputs[0].Value
			rate := int64(2_000_003)

			n := mempoolNode(t, f, lock-20, "1.0", nil, claim)
			id, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, claim), f.claim, rate, nil)
			if err != nil {
				t.Fatal(err)
			}
			child := sentTx(t, n)
			childRaw, _ := child.Bytes()
			if id != idOfTx(t, child) || len(child.Inputs) != 1 || len(child.Outputs) != 1 {
				t.Fatal("the child is not one input and one output")
			}
			if child.Inputs[0].Prev != (OutPoint{TxID: idOfTx(t, claim), Index: 0}) || !bytes.Equal(child.Outputs[0].Script, f.payTo) {
				t.Fatal("the child does not spend the claim's output to the same script")
			}
			fee := claim.Outputs[0].Value - child.Outputs[0].Value
			size := int64(len(claimRaw) + len(childRaw))
			if paid+fee < (size*rate+999)/1000 {
				t.Fatalf("the claim and child pay %d for %d bytes, under %d per 1,000", paid+fee, size, rate)
			}
			if fee > (size*rate+999)/1000-paid+rate*2/1000 {
				t.Fatalf("the child pays %d, more than the chain owes at the rate", fee)
			}
			digest, _ := SignatureHash(child, 0, f.payTo)
			if want := append(pushData(f.claim.Sign(digest)), pushData(f.claim.PublicKey())...); !bytes.Equal(child.Inputs[0].ScriptSig, want) {
				t.Fatal("the child is not signed by the claim key over its key-hash script")
			}

			// The second raise spends the child and pays for all three.
			n = mempoolNode(t, f, lock+3, "1.0", nil, claim, child)
			if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, child), f.claim, 2*rate, nil); err != nil {
				t.Fatal(err)
			}
			grandchild := sentTx(t, n)
			gRaw, _ := grandchild.Bytes()
			if grandchild.Inputs[0].Prev != (OutPoint{TxID: idOfTx(t, child), Index: 0}) {
				t.Fatal("the second raise does not spend the first child")
			}
			all := size + int64(len(gRaw))
			if total := f.lock.Value - grandchild.Outputs[0].Value; total < (all*2*rate+999)/1000 {
				t.Fatalf("the chain pays %d for %d bytes, under %d per 1,000", total, all, 2*rate)
			}

			// At the rate already paid nothing is sent.
			n = mempoolNode(t, f, lock, "1.0", nil, claim, child)
			if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, child), f.claim, testRate, nil); !errors.Is(err, ErrRaised) || called(n, "sendrawtransaction") {
				t.Fatalf("at the paid rate: got %v after %v", err, n.calls)
			}

			// A claim to another script cannot take a child the key signs.
			other := append([]byte{opHash160, 20}, bytes.Repeat([]byte{7}, 20)...)
			other = append(other, opEqual)
			elsewhere, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, other, testRate)
			n = mempoolNode(t, f, lock, "1.0", nil, elsewhere)
			if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, elsewhere), f.claim, rate, nil); !errors.Is(err, ErrDestination) || called(n, "sendrawtransaction") {
				t.Fatalf("a claim to another script: got %v after %v", err, n.calls)
			}

			// A child that leaves less than the floor is refused.
			n = mempoolNode(t, f, lock, "1.0", nil, claim)
			if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, claim), f.claim, 300_000_000, nil); err == nil || called(n, "sendrawtransaction") {
				t.Fatalf("a child below the floor: got %v after %v", err, n.calls)
			}
		})
	}
}

// Redeem on Litecoin and Dogecoin claims only to the claim key's key-hash
// script, the one output a child of Raise can spend; on Bitcoin Raise signs
// the claim again, so any destination is kept. Its inclusion floor is
// lockpair's for the chain.
func TestRedeemDestinationAndInclusionFloor(t *testing.T) {
	other := append(append([]byte{opHash160, 20}, bytes.Repeat([]byte{7}, 20)...), opEqual)
	for chain, floor := range map[Chain]int64{Bitcoin: 3, Litecoin: 6, Dogecoin: 10} {
		f := newFixture(t, chain)
		node := func() *fakeNode {
			return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
				"gettxout":           txout(t, f, MinDepth(chain), "1.0", nil),
				"sendrawtransaction": echoID,
			}}, regtestAt(f, 100))
		}
		n := node()
		_, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, other, testRate, floor, nil)
		if chain == Bitcoin {
			if err != nil || !called(n, "sendrawtransaction") {
				t.Errorf("%s: a claim to another script: %v", chain, err)
			}
		} else if !errors.Is(err, ErrDestination) || called(n, "sendrawtransaction") {
			t.Errorf("%s: a claim to another script: got %v after %v, want ErrDestination", chain, err, n.calls)
		}
		n = node()
		if _, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, floor-1, nil); !errors.Is(err, ErrLockTooNear) || len(n.calls) != 0 {
			t.Errorf("%s: inclusion %d: got %v after %v, want ErrLockTooNear before the node", chain, floor-1, err, n.calls)
		}
		n = node()
		if _, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, floor, nil); err != nil {
			t.Errorf("%s: inclusion %d: %v", chain, floor, err)
		}
	}
}

// Every refusal of Raise and of Refund's mempool question sends nothing.
func TestRaiseRefusalsSendNothing(t *testing.T) {
	f := newFixture(t, Bitcoin)
	g := newFixture(t, Litecoin)
	lock := int64(f.lock.Contract.LockTime)
	claim, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	waiting := idOfTx(t, claim)
	gClaim, _ := BuildClaim(g.p, g.lock, g.secret, g.claim, g.payTo, testRate)
	timeLock := f.lock
	timeLock.Contract.LockUnit = UnixTime
	twoOut := *claim
	twoOut.Outputs = append([]TxOut{}, claim.Outputs[0], claim.Outputs[0])
	child := func(parent *Tx, index uint32) *Tx {
		return &Tx{Version: 2, Inputs: []TxIn{{Prev: OutPoint{TxID: idOfTx(t, parent), Index: index}, ScriptSig: []byte{1, 1}, Sequence: claimSequence}},
			Outputs: []TxOut{{Value: parent.Outputs[0].Value - 1_000, Script: f.payTo}}}
	}
	long := []*Tx{gClaim}
	for len(long) < maxChain {
		long = append(long, child(long[len(long)-1], 0))
	}
	fail := func(string) func([]interface{}) (interface{}, error) {
		return func([]interface{}) (interface{}, error) { return nil, errors.New("fake node: down") }
	}

	for name, c := range map[string]struct {
		f     fixture
		node  *fakeNode
		lock  Lock
		id    string
		k     Key
		rate  int64
		setup func(n *fakeNode)
		want  error
	}{
		"zero params":              {f: fixture{p: Params{}}, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10},
		"a time lock":              {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: timeLock, id: waiting, k: f.claim, rate: testRate * 10, want: ErrNotHeight},
		"a negative rate":          {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: -1},
		"a bad identifier":         {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: "xyz", k: f.claim, rate: testRate * 10},
		"a rate too high":          {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: math.MaxInt64 / 100},
		"a key not NewKey's":       {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: Key{}, rate: testRate * 10},
		"the wrong chain":          {f: g, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, want: ErrWrongChain},
		"a bad value":              {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["gettxout"] = txout(t, f, 6, "1.x", nil) }},
		"descendants unread":       {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getmempooldescendants"] = fail("") }},
		"the claim unread":         {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getrawtransaction"] = fail("") }},
		"not hexadecimal":          {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getrawtransaction"] = fixed("zz") }},
		"another transaction":      {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getrawtransaction"] = fixed(txHex(t, &twoOut)) }},
		"two outputs":              {f: f, node: mempoolNode(t, f, lock, "1.0", nil, &twoOut), lock: f.lock, id: idOfTx(t, &twoOut), k: f.claim, rate: testRate * 10, want: ErrDescendants},
		"a child of output 1":      {f: g, node: mempoolNode(t, g, lock, "1.0", nil, gClaim, child(gClaim, 1)), lock: g.lock, id: idOfTx(t, child(gClaim, 1)), k: g.claim, rate: testRate * 10, want: ErrDescendants},
		"a chain of 25":            {f: g, node: mempoolNode(t, g, lock, "1.0", nil, long...), lock: g.lock, id: idOfTx(t, long[len(long)-1]), k: g.claim, rate: testRate * 10, want: ErrDescendants},
		"a child on Bitcoin":       {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim, child(claim, 0)), lock: f.lock, id: idOfTx(t, child(claim, 0)), k: f.claim, rate: testRate * 10, want: ErrDescendants},
		"more out than in":         {f: f, node: mempoolNode(t, f, lock, "0.00000001", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10},
		"no mempool figures":       {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getmempoolinfo"] = fail("") }},
		"a bad increment":          {f: f, node: mempoolNode(t, f, lock, "1.0", nil, claim), lock: f.lock, id: waiting, k: f.claim, rate: testRate * 10, setup: func(n *fakeNode) { n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":-1}`)) }},
		"a child key not NewKey's": {f: g, node: mempoolNode(t, g, lock, "1.0", nil, gClaim), lock: g.lock, id: idOfTx(t, gClaim), k: Key{}, rate: testRate * 10},
	} {
		if c.setup != nil {
			c.setup(c.node)
		}
		_, err := Raise(context.Background(), c.node, c.f.p, c.lock, c.id, c.k, c.rate, nil)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || called(c.node, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v and nothing sent", name, err, c.node.calls, c.want)
		}
	}

	// Refund's question to a Bitcoin node: an answer of another length or
	// for another output, a spender that does not spend the output, and a
	// spend the node cannot give, send nothing.
	answer := func(spends ...map[string]interface{}) func(*fakeNode) {
		return func(n *fakeNode) { n.answers["gettxspendingprevout"] = fixed(spends) }
	}
	free := map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index}
	spent := map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": waiting}
	other := *claim
	other.Inputs = []TxIn{{Prev: OutPoint{TxID: f.lock.OutPoint.TxID, Index: 0}, ScriptSig: claim.Inputs[0].ScriptSig, Sequence: claimSequence}}
	for name, setup := range map[string]func(n *fakeNode){
		"no answer":           answer(),
		"two answers":         answer(free, free),
		"null":                func(n *fakeNode) { n.answers["gettxspendingprevout"] = fixed(json.RawMessage(`[null]`)) },
		"another output":      answer(map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": 0}),
		"another transaction": answer(map[string]interface{}{"txid": strings.Repeat("cd", 32), "vout": f.lock.OutPoint.Index}),
		"no vout":             answer(map[string]interface{}{"txid": f.lock.OutPoint.TxID}),
		"a spender of another output": func(n *fakeNode) {
			n.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{spent})
			n.answers["getrawtransaction"] = fixed(txHex(t, &other))
		},
		"the question fails": func(n *fakeNode) { n.answers["gettxspendingprevout"] = fail("") },
		"the spend unread": func(n *fakeNode) {
			n.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{spent})
			n.answers["getrawtransaction"] = fail("")
		},
		"the spend not hexadecimal": func(n *fakeNode) {
			n.answers["gettxspendingprevout"] = fixed([]map[string]interface{}{spent})
			n.answers["getrawtransaction"] = fixed("zz")
		},
	} {
		n := mempoolNode(t, f, lock, "1.0", nil, claim)
		setup(n)
		if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil); err == nil || called(n, "sendrawtransaction") {
			t.Errorf("Refund, %s: got %v after %v", name, err, n.calls)
		}
	}
}

// On Litecoin and Dogecoin Raise signs the child with the contract's claim
// key only: a claim built by hand to another key's script is not raised with
// that key. A child that would pay out more than nothing and less than the
// chain's floor is refused.
func TestRaiseChildKeyAndFloor(t *testing.T) {
	g := newFixture(t, Litecoin)
	lock := int64(g.lock.Contract.LockTime)
	toRefund, _ := BuildClaim(g.p, g.lock, g.secret, g.claim, keyHashScript(g.refund.KeyHash()), testRate)
	n := mempoolNode(t, g, lock, "1.0", nil, toRefund)
	if _, err := Raise(context.Background(), n, g.p, g.lock, idOfTx(t, toRefund), g.refund, 10*testRate, nil); err == nil || len(n.calls) != 0 {
		t.Errorf("a child signed by another key: %v after %v", err, n.calls)
	}

	d := newFixture(t, Dogecoin)
	small := d.lock
	small.Value = 1_510_000
	claim, err := BuildClaim(d.p, small, d.secret, d.claim, d.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	n = mempoolNode(t, d, int64(d.lock.Contract.LockTime), string(coins(small.Value)), nil, claim)
	// At 2,000,000 per 1,000 bytes the child's fee is below its input and
	// leaves less than 1,000,000.
	if _, err := Raise(context.Background(), n, d.p, small, idOfTx(t, claim), d.claim, 2_000_000, nil); err == nil || called(n, "sendrawtransaction") {
		t.Errorf("a child below the floor: %v after %v", err, n.calls)
	}
}

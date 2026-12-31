package otherchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// chunk is a run of transactions a node mines together: its size and fees.
type chunk struct{ size, fee int64 }

// held is a refund in a Bitcoin node's mempool as the node's rules count it:
// its size and its own fee, and the size and the fee of one transaction
// below it, both zero when none is.
type held struct{ size, own, below, belowFee int64 }

func (h held) fees() int64 { return h.own + h.belowFee }

// diagramAt is the fees a run of chunks has paid after x bytes: each whole
// chunk, then the next at its rate, and no more past the last.
func diagramAt(chunks []chunk, x int64) *big.Rat {
	paid := new(big.Rat)
	for _, c := range chunks {
		if x < c.size {
			return paid.Add(paid, big.NewRat(c.fee*x, c.size))
		}
		paid.Add(paid, big.NewRat(c.fee, 1))
		x -= c.size
	}
	return paid
}

// improves is the test of ImprovesFeerateDiagram (src/policy/rbf.cpp at
// v32.1): the diagram of fresh is nowhere below that of old and somewhere
// above it. Both are straight between the ends of their chunks, so those
// ends decide.
func improves(fresh, old []chunk) bool {
	above := false
	for _, list := range [][]chunk{fresh, old} {
		var x int64
		for _, c := range list {
			x += c.size
			switch diagramAt(fresh, x).Cmp(diagramAt(old, x)) {
			case -1:
				return false
			case 1:
				above = true
			}
		}
	}
	return above
}

// bitcoinTakes is whether Bitcoin Core takes a claim of size bytes that pays
// fee in place of h and the transaction below it, by the rules of every
// version the package names. Each asks the fees of all the claim replaces
// and the incremental rate for the claim's size (PaysForRBF,
// src/policy/rbf.cpp). 30.0 and earlier ask a rate above that of h itself
// (PaysMoreThanConflicts): 30.0 compares the two as they are, and the
// versions before it rounded down to whole units per 1,000 bytes
// (src/policy/feerate.cpp). 31.0 and later ask a higher feerate diagram
// (ImprovesFeerateDiagram): the claim against h and the transaction below
// it, which the node mines as one chunk when that transaction pays the
// higher rate and as two when it does not.
func bitcoinTakes(fee, size int64, h held, incremental int64) bool {
	if fee-h.fees() < (incremental*size+999)/1000 {
		return false
	}
	if fee*h.size <= h.own*size || fee*1000/size <= h.own*1000/h.size {
		return false
	}
	old := []chunk{{h.size, h.own}}
	switch {
	case h.below > 0 && h.belowFee*h.size > h.own*h.below:
		old = []chunk{{h.size + h.below, h.fees()}}
	case h.below > 0:
		old = append(old, chunk{h.below, h.belowFee})
	}
	return improves([]chunk{{size, fee}}, old)
}

// leastTaken is the least fee bitcoinTakes accepts, found by counting up.
func leastTaken(size int64, h held, incremental int64) int64 {
	fee := h.fees()
	for !bitcoinTakes(fee, size, h, incremental) {
		fee++
	}
	return fee
}

// rateFor is the least rate at which a spend of size bytes pays fee as
// BuildClaim counts it, found by counting up.
func rateFor(size, fee int64) int64 {
	rate := int64(1)
	for (size*rate+999)/1000 < fee {
		rate++
	}
	return rate
}

// spentBy makes waiting the spend of f's output in n's mempool: the node
// names it, and holds an entry for it with the size and the fees of h, at
// the incremental rate given in base units per 1,000 bytes.
func spentBy(t *testing.T, n *fakeNode, f fixture, waiting *Tx, h held, incremental int64) *fakeNode {
	t.Helper()
	id := idOfTx(t, waiting)
	n.answers["gettxspendingprevout"] = func(p []interface{}) (interface{}, error) {
		at := p[0].([]map[string]interface{})
		if len(at) != 1 || at[0]["txid"] != f.lock.OutPoint.TxID || at[0]["vout"] != f.lock.OutPoint.Index {
			t.Fatalf("gettxspendingprevout %v", p)
		}
		return []interface{}{map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": id}}, nil
	}
	n.answers["getmempoolentry"] = func(p []interface{}) (interface{}, error) {
		if p[0] != id {
			return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "Transaction not in mempool"}
		}
		// base is the fee before the node's own deltas; the package is to
		// read the fee the node's rules count, and the sum with all below.
		return json.RawMessage(fmt.Sprintf(`{"vsize":%d,"weight":%d,"fees":{"base":0.00000001,"modified":%s,"descendant":%s}}`, h.size, 4*h.size, coins(h.own), coins(h.fees()))), nil
	}
	n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":` + string(coins(incremental)) + `}`))
	return n
}

// claimAt is the claim BuildClaim signs for f's lock, worth value, at rate.
func claimAt(t *testing.T, f fixture, value, rate int64) *Tx {
	t.Helper()
	l := f.lock
	l.Value = value
	tx, err := BuildClaim(f.p, l, f.secret, f.claim, f.payTo, rate)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// On a fake Bitcoin node the funder's refund waits in the mempool from the
// lock height on. The claimer's secret is public, and Bitcoin Core takes a
// claim that pays more in the refund's place. Redeem has no answer there but
// a refusal. RedeemPublicSecret sends a claim the node's rules take: at the
// least fee that every version takes, or at the rate given when that is
// higher. The fees of a transaction below the refund are paid once, and are
// not counted into the rate the claim has to pass, while the claim is at
// most 60 bytes larger than the refund.
func TestRedeemPublicSecretReplacesAWaitingRefundOnBitcoin(t *testing.T) {
	f := newFixture(t, Bitcoin)
	ctx := context.Background()
	lock := int64(f.lock.Contract.LockTime)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	alone := held{size: int64(len(must(t, refund.Bytes))), own: f.lock.Value - refund.Outputs[0].Value}
	short, err := claimSize(f.lock, f.secret, f.claim, f.payTo)
	if err != nil {
		t.Fatal(err)
	}
	// A claim of 1,000 bytes pays one base unit for each unit of its rate,
	// so the node can ask the chain's ceiling of 1,000,000 to the unit.
	long := append([]byte{0x6a}, make([]byte, 698)...)
	// A bare multisig script, one key of one, ends in OP_CHECKMULTISIG. The
	// node counts 20 signature operations for it and one for the contract,
	// and a transaction at 20 bytes for each when it has fewer bytes
	// (src/consensus/tx_verify.cpp and src/policy/policy.cpp at v32.1). The
	// claim is priced at 336 bytes and is counted at 420.
	multi := append(append([]byte{0x51, 33}, f.claim.PublicKey()...), 0x51, 0xae)

	for _, c := range []struct {
		name        string
		tip         int64
		h           held
		incremental int64
		rate        int64 // given to the call; zero takes the estimate
		estimate    int64
		lifted      bool   // the claim pays what the node asks, above the rate
		least       bool   // and that is the least fee the node's rules take
		payTo       []byte // of the claim, when not the fixture's
		size, ask   int64  // of the claim priced and of the node, when the case names them
		counted     int64  // the size the node counts the claim at, when above its bytes
	}{
		{"the builder's refund at the lock height", lock, alone, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"past the lock height", lock + 20, alone, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a child below the refund that pays the higher rate", lock, held{alone.size, alone.own, 200, 40_000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a child below the refund that pays the lower rate", lock, held{alone.size, alone.own, 100_000, 50_000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a refund of 300 bytes that pays 30,000, and a child of 200 that pays 280,000", lock, held{300, 30_000, 200, 280_000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a refund whose rate the claim's ties once both are rounded down", lock, held{size: 289, own: 1_007}, 100, 1_000, 0, true, true, nil, 0, 0, 0},
		{"a refund of twice the claim's size", lock, held{size: 2 * short, own: alone.own}, 100, 1_000, 0, true, true, nil, 0, 0, 0},
		{"an incremental rate of 1,000", lock, held{size: 2 * short, own: alone.own}, 1_000, 1_000, 0, true, true, nil, 0, 0, 0},
		{"a rate above what the node asks", lock, alone, 100, 50 * testRate, 0, false, true, nil, 0, 0, 0},
		{"a rate of zero and an estimate below what the node asks", lock, alone, 100, 0, 2_000, true, true, nil, 0, 0, 0},
		{"a rate of zero and an estimate above it", lock, alone, 100, 0, 50_000, false, true, nil, 0, 0, 0},
		{"fees that the ceiling's rate pays", lock, held{size: 2 * short, own: short*1000 - (100*short+999)/1000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a claim of 1,000 bytes that the node takes at the ceiling to the unit", lock, held{size: 2_000, own: 1_000_000 - 100}, 100, testRate, 0, true, true, long, 1_000, 1_000_000, 0},
		{"a claim 60 bytes larger than the refund, whose child of 60 bytes pays the fees", lock, held{short - 60, 1_000, 60, 200_000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a claim 61 bytes larger than that refund", lock, held{short - 61, 1_000, 60, 200_000}, 100, testRate, 0, true, false, nil, 0, 0, 0},
		{"a refund alone, 61 bytes smaller than the claim", lock, held{size: short - 61, own: 30_000}, 100, testRate, 0, true, true, nil, 0, 0, 0},
		{"a claim to a multisig script over a refund of 290 bytes that pays 30,000", lock, held{size: 290, own: 30_000}, 100, testRate, 0, true, true, multi, 336, 0, 420},
		{"that claim over a refund of 900 bytes, where the increment decides", lock, held{size: 900, own: 30_000}, 100, testRate, 0, true, true, multi, 336, 0, 420},
		{"that claim over a refund of 300 bytes with a child of 60", lock, held{300, 1_000, 60, 200_000}, 100, testRate, 0, true, false, multi, 336, 0, 420},
	} {
		g := f
		if c.payTo != nil {
			g.payTo = c.payTo
		}
		priced, err := claimSize(g.lock, g.secret, g.claim, g.payTo)
		if err != nil {
			t.Fatal(err)
		}
		n := spentBy(t, mempoolNode(t, g, c.tip, "1.0", nil, refund), g, refund, c.h, c.incremental)
		rate := c.rate
		if rate == 0 {
			rate = c.estimate
			estimating(n, fmt.Sprintf(`{"feerate":%s,"blocks":2}`, coins(c.estimate)))
		}
		if _, err := Redeem(ctx, n, g.p, g.lock, g.secret, g.claim, g.payTo, c.rate, 3, nil); err == nil || called(n, "sendrawtransaction") {
			t.Fatalf("%s: Redeem: got %v after %v, want a refusal and nothing sent", c.name, err, n.calls)
		}
		id, err := RedeemPublicSecret(ctx, n, g.p, g.lock, g.secret, g.claim, g.payTo, c.rate, nil)
		if err != nil {
			t.Errorf("%s: %v after %v", c.name, err, n.calls)
			continue
		}
		sent := sentTx(t, n)
		if got, err := SecretFromScriptSig(sent.Inputs[0].ScriptSig, g.lock.Contract.SecretHash); err != nil || got != g.secret || id != idOfTx(t, sent) {
			t.Errorf("%s: the transaction sent is not the claim returned: %v", c.name, err)
		}
		paid, size := g.lock.Value-sent.Outputs[0].Value, int64(len(must(t, sent.Bytes)))
		if !bitcoinTakes(paid, max(size, c.counted), c.h, c.incremental) {
			t.Errorf("%s: the node keeps the refund: the claim pays %d for %d bytes over %+v", c.name, paid, size, c.h)
		}
		// The node's rules are for the size it counts; the builder's rate is
		// for the bytes it prices.
		least := leastTaken(max(priced, c.counted), c.h, c.incremental)
		ask := rateFor(priced, least)
		if (ask > rate) != c.lifted || (c.size != 0 && priced != c.size) || (c.ask != 0 && ask != c.ask) || c.counted > 0 && c.counted <= priced {
			t.Fatalf("%s: a claim of %d bytes, the node asks %d and the rate is %d: the case is not the one named", c.name, priced, ask, rate)
		}
		if !c.least {
			// The claim is priced over all the fees at the refund's size,
			// which is more than the least the node takes.
			if paid <= least {
				t.Fatalf("%s: the claim pays %d and the least taken is %d: the case is not the one named", c.name, paid, least)
			}
			continue
		}
		if want := claimAt(t, g, g.lock.Value, max(rate, ask)); txHex(t, sent) != txHex(t, want) {
			t.Errorf("%s: the claim pays %d, want %d: the rate %d or the node's %d, whichever is higher", c.name, paid, g.lock.Value-want.Outputs[0].Value, rate, ask)
		}
	}
}

// With no spend of the output waiting, RedeemPublicSecret sends the claim
// BuildClaim signs, on each chain, with the tip inside the margin Redeem
// keeps, at the lock height and past it. It asks no mempool question then. A
// rate of zero pays the node's estimate.
func TestRedeemPublicSecretSendsInsideTheMarginAndPastTheLockHeight(t *testing.T) {
	ctx := context.Background()
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		lock := int64(f.lock.Contract.LockTime)
		at := func(tip int64) *fakeNode {
			return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
				"gettxout":           txout(t, f, MinDepth(chain), "1.0", nil),
				"sendrawtransaction": echoID,
			}}, regtestAt(f, tip))
		}
		for _, tip := range []int64{lock - 1, lock, lock + 100} {
			n := at(tip)
			if _, err := Redeem(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, 10, nil); !errors.Is(err, ErrLockTooNear) {
				t.Fatalf("%s at %d: Redeem: got %v, want ErrLockTooNear", chain, tip, err)
			}
			id, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, nil)
			if err != nil {
				t.Errorf("%s at %d: %v after %v", chain, tip, err, n.calls)
				continue
			}
			if want := claimAt(t, f, f.lock.Value, testRate); txHex(t, sentTx(t, n)) != txHex(t, want) || id != idOfTx(t, want) {
				t.Errorf("%s at %d: the transaction sent is not BuildClaim's at the rate", chain, tip)
			}
			if called(n, "gettxspendingprevout") || called(n, "getmempoolentry") {
				t.Errorf("%s at %d: the mempool was asked with no spend waiting: %v", chain, tip, n.calls)
			}
		}
		// 300,001 on Bitcoin and Litecoin; below Dogecoin's floor of 1,000,000.
		n := estimating(at(lock), `{"feerate":0.00300001,"blocks":2}`)
		if _, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, 0, nil); err != nil {
			t.Errorf("%s at a rate of zero: %v", chain, err)
		} else if want := claimAt(t, f, f.lock.Value, max(300_001, legs[chain].minRate)); txHex(t, sentTx(t, n)) != txHex(t, want) {
			t.Errorf("%s at a rate of zero: the claim does not pay the estimate", chain)
		}
	}
}

// Each refusal of RedeemPublicSecret sends nothing: a claim that waits on
// Bitcoin, any spend that waits on Litecoin or Dogecoin, a refund the node
// replaces only above the rate given and the ceiling, or at a fee the output
// cannot pay, and whatever Redeem refuses but the margin.
func TestRedeemPublicSecretRefusalsSendNothing(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(must(t, refund.Bytes)))
	priced, err := claimSize(f.lock, f.secret, f.claim, f.payTo)
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(n *fakeNode, g fixture, value, rate int64) error {
		l := g.lock
		l.Value = value
		_, err := RedeemPublicSecret(ctx, n, g.p, l, g.secret, g.claim, g.payTo, rate, nil)
		return err
	}
	refused := func(name string, n *fakeNode, err, want error) {
		t.Helper()
		if err == nil || (want != nil && !errors.Is(err, want)) || called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v and nothing sent", name, err, n.calls, want)
		}
	}
	waiting := func(value int64, h held) *fakeNode {
		return spentBy(t, mempoolNode(t, f, lock, string(coins(value)), nil, refund), f, refund, h, 100)
	}

	// A claim of the output waits: Raise raises it, and no second claim goes.
	claim := claimAt(t, f, f.lock.Value, testRate)
	n := spentBy(t, mempoolNode(t, f, lock, "1.0", nil, claim), f, claim, held{size: priced, own: 3_400}, 100)
	err = redeem(n, f, f.lock.Value, 20*testRate)
	refused("a claim waits", n, err, ErrClaimWaiting)
	if err != nil && !strings.Contains(err.Error(), idOfTx(t, claim)) || called(n, "getmempoolentry") {
		t.Errorf("a claim waits: %v after %v, want the claim named and no entry read", err, n.calls)
	}

	// On Litecoin and Dogecoin no call names the spend that waits.
	for _, chain := range []Chain{Litecoin, Dogecoin} {
		g := newFixture(t, chain)
		spend, err := BuildRefund(g.p, g.lock, g.refund, g.payTo, testRate)
		if err != nil {
			t.Fatal(err)
		}
		// deep holds g's output at the chain's depth; a mempool that holds a
		// transaction spends it.
		deep := func(txs ...*Tx) *fakeNode {
			n := mempoolNode(t, g, int64(g.lock.Contract.LockTime), "1.0", nil, txs...)
			n.answers["gettxout"] = func(p []interface{}) (interface{}, error) {
				if p[2] == true && len(txs) > 0 {
					return json.RawMessage("null"), nil
				}
				return txout(t, g, MinDepth(chain), "1.0", nil)(p)
			}
			return n
		}
		n := deep(spend)
		refused(string(chain)+", a spend waits", n, redeem(n, g, g.lock.Value, 20*testRate), ErrNoReplacement)
		if called(n, "gettxspendingprevout") || called(n, "getmempoolentry") || called(n, "estimatesmartfee") {
			t.Errorf("%s: asked %v", chain, n.calls)
		}
		other := g
		other.payTo = keyHashScript(g.refund.KeyHash())
		n = deep()
		refused(string(chain)+", a destination Raise cannot spend", n, redeem(n, other, g.lock.Value, testRate), ErrDestination)
	}

	// One unit above the fees the ceiling's rate pays, the node's ask is
	// refused, and paid when the caller passes it.
	above := held{size: 2 * priced, own: priced*1000 - (100*priced+999)/1000 + 1}
	ask := rateFor(priced, leastTaken(priced, above, 100))
	if ask <= 1_000_000 || ask > 1_000_010 {
		t.Fatalf("the case asks %d, want just above the ceiling", ask)
	}
	for _, rate := range []int64{testRate, 1_000_000, ask - 1} {
		n = waiting(f.lock.Value, above)
		err = redeem(n, f, f.lock.Value, rate)
		refused(fmt.Sprintf("the node asks %d, the rate is %d", ask, rate), n, err, ErrNoReplacement)
		if err != nil && !strings.Contains(err.Error(), fmt.Sprintf("replaced at %d per", ask)) {
			t.Errorf("the refusal does not name the rate %d: %v", ask, err)
		}
	}
	n = estimating(waiting(f.lock.Value, above), `{"feerate":0.01,"blocks":2}`)
	refused("the node asks above the ceiling, at a rate of zero", n, redeem(n, f, f.lock.Value, 0), ErrNoReplacement)
	n = waiting(f.lock.Value, above)
	if err := redeem(n, f, f.lock.Value, ask); err != nil {
		t.Errorf("the rate the refusal named: %v", err)
	} else if want := claimAt(t, f, f.lock.Value, ask); txHex(t, sentTx(t, n)) != txHex(t, want) {
		t.Errorf("the rate the refusal named: the claim does not pay it")
	}

	// A refund that pays 90,000: the claim pays more for its size. An output
	// one unit short of that fee and the floor replaces the refund at no
	// rate, so the refusal is the same below the node's ask, at it and above
	// it, and with no estimate to be had.
	pays := held{size: size, own: 90_000}
	ask = rateFor(priced, leastTaken(priced, pays, 100))
	holds := (priced*ask+999)/1000 + 546
	for _, rate := range []int64{testRate, ask, 2 * ask} {
		n = waiting(holds-1, pays)
		err = redeem(n, f, holds-1, rate)
		refused(fmt.Sprintf("an output one unit short of the fee and the floor, at a rate of %d", rate), n, err, ErrNoReplacement)
		if err != nil && !strings.Contains(err.Error(), fmt.Sprintf("replaced at %d per", ask)) {
			t.Errorf("the refusal does not name the rate %d: %v", ask, err)
		}
	}
	n = estimating(waiting(holds-1, pays), `{"errors":["Insufficient data or no feerate found"],"blocks":2}`)
	refused("an output one unit short, at a rate of zero and no estimate", n, redeem(n, f, holds-1, 0), ErrNoReplacement)
	n = waiting(holds, pays)
	if err := redeem(n, f, holds, testRate); err != nil {
		t.Errorf("an output of the fee and the floor: %v", err)
	} else if sent := sentTx(t, n); sent.Outputs[0].Value != 546 {
		t.Errorf("an output of the fee and the floor: the claim keeps %d, want 546", sent.Outputs[0].Value)
	}
	// That output pays the node's ask and not a rate above it: the builder
	// refuses the rate given, as it does for Redeem.
	n = waiting(holds, pays)
	err = redeem(n, f, holds, ask+1_000)
	refused("a rate above the node's ask that the output cannot pay", n, err, nil)
	if errors.Is(err, ErrNoReplacement) {
		t.Errorf("a rate above the node's ask that the output cannot pay: got %v, want the builder's refusal", err)
	}

	// What Redeem refuses, the margin apart.
	n = &fakeNode{}
	if err := redeem(n, f, f.lock.Value, -1); err == nil || len(n.calls) != 0 {
		t.Errorf("a negative rate: got %v after %v", err, n.calls)
	}
	n = mempoolNode(t, f, lock, "1.0", nil)
	n.answers["gettxout"] = fixed(json.RawMessage("null"))
	refused("a block spent the output", n, redeem(n, f, f.lock.Value, testRate), ErrSpent)
	n = waiting(f.lock.Value, held{size: size, own: 3_000})
	n.answers["gettxout"] = func(p []interface{}) (interface{}, error) {
		if p[2] == true {
			return json.RawMessage("null"), nil
		}
		return txout(t, f, 5, "1.0", nil)(p)
	}
	refused("a spend waits and the funding is one short of the depth", n, redeem(n, f, f.lock.Value, testRate), ErrShallow)
	wrong := f
	wrong.secret[0] ^= 1
	n = waiting(f.lock.Value, held{size: size, own: 3_000})
	refused("another secret", n, redeem(n, wrong, f.lock.Value, testRate), nil)

	// At a rate of zero a node with no estimate is refused as Redeem refuses
	// it, with no spend waiting and with a refund that waits.
	const noData = `{"errors":["Insufficient data or no feerate found"],"blocks":2}`
	n = estimating(mempoolNode(t, f, lock, "1.0", nil), noData)
	refused("no estimate at a rate of zero", n, redeem(n, f, f.lock.Value, 0), ErrEstimate)
	n = estimating(waiting(f.lock.Value, held{size: size, own: 3_000}), noData)
	refused("no estimate at a rate of zero, a refund waiting", n, redeem(n, f, f.lock.Value, 0), ErrEstimate)

	// Answers of the node the package does not build on.
	n = waiting(f.lock.Value, held{size: size, own: 3_000})
	n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":0.01000001}`))
	err = redeem(n, f, f.lock.Value, testRate)
	refused("an incremental rate above the ceiling", n, err, nil)
	if errors.Is(err, ErrNoReplacement) {
		t.Errorf("an incremental rate above the ceiling: got %v, want the node's rate refused", err)
	}
	for name, entry := range map[string]string{
		"no weight":                          `{"fees":{"modified":0.00003,"descendant":0.00003}}`,
		"a weight above a block's":           `{"weight":4000001,"fees":{"modified":0.00003,"descendant":0.00003}}`,
		"no fee of its own":                  `{"weight":1220,"fees":{"base":0.00003,"descendant":0.00003}}`,
		"no fees with all below it":          `{"weight":1220,"fees":{"base":0.00003,"modified":0.00003}}`,
		"a fee of its own that is no amount": `{"weight":1220,"fees":{"modified":-0.00003,"descendant":0.00003}}`,
		"fees below it that are no amount":   `{"weight":1220,"fees":{"modified":0.00003,"descendant":-0.00003}}`,
		"a fee of its own above the sum":     `{"weight":1220,"fees":{"modified":0.00003001,"descendant":0.00003}}`,
	} {
		n = waiting(f.lock.Value, held{size: size, own: 3_000})
		n.answers["getmempoolentry"] = fixed(json.RawMessage(entry))
		err = redeem(n, f, f.lock.Value, testRate)
		refused("an entry with "+name, n, err, nil)
		if errors.Is(err, ErrNoReplacement) {
			t.Errorf("an entry with %s: got %v, want the answer refused", name, err)
		}
	}
	n = waiting(f.lock.Value, held{size: size, own: 3_000})
	n.answers["getmempoolentry"] = func([]interface{}) (interface{}, error) {
		return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "Transaction not in mempool"}
	}
	refused("an entry the node no longer holds", n, redeem(n, f, f.lock.Value, testRate), nil)

	// The largest fees whose product with the claim's size the package
	// counts, and one unit more: the first is a rate to refuse, the second no
	// figure at all.
	most := ((math.MaxInt64-priced)/1000 - (100*priced+999)/1000 - 1) / (4 * priced)
	n = waiting(f.lock.Value, held{size: 1, own: most})
	refused("the largest fees counted", n, redeem(n, f, f.lock.Value, testRate), ErrNoReplacement)
	n = waiting(f.lock.Value, held{size: 1, own: most + 1})
	err = redeem(n, f, f.lock.Value, testRate)
	refused("fees past the largest counted", n, err, nil)
	if errors.Is(err, ErrNoReplacement) {
		t.Errorf("fees past the largest counted: got %v, want the figure refused", err)
	}
}

// Bitcoin Core refuses from sendrawtransaction with no maxfeerate a fee above
// sendLimit's for the transaction's size. RedeemPublicSecret refuses such a
// claim over a waiting refund before sending, and the rate a refusal tells
// the caller to pass is one whose claim the node takes.
func TestRedeemPublicSecretStaysUnderTheSendLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	priced, err := claimSize(f.lock, f.secret, f.claim, f.payTo)
	if err != nil {
		t.Fatal(err)
	}
	waiting := func(h held) *fakeNode {
		return spentBy(t, mempoolNode(t, f, lock, "1.0", nil, refund), f, refund, h, 100)
	}
	redeem := func(n *fakeNode, rate int64) error {
		_, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, rate, nil)
		return err
	}
	// overLimit is the node's test at v32.1 (src/rpc/mempool.cpp:144-147,
	// src/node/transaction.h:28): the fee above 0.1 coin per 1,000 bytes of
	// the claim's length, rounded up.
	overLimit := func(rate int64) bool {
		tx := claimAt(t, f, f.lock.Value, rate)
		size := int64(len(must(t, tx.Bytes)))
		return f.lock.Value-tx.Outputs[0].Value > (10_000_000*size+999)/1000
	}

	// Rates given by the caller over a refund that asks little, around the
	// limit for each length the signed claim can have.
	small := held{size: priced, own: priced}
	var sent, refused int
	for size := priced - 3; size <= priced; size++ {
		edge := 10_000_000 * size / priced
		for rate := edge - 3; rate <= edge+3; rate++ {
			n := waiting(small)
			err := redeem(n, rate)
			if overLimit(rate) {
				refused++
				if !errors.Is(err, ErrNoReplacement) || called(n, "sendrawtransaction") {
					t.Errorf("rate %d, over the limit: got %v after %v, want ErrNoReplacement and nothing sent", rate, err, n.calls)
				}
				continue
			}
			sent++
			if err != nil {
				t.Errorf("rate %d, under the limit: %v", rate, err)
			} else if txHex(t, sentTx(t, n)) != txHex(t, claimAt(t, f, f.lock.Value, rate)) {
				t.Errorf("rate %d: the claim sent is not BuildClaim's at the rate", rate)
			}
		}
	}
	if sent == 0 || refused == 0 {
		t.Fatalf("the rates around the limit gave %d sent and %d refused, want both", sent, refused)
	}

	// At an output of 100,000,002 two rates sign a claim, of 322 and of 323
	// bytes, that pays the limit to the unit; the node takes each.
	g := f
	g.lock.Value = 100_000_002
	for _, rate := range []int64{9_938_269, 9_969_133} {
		want := claimAt(t, g, g.lock.Value, rate)
		if size := int64(len(must(t, want.Bytes))); g.lock.Value-want.Outputs[0].Value != 10_000*size {
			t.Fatalf("rate %d pays %d for %d bytes, want the limit to the unit", rate, g.lock.Value-want.Outputs[0].Value, size)
		}
		n := spentBy(t, mempoolNode(t, g, lock, "1.00000002", nil, refund), g, refund, small, 100)
		if _, err := RedeemPublicSecret(ctx, n, g.p, g.lock, g.secret, g.claim, g.payTo, rate, nil); err != nil {
			t.Errorf("rate %d, at the limit: %v", rate, err)
		} else if txHex(t, sentTx(t, n)) != txHex(t, want) {
			t.Errorf("rate %d: the claim sent is not BuildClaim's at the rate", rate)
		}
	}

	// A refund whose replacement asks above the limit: no rate passed sends,
	// and no refusal tells the caller to pass one.
	high := held{size: priced, own: 11_000 * priced}
	ask := rateFor(priced, leastTaken(priced, high, 100))
	if !overLimit(ask) {
		t.Fatalf("the case asks %d, want a claim over the limit", ask)
	}
	for _, rate := range []int64{testRate, 0, ask} {
		n := waiting(high)
		if rate == 0 {
			n = estimating(n, `{"feerate":0.0001,"blocks":2}`)
		}
		err := redeem(n, rate)
		if !errors.Is(err, ErrNoReplacement) || strings.Contains(err.Error(), "pass that rate") || called(n, "sendrawtransaction") {
			t.Errorf("a replacement over the limit, rate %d: got %v after %v, want ErrNoReplacement with no rate to pass and nothing sent", rate, err, n.calls)
		}
	}

	// A refund whose replacement asks just under the limit: the refusal
	// names the rate, and the rate it names is sent.
	under := held{size: priced, own: 9_900 * priced}
	ask = rateFor(priced, leastTaken(priced, under, 100))
	if ask <= 1_000_000 || overLimit(ask) {
		t.Fatalf("the case asks %d, want above the ceiling and under the limit", ask)
	}
	n := waiting(under)
	if err := redeem(n, testRate); !errors.Is(err, ErrNoReplacement) || !strings.Contains(err.Error(), fmt.Sprintf("replaced at %d per", ask)) || called(n, "sendrawtransaction") {
		t.Errorf("a replacement under the limit: got %v after %v, want the rate %d named and nothing sent", err, n.calls, ask)
	}
	n = waiting(under)
	if err := redeem(n, ask); err != nil {
		t.Errorf("the rate the refusal named: %v", err)
	} else if txHex(t, sentTx(t, n)) != txHex(t, claimAt(t, f, f.lock.Value, ask)) {
		t.Errorf("the rate the refusal named: the claim does not pay it")
	}
}

// Redeem reads the output with the mempool counted: a claim of the caller's
// own that waits leaves the output spent, and Redeem sends no second claim.
func TestRedeemRefusesAnOutputSpentInTheMempool(t *testing.T) {
	f := newFixture(t, Bitcoin)
	inclusion := int64(3)
	claim := claimAt(t, f, f.lock.Value, testRate)
	n := mempoolNode(t, f, int64(f.lock.Contract.LockTime)-6-inclusion, "1.0", nil, claim)
	recorded := 0
	id, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, inclusion, func(OutPoint, string) error { recorded++; return nil })
	if !errors.Is(err, ErrSpent) || id != "" || recorded != 0 || called(n, "sendrawtransaction") {
		t.Errorf("Redeem over a waiting claim: got %q, %v after %v with %d recorded, want ErrSpent at the first read, no second claim signed and nothing sent", id, err, n.calls, recorded)
	}
}

// The mempool can lose the spend between the two reads: the node then names
// none, and RedeemPublicSecret sends the claim at the rate.
func TestRedeemPublicSecretSendsWhenTheWaitingSpendIsGone(t *testing.T) {
	f := newFixture(t, Bitcoin)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	n := mempoolNode(t, f, int64(f.lock.Contract.LockTime), "1.0", nil, refund)
	if _, err := RedeemPublicSecret(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, nil); err != nil {
		t.Fatalf("%v after %v", err, n.calls)
	}
	if want := claimAt(t, f, f.lock.Value, testRate); txHex(t, sentTx(t, n)) != txHex(t, want) || called(n, "getmempoolentry") {
		t.Errorf("the claim is not BuildClaim's at the rate, or an entry was read: %v", n.calls)
	}
}

// falseSecretFixture is a Bitcoin lock on a secret that a script reads as
// false, 31 zero bytes and 0x80, the negative zero, and the refund of a
// funder that drew it: the secret stands as the selector of the refund
// branch, so the refund carries the secret and is no claim.
func falseSecretFixture(t *testing.T) (fixture, *Tx) {
	t.Helper()
	f := newFixture(t, Bitcoin)
	f.secret = [32]byte{31: 0x80}
	f.lock.Contract.SecretHash = sha256.Sum256(f.secret[:])
	contract, err := f.lock.Contract.Script()
	if err != nil {
		t.Fatal(err)
	}
	f.contract = contract
	to := keyHashScript(f.refund.KeyHash())
	refund := &Tx{
		Version:  spendVersion,
		Inputs:   []TxIn{{Prev: f.lock.OutPoint, Sequence: claimSequence}},
		Outputs:  []TxOut{{Value: f.lock.Value - 3_000, Script: to}},
		LockTime: f.lock.Contract.LockTime,
	}
	digest, err := SignatureHash(refund, 0, contract)
	if err != nil {
		t.Fatal(err)
	}
	refund.Inputs[0].ScriptSig = scriptSig(f.refund.Sign(digest), f.refund.PublicKey(), pushData(f.secret[:]), contract)
	if got, err := SecretFromScriptSig(refund.Inputs[0].ScriptSig, f.lock.Contract.SecretHash); err != nil || got != f.secret {
		t.Fatalf("the refund does not carry the secret: %v", err)
	}
	return f, refund
}

// A refund that carries the secret as its selector waits at the lock height.
// It pays the funder. Raise, given its identifier, signs no claim to its
// destination: it is not a claim. RedeemPublicSecret reads it as the refund
// it is and replaces it with a claim to the caller's script, and Refund, the
// funder's own call, does not take it for a claim.
func TestARefundThatCarriesTheSecretIsNoClaim(t *testing.T) {
	ctx := context.Background()
	f, refund := falseSecretFixture(t)
	lock := int64(f.lock.Contract.LockTime)
	node := func() *fakeNode {
		return spentBy(t, mempoolNode(t, f, lock, "1.0", nil, refund), f, refund, held{size: int64(len(must(t, refund.Bytes))), own: 3_000}, 100)
	}

	n := node()
	id, err := Raise(ctx, n, f.p, f.lock, idOfTx(t, refund), f.claim, 20*testRate, nil)
	if !errors.Is(err, ErrDescendants) || id != "" || called(n, "sendrawtransaction") {
		t.Fatalf("Raise of a refund that carries the secret: %q, %v after %v, want ErrDescendants and nothing sent", id, err, n.calls)
	}

	n = node()
	if _, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, nil); err != nil {
		t.Fatalf("RedeemPublicSecret over a refund that carries the secret: %v after %v", err, n.calls)
	}
	sent := sentTx(t, n)
	if !bytes.Equal(sent.Outputs[0].Script, f.payTo) || bytes.Equal(sent.Outputs[0].Script, refund.Outputs[0].Script) {
		t.Errorf("the claim pays %x, want the caller's script", sent.Outputs[0].Script)
	}
	if claim, err := claimBranch(sent.Inputs[0].ScriptSig, f.contract); err != nil || !claim {
		t.Errorf("the transaction sent does not take the claim branch: %v", err)
	}

	n = node()
	if _, err := Refund(ctx, n, f.p, f.lock, f.refund, keyHashScript(f.refund.KeyHash()), 20*testRate, nil); err != nil || !called(n, "sendrawtransaction") {
		t.Errorf("Refund over a refund of its own that carries the secret: %v after %v", err, n.calls)
	}
}

// claimBranch reads the item pushed just before the contract as OP_IF reads
// it: any byte that is not zero is true, but for 0x80 in the last place.
func TestClaimBranchReadsTheSelector(t *testing.T) {
	contract := []byte{opIf, opEndIf}
	sig, pub := make([]byte, 72), make([]byte, 33)
	for name, c := range map[string]struct {
		selector []byte // raw script
		claim    bool
	}{
		"OP_1":                          {[]byte{op1}, true},
		"OP_0":                          {[]byte{op0}, false},
		"OP_16":                         {[]byte{op16}, true},
		"OP_1NEGATE":                    {[]byte{op1Negate}, true},
		"a push of one":                 {[]byte{1, 1}, true},
		"a six-byte push of one":        {[]byte{opPushData4, 1, 0, 0, 0, 1}, true},
		"a push of zero":                {[]byte{1, 0}, false},
		"a push of the negative zero":   {[]byte{1, 0x80}, false},
		"two zero bytes":                {[]byte{2, 0, 0}, false},
		"zero and the negative zero":    {[]byte{2, 0, 0x80}, false},
		"0x80 before the last place":    {[]byte{2, 0x80, 0}, true},
		"a number other than zero":      {[]byte{2, 0, 1}, true},
		"32 bytes that read as false":   {pushData(append(make([]byte, 31), 0x80)), false},
		"32 bytes with one bit set":     {pushData(append(make([]byte, 31), 0x81)), true},
		"32 zero bytes, a secret unset": {pushData(make([]byte, 32)), false},
	} {
		got, err := claimBranch(scriptSig(sig, pub, c.selector, contract), contract)
		if err != nil || got != c.claim {
			t.Errorf("%s: got %v, %v, want %v", name, got, err, c.claim)
		}
	}
	for name, script := range map[string][]byte{
		"no contract at the end": scriptSig(sig, pub, []byte{op1}, []byte{opIf, opElse, opEndIf}),
		"the contract alone":     pushData(contract),
		"nothing":                nil,
		"a push cut short":       append(scriptSig(sig, pub, []byte{op1}, contract), 5, 1),
	} {
		if got, err := claimBranch(script, contract); err == nil || got {
			t.Errorf("%s: got %v, %v, want an error", name, got, err)
		}
	}
}

// The node counts a transaction at 20 bytes for each signature operation
// when it has fewer bytes, and the operations of an output script without
// running it: 1 for OP_CHECKSIG and OP_CHECKSIGVERIFY, 20 for
// OP_CHECKMULTISIG and OP_CHECKMULTISIGVERIFY, nothing in the data of a push
// and nothing past a push that runs over the end (CScript::GetSigOpCount,
// src/script/script.cpp at v32.1). The claim has one more, the contract's.
func TestCountedSizeCountsSignatureOperations(t *testing.T) {
	key := make([]byte, 33)
	hash := bytes.Repeat([]byte{0xac}, 20) // data that reads as OP_CHECKSIG
	keyHash := append(append([]byte{0x76, 0xa9, 20}, hash...), 0x88, 0xac)
	multi := append(append([]byte{0x51, 33}, key...), 0x51, 0xae)
	for name, c := range map[string]struct {
		script []byte
		want   int64
	}{
		"an empty script":                         {nil, 0},
		"a key-hash script":                       {keyHash, 1},
		"a script-hash script":                    {append(append([]byte{0xa9, 20}, hash...), 0x87), 0},
		"a witness key-hash program":              {append([]byte{0x00, 20}, hash...), 0},
		"a key and OP_CHECKSIG":                   {append(append([]byte{33}, key...), 0xac), 1},
		"one key of one":                          {multi, 20},
		"two keys of three":                       {append(bytes.Repeat(append([]byte{33}, key...), 3), 0x53, 0xae), 20},
		"both verify forms":                       {[]byte{0xad, 0xaf}, 21},
		"each form twice":                         {[]byte{0xac, 0xac, 0xad, 0xad, 0xae, 0xae, 0xaf, 0xaf}, 84},
		"a push of the two opcodes":               {[]byte{2, 0xac, 0xae}, 0},
		"OP_PUSHDATA1 of them, then OP_CHECKSIG":  {[]byte{0x4c, 2, 0xac, 0xae, 0xac}, 1},
		"OP_PUSHDATA2 of them, then OP_CHECKSIG":  {[]byte{0x4d, 2, 0, 0xae, 0xae, 0xac}, 1},
		"OP_PUSHDATA4 of one, then OP_CHECKSIG":   {[]byte{0x4e, 1, 0, 0, 0, 0xae, 0xac}, 1},
		"a push that runs over the end":           {[]byte{0xac, 5, 0xac}, 1},
		"a length of one byte where two are read": {[]byte{0x4d, 0xac}, 0},
		"a length above the script's":             {[]byte{0xac, 0x4e, 0xff, 0xff, 0xff, 0xff, 0xac}, 1},
	} {
		if got := sigOps(c.script); got != c.want {
			t.Errorf("%s: %d signature operations, want %d", name, got, c.want)
		}
	}
	for _, c := range []struct {
		size  int64
		payTo []byte
		want  int64
	}{
		{324, keyHash, 324}, // two operations, 40 bytes
		{39, keyHash, 40},
		{336, multi, 420}, // 21 operations
		{420, multi, 420},
		{421, multi, 421},
		{19, nil, 20}, // the contract's own
	} {
		if got := countedSize(c.size, c.payTo); got != c.want {
			t.Errorf("a claim of %d bytes to %x is counted at %d, want %d", c.size, c.payTo, got, c.want)
		}
	}
}

package otherchain

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// claimAtTip is a node at tip that holds f's output at its depth and takes
// what it is sent.
func claimAtTip(t *testing.T, f fixture, tip int64) *fakeNode {
	t.Helper()
	return onChain(claimNode(t, f), regtestAt(f, tip))
}

// The attack. The tip leaves MinDepth + inclusion blocks before the lock
// height when the claim is asked for, the least that passes, and one block
// arrives while the caller's record holds the signed claim. A claim sent then
// shows the secret with less than its margin left: the funder's refund is
// valid before the claim lies at the depth. Redeem reads the node again once
// the record has returned and sends nothing.
func TestRedeemRefusesATipThatMovedWhileTheRecordRan(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain) // lock height 1,500
		inclusion := lockpair.MinInclusion(lockpair.Chain(chain))
		least := int64(f.lock.Contract.LockTime) - MinDepth(chain) - inclusion
		redeem := func(n *fakeNode, record Record) (string, error) {
			return Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, inclusion, record)
		}

		n := claimAtTip(t, f, least)
		recorded := 0
		id, err := redeem(n, func(OutPoint, string) error {
			recorded++
			onChain(n, regtestAt(f, least+1))
			return nil
		})
		if !errors.Is(err, ErrLockTooNear) || id != "" || recorded != 1 || called(n, "sendrawtransaction") {
			t.Errorf("%s, a block while the record ran: got %q, %v after %v, want ErrLockTooNear, no identifier and nothing sent", chain, id, err, n.calls)
		}

		// A margin that is gone at the first read is refused there: nothing
		// is signed, and the record holds no claim that shows the secret.
		n = claimAtTip(t, f, least+1)
		recorded = 0
		if _, err := redeem(n, func(OutPoint, string) error { recorded++; return nil }); !errors.Is(err, ErrLockTooNear) || recorded != 0 || len(n.calls) != 3 {
			t.Errorf("%s, the margin gone at the first read: got %v after %v with %d recorded, want ErrLockTooNear after one read and no record", chain, err, n.calls, recorded)
		}

		// A block that leaves the margin whole does not stop the claim.
		n = claimAtTip(t, f, least-1)
		if id, err := redeem(n, func(OutPoint, string) error { onChain(n, regtestAt(f, least)); return nil }); err != nil || id == "" || !called(n, "sendrawtransaction") {
			t.Errorf("%s, a block that leaves the margin: got %q, %v after %v, want the claim sent", chain, id, err, n.calls)
		}

		// With no record the node is read a second time all the same, with
		// only the broadcast after it.
		n = claimAtTip(t, f, least)
		read := "getblockchaininfo getblockhash gettxout"
		if _, err := redeem(n, nil); err != nil || strings.Join(n.calls, " ") != read+" "+read+" sendrawtransaction" {
			t.Errorf("%s, no record: got %v after %v, want two reads and the send", chain, err, n.calls)
		}
	}
}

// A second read that Redeem cannot use gives no ground to show the secret
// on: a lower tip, against which a margin passes that the real tip is
// inside; a node that fell behind or changed chain; and an output that was
// spent, or left its depth, while the record ran.
func TestRedeemRefusesASecondReadItCannotUse(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		syncing := regtestAt(f, 100)
		syncing.ibd = "true"
		elsewhere := regtestAt(f, 100)
		elsewhere.genesis = bitcoinMainGenesis
		for what, c := range map[string]struct {
			change func(n *fakeNode)
			want   error
		}{
			"a tip one block lower":            {func(n *fakeNode) { onChain(n, regtestAt(f, 99)) }, ErrTipMoved},
			"a node in initial block download": {func(n *fakeNode) { onChain(n, syncing) }, ErrNodeSyncing},
			"a node of another chain":          {func(n *fakeNode) { onChain(n, elsewhere) }, ErrWrongChain},
			"an output that was spent":         {func(n *fakeNode) { n.answers["gettxout"] = fixed(json.RawMessage("null")) }, ErrSpent},
			"an output below the depth":        {func(n *fakeNode) { n.answers["gettxout"] = txout(t, f, MinDepth(chain)-1, "1.0", nil) }, ErrShallow},
			"an output of another script":      {func(n *fakeNode) { n.answers["gettxout"] = txout(t, f, MinDepth(chain), "1.0", []byte{0x51}) }, ErrWrongScript},
		} {
			n := claimAtTip(t, f, 100)
			id, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, lockpair.MinInclusion(lockpair.Chain(chain)),
				func(OutPoint, string) error { c.change(n); return nil })
			if !errors.Is(err, c.want) || id != "" || called(n, "sendrawtransaction") {
				t.Errorf("%s, %s at the second read: got %q, %v after %v, want %v and nothing sent", chain, what, id, err, n.calls, c.want)
			}
		}
	}
}

// spend is one of the calls that send a spend, on a node that takes it.
type spend struct {
	node *fakeNode
	send func(Record) (string, error)
}

// everySpend returns the ways the package sends a spend, each on a node of
// its own: the claim with a margin and the claim without one, the refund,
// and the two raises, a claim signed again on Bitcoin and a child elsewhere.
func everySpend(t *testing.T) map[string]spend {
	t.Helper()
	ctx := context.Background()
	out := map[string]spend{}
	add := func(name string, n *fakeNode, send func(Record) (string, error)) { out[name] = spend{n, send} }

	l := newFixture(t, Litecoin)
	n := claimNode(t, l)
	add("Redeem", n, func(r Record) (string, error) {
		return Redeem(ctx, n, l.p, l.lock, l.secret, l.claim, l.payTo, testRate, 6, r)
	})
	public := claimNode(t, l)
	add("RedeemPublicSecret", public, func(r Record) (string, error) {
		return RedeemPublicSecret(ctx, public, l.p, l.lock, l.secret, l.claim, l.payTo, testRate, r)
	})
	b := newFixture(t, Bitcoin)
	late := claimAtTip(t, b, int64(b.lock.Contract.LockTime))
	add("Refund", late, func(r Record) (string, error) {
		return Refund(ctx, late, b.p, b.lock, b.refund, b.payTo, testRate, r)
	})
	for name, f := range map[string]fixture{"Raise on Bitcoin": b, "Raise on Litecoin": l} {
		claim, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
		if err != nil {
			t.Fatal(err)
		}
		waits := mempoolNode(t, f, 100, "1.0", nil, claim)
		add(name, waits, func(r Record) (string, error) {
			return Raise(ctx, waits, f.p, f.lock, idOfTx(t, claim), f.claim, 2_000_003, r)
		})
	}
	return out
}

// A record that returns an error holds nothing the caller can find after a
// stop, so nothing is sent and no identifier comes back.
func TestARecordThatFailsSendsNoSpend(t *testing.T) {
	for name, c := range everySpend(t) {
		id, err := c.send(func(OutPoint, string) error { return errors.New("the disk is full") })
		if !errors.Is(err, ErrRecord) || id != "" || called(c.node, "sendrawtransaction") {
			t.Errorf("%s: got %q, %v after %v, want ErrRecord, no identifier and nothing sent", name, id, err, c.node.calls)
		}
	}
}

// The record receives, once and before the send, the bytes that are sent,
// under the identifier the call returns and index 0.
func TestTheRecordHoldsASpendBeforeItIsSent(t *testing.T) {
	for name, c := range everySpend(t) {
		var at []OutPoint
		var raw string
		id, err := c.send(func(a OutPoint, r string) error {
			if called(c.node, "sendrawtransaction") {
				t.Errorf("%s: the spend was sent before the record held it", name)
			}
			at, raw = append(at, a), r
			return nil
		})
		if err != nil || !called(c.node, "sendrawtransaction") {
			t.Errorf("%s: %v after %v", name, err, c.node.calls)
			continue
		}
		sent := c.node.params["sendrawtransaction"][0].(string)
		if want, _ := echoID([]interface{}{sent}); len(at) != 1 || at[0] != (OutPoint{TxID: id}) || id != want || raw != sent {
			t.Errorf("%s: the record holds %+v with %d characters; %s was sent with %d", name, at, len(raw), id, len(sent))
		}
	}
}

// Tip returns the node's tip with the genesis hash the node gave, and no
// tip beside a refusal of the chain check.
func TestTipIsTheChainCheck(t *testing.T) {
	f := newFixture(t, Litecoin)
	at := regtestAt(f, 812)
	at.best = strings.Repeat("7c", 32)
	tip, err := Tip(context.Background(), onChain(&fakeNode{}, at), f.p)
	if want := (NodeTip{Height: 812, Hash: at.best, Genesis: litecoinRegGenesis}); err != nil || tip != want {
		t.Fatalf("got %+v, %v, want %+v", tip, err, want)
	}
	syncing, elsewhere := at, at
	syncing.headers++
	elsewhere.genesis = bitcoinMainGenesis
	for what, c := range map[string]struct {
		state nodeState
		want  error
	}{"a node behind its headers": {syncing, ErrNodeSyncing}, "a node of another chain": {elsewhere, ErrWrongChain}} {
		if tip, err := Tip(context.Background(), onChain(&fakeNode{}, c.state), f.p); !errors.Is(err, c.want) || tip != (NodeTip{}) {
			t.Errorf("%s: got %+v, %v, want no tip and %v", what, tip, err, c.want)
		}
	}
}

// InitiateByHash funds the contract of the hash it is given, as the first
// role: no other lock is checked. A hash never set, and the hash of a secret
// never set, are refused before the node is asked.
func TestInitiateByHashFundsOnTheHashItIsGiven(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	l, err := InitiateByHash(context.Background(), payingWallet(t, f), f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil)
	if err != nil || l.Contract != c || l.Value != 1_000 {
		t.Fatalf("got %+v, %v, want the fixture's contract funded with 1,000", l, err)
	}
	for what, hash := range map[string][32]byte{"a hash never set": {}, "the hash of a secret never set": sha256.Sum256(make([]byte, 32))} {
		n := payingWallet(t, f)
		if _, err := InitiateByHash(context.Background(), n, f.p, hash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil); err == nil || len(n.calls) != 0 {
			t.Errorf("%s: got %v after %v, want a refusal before the node", what, err, n.calls)
		}
	}
}

//go:build integration

package otherchain_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// The cases below need only the other chain's node. Each chain's run starts
// one node that every case shares; each case funds its own contracts. On
// Dogecoin a second node runs with -blockprioritysize=0: its block producer
// takes a spend by fee alone, which two cases need (see dogecoinFeeGap).

// caseAmount is the value of each contract the cases fund: one coin.
const caseAmount = 100_000_000

// rateOf is the fee rate the cases' spends pay, in base units per 1,000
// bytes. On Dogecoin it is the rate from which the block producer takes a
// spend by fee (DEFAULT_BLOCK_MIN_TX_FEE, src/policy/policy.h:32 at v1.14.9),
// so no case depends on the priority area.
func rateOf(chain otherchain.Chain) int64 {
	if chain == otherchain.Dogecoin {
		return 1_000_000
	}
	return 100_000
}

type caseRun struct {
	ctx       context.Context
	chain     otherchain.Chain
	r         *regtest
	np        *regtest // Dogecoin only: -blockprioritysize=0
	claimKey  otherchain.Key
	refundKey otherchain.Key
	depth     int64
	rate      int64
}

func TestOtherChainCases(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			// Dogecoin Core's regtest relays non-standard transactions
			// unless told not to (fRequireStandard false,
			// src/chainparams.cpp:458 at v1.14.9); the cases want the
			// main network's relay policy, which the other two keep.
			var policy []string
			if chain == otherchain.Dogecoin {
				policy = []string{"-acceptnonstdtxn=0"}
			}
			c := &caseRun{ctx: context.Background(), chain: chain, r: start(t, chain, policy...),
				claimKey: key(t, 1), refundKey: key(t, 2), depth: otherchain.MinDepth(chain), rate: rateOf(chain)}
			c.r.mineTo(cltvHeight + 100)
			if chain == otherchain.Dogecoin {
				c.np = start(t, chain, append(policy, "-blockprioritysize=0")...)
				c.np.mineTo(cltvHeight + 100)
			}
			t.Run("no estimate", c.noEstimate)
			t.Run("reorganisations", c.reorganisations)
			t.Run("fee floor", c.feeFloor)
			t.Run("audit of fundings off the terms", c.audit)
			t.Run("a lock found by its script", c.findLock)
			t.Run("the spend of a lock found by its outpoint", c.findSpend)
			t.Run("payee", c.payee)
			t.Run("lost answer", c.lostAnswer)
			t.Run("the secret from other claim shapes", c.claimShapes)
			if chain == otherchain.Dogecoin {
				t.Run("fee gap", c.dogecoinFeeGap)
			}
			t.Run("a waiting claim raised", c.raise)
			t.Run("a public secret claimed", c.publicSecret)
		})
	}
}

// ---- node helpers ----

// on returns r reporting to t, for use inside a subtest.
func (r *regtest) on(t *testing.T) *regtest {
	c := *r
	c.t = t
	return &c
}

func (r *regtest) unmarshal(raw json.RawMessage, into interface{}) {
	r.t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		r.t.Fatal(err)
	}
}

func (r *regtest) mempool() []string {
	r.t.Helper()
	var ids []string
	r.unmarshal(r.call("getrawmempool"), &ids)
	return ids
}

func (r *regtest) inMempool(txid string) bool {
	r.t.Helper()
	for _, id := range r.mempool() {
		if id == txid {
			return true
		}
	}
	return false
}

// confs returns the confirmations the node reports for txid: 0 in the
// mempool or in a block off the active chain, -1 when it knows no such
// transaction.
func (r *regtest) confs(txid string) int64 {
	r.t.Helper()
	out, err := r.rpc.Call(context.Background(), "getrawtransaction", txid, true)
	if err != nil {
		return -1
	}
	var v struct {
		Confirmations int64 `json:"confirmations"`
	}
	r.unmarshal(out, &v)
	return v.Confirmations
}

func (r *regtest) blockOf(txid string) string {
	r.t.Helper()
	var v struct {
		BlockHash string `json:"blockhash"`
	}
	r.unmarshal(r.call("getrawtransaction", txid, true), &v)
	if v.BlockHash == "" || r.confs(txid) < 1 {
		r.t.Fatalf("%s is in no block of the active chain", txid)
	}
	return v.BlockHash
}

// deprioritise lowers txid's fee by one coin in the node's block template,
// so that blocks mined while it waits leave it out. On Dogecoin only a node
// with no priority area leaves it out.
func (r *regtest) deprioritise(txid string) {
	r.t.Helper()
	r.call("prioritisetransaction", txid, 0, -100_000_000)
}

// paid returns the value of the output txid:0 when it pays to script and is
// unspent (the mempool counted), else -1.
func (r *regtest) paid(txid string, script []byte) int64 {
	r.t.Helper()
	var out *struct {
		Value        json.Number `json:"value"`
		ScriptPubKey struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	}
	r.unmarshal(r.call("gettxout", txid, 0, true), &out)
	if out == nil || out.ScriptPubKey.Hex != hex.EncodeToString(script) {
		return -1
	}
	return units(r.t, out.Value)
}

// mineWith mines one block that holds tx and nothing from the mempool.
// generateblock checks the block against consensus only, so it takes a
// transaction relay refuses. Dogecoin Core 1.14.9 has no generateblock.
func (r *regtest) mineWith(tx *otherchain.Tx) error {
	r.t.Helper()
	raw, err := tx.Bytes()
	if err != nil {
		r.t.Fatal(err)
	}
	var addr string
	r.unmarshal(r.call("getnewaddress"), &addr)
	_, err = r.rpc.Call(context.Background(), "generateblock", addr, []string{hex.EncodeToString(raw)})
	return err
}

// units reads a coin amount with up to eight places into base units.
func units(t *testing.T, n json.Number) int64 {
	t.Helper()
	whole, frac, _ := strings.Cut(n.String(), ".")
	if len(frac) > 8 {
		t.Fatalf("amount %s has more than eight places", n)
	}
	v, err := strconv.ParseInt(whole+frac+strings.Repeat("0", 8-len(frac)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// lossy is a node whose answer to one method is lost. With forward set the
// node receives the call and only the answer is lost; without it the call
// never reaches the node.
type lossy struct {
	otherchain.Node
	method  string
	forward bool
}

func (l *lossy) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if method != l.method {
		return l.Node.Call(ctx, method, params...)
	}
	if l.forward {
		_, _ = l.Node.Call(ctx, method, params...)
	}
	return nil, errors.New("read tcp 127.0.0.1: connection reset by peer (the answer was lost)")
}

// nodeRefused requires err to be a refusal by the node whose text holds one
// of want, and returns the text.
func nodeRefused(t *testing.T, err error, what string, want ...string) string {
	t.Helper()
	var e *rpc.Error
	if !errors.As(err, &e) {
		t.Fatalf("%s: want a refusal by the node; got %v", what, err)
	}
	t.Logf("%s: the node refused: %s", what, e.Message)
	for _, w := range want {
		if strings.Contains(e.Message, w) {
			return e.Message
		}
	}
	t.Fatalf("%s: the node refused with %q; want a text holding one of %q", what, e.Message, want)
	return ""
}

// lowFee is the node's text for a spend below its relay floor. Dogecoin Core
// 1.14.9 answers "insufficient priority" for a spend below its floor whose
// coin-age priority is too low as well, which every spend of the cases is.
func lowFee(chain otherchain.Chain) string {
	if chain == otherchain.Dogecoin {
		return "insufficient priority"
	}
	return "min relay fee not met"
}

// toolRefused requires err to be the package's own refusal, sent nowhere.
func toolRefused(t *testing.T, err error, id, what string) {
	t.Helper()
	var e *rpc.Error
	if err == nil || errors.As(err, &e) || id != "" {
		t.Fatalf("%s: want the package to refuse before the node; got %q, %v", what, id, err)
	}
	t.Logf("%s: the package refused: %v", what, err)
}

func newSecret() ([32]byte, [32]byte) {
	s := otherchain.NewSecret()
	return s, sha256.Sum256(s[:])
}

// spendRaw builds a one-input claim of lock by hand, signed by k: the
// scriptSig is prefix, the signature, the public key, branch and the
// contract, with prefix and branch as raw script bytes. It pays the lock's
// value less fee to to.
func spendRaw(t *testing.T, lock otherchain.Lock, k otherchain.Key, prefix, branch []byte, fee int64, to []byte) *otherchain.Tx {
	t.Helper()
	contract, err := lock.Contract.Script()
	if err != nil {
		t.Fatal(err)
	}
	tx := &otherchain.Tx{
		Version: 2,
		Inputs:  []otherchain.TxIn{{Prev: lock.OutPoint, Sequence: 0xfffffffe}},
		Outputs: []otherchain.TxOut{{Value: lock.Value - fee, Script: to}},
	}
	digest, err := otherchain.SignatureHash(tx, 0, contract)
	if err != nil {
		t.Fatal(err)
	}
	s := append([]byte{}, prefix...)
	s = append(s, push(k.Sign(digest))...)
	s = append(s, push(k.PublicKey())...)
	s = append(s, branch...)
	tx.Inputs[0].ScriptSig = append(s, push(contract)...)
	return tx
}

// ---- contracts ----

// fund funds a contract of amount on hash whose lock height is blocks above
// the tip.
func (c *caseRun) fund(r *regtest, hash [32]byte, amount, blocks int64) otherchain.Lock {
	r.t.Helper()
	l, err := otherchain.Participate(c.ctx, r.rpc, r.p, hash, c.claimKey.KeyHash(), c.refundKey.KeyHash(), amount, uint32(r.height()+blocks), farInitiator(), nil)
	if err != nil {
		r.t.Fatalf("fund: %v", err)
	}
	return l
}

// claimable funds a contract and mines it to the depth Audit asks, leaving
// room for a claim: the tip is then MinDepth + 20 blocks below the lock
// height, more than the MinDepth and inclusion floor Redeem keeps.
func (c *caseRun) claimable(r *regtest) ([32]byte, otherchain.Lock) {
	r.t.Helper()
	s, hash := newSecret()
	l := c.fund(r, hash, caseAmount, 2*c.depth+20)
	r.mine(c.depth)
	return s, c.audited(r, l)
}

func (c *caseRun) audited(r *regtest, l otherchain.Lock) otherchain.Lock {
	r.t.Helper()
	a, err := otherchain.Audit(c.ctx, r.rpc, r.p, l.Contract, l.Value, l.OutPoint, 1)
	if err != nil {
		r.t.Fatalf("Audit: %v", err)
	}
	return a
}

// refundable funds a contract of amount whose lock height is MinDepth + 1
// blocks above the tip, the nearest Participate takes, and mines to the lock
// height, so the refund is valid in the next block.
func (c *caseRun) refundable(r *regtest, amount int64) otherchain.Lock {
	r.t.Helper()
	_, hash := newSecret()
	l := c.fund(r, hash, amount, c.depth+1)
	r.mineTo(int64(l.Contract.LockTime))
	return l
}

// ---- the cases ----

// noEstimate runs first, while the node has seen no spend: a regtest node
// then has no fee estimate, and Redeem and Refund at a rate of zero refuse
// with ErrEstimate and send nothing. The other cases pass a rate.
func (c *caseRun) noEstimate(t *testing.T) {
	r := c.r.on(t)
	s, l := c.claimable(r)
	cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, l, s, c.claimKey, payTo(t, c.claimKey), 0, inclusion(c.chain), nil)
	if !errors.Is(err, otherchain.ErrEstimate) || cid != "" {
		t.Fatalf("Redeem at rate zero: %q, %v", cid, err)
	}
	l = c.refundable(r, caseAmount)
	rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), 0, nil)
	if !errors.Is(err, otherchain.ErrEstimate) || rid != "" {
		t.Fatalf("Refund at rate zero: %q, %v", rid, err)
	}
	if ids := r.mempool(); len(ids) != 0 {
		t.Fatalf("the mempool holds %v", ids)
	}
}

// raise holds a claim out of blocks, as a producer does when the claim's
// fee is too low for it, and raises it. On Bitcoin it is held
// to the lock height, where the SDK's own Refund refuses while the claim
// waits and Bitcoin Core 32.1 would take a refund in its place; Raise signs
// it again, the new claim takes its place, a second raise replaces that, and
// the next block holds it. On Litecoin and Dogecoin, whose nodes replace no
// claim, Raise sends a child, a second Raise spends the child, and one block
// holds the three.
func (c *caseRun) raise(t *testing.T) {
	r := c.r.on(t)
	if c.np != nil {
		r = c.np.on(t) // Dogecoin's priority area would mine the waiting claim
	}
	s, l := c.claimable(r)
	id, err := otherchain.Redeem(c.ctx, r.rpc, r.p, l, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if c.chain == otherchain.Bitcoin {
		r.deprioritise(id)
	} else {
		// By its own fee only: the package of the claim and a child is
		// then the child's fee over both sizes, which a producer takes.
		r.call("prioritisetransaction", id, 0, -(l.Value - r.paid(id, payTo(t, c.claimKey))))
	}
	r.mine(3)
	if !r.inMempool(id) {
		t.Fatal("the deprioritised claim was mined")
	}

	if c.chain == otherchain.Bitcoin {
		r.mineTo(int64(l.Contract.LockTime))
		if !r.inMempool(id) {
			t.Fatal("the deprioritised claim was mined before the lock height")
		}
		_, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), 20*c.rate, nil)
		if !errors.Is(err, otherchain.ErrClaimWaiting) || !r.inMempool(id) {
			t.Fatalf("Refund at the lock height over a waiting claim: %v; want ErrClaimWaiting and the claim still waiting", err)
		}
		raised, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, id, c.claimKey, 10*c.rate, nil)
		if err != nil {
			t.Fatalf("Raise: %v", err)
		}
		if r.inMempool(id) || !r.inMempool(raised) {
			t.Fatal("the new claim did not take the waiting claim's place")
		}
		again, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, raised, c.claimKey, 20*c.rate, nil)
		if err != nil || r.inMempool(raised) || !r.inMempool(again) {
			t.Fatalf("the second Raise: %v", err)
		}
		r.mine(1)
		if r.confs(again) != 1 {
			t.Fatal("the raised claim is not in the next block")
		}
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, again, l); err != nil || got != s {
			t.Fatalf("the secret from the raised claim: %x, %v", got, err)
		}
		if _, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), 20*c.rate, nil); !errors.Is(err, otherchain.ErrSpent) {
			t.Fatalf("Refund after the claim is mined: %v, want ErrSpent", err)
		}
		return
	}

	child, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, id, c.claimKey, 10*c.rate, nil)
	if err != nil {
		t.Fatalf("Raise: %v", err)
	}
	if !r.inMempool(id) || !r.inMempool(child) {
		t.Fatal("the node did not take the child beside the claim")
	}
	if _, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, id, c.claimKey, 20*c.rate, nil); !errors.Is(err, otherchain.ErrDescendants) {
		t.Fatalf("Raise naming the claim below which the child waits: %v, want ErrDescendants", err)
	}
	second, err := otherchain.Raise(c.ctx, r.rpc, r.p, l, child, c.claimKey, 20*c.rate, nil)
	if err != nil {
		t.Fatalf("the second Raise: %v", err)
	}
	r.mine(1)
	for _, tx := range []string{id, child, second} {
		if r.confs(tx) != 1 {
			t.Fatalf("%s is not in the next block", tx)
		}
	}
}

// whileInvalidated is the refusal of a node whose tip invalidateblock has
// taken below its best header. Dogecoin Core 1.14.9 keeps the invalidated
// branch's tip as its best header, so until the active chain reaches that
// height the package finds the node behind its headers. Bitcoin Core 32.1
// and Litecoin Core 0.21.5.8 drop it, and the package answers other.
func (c *caseRun) whileInvalidated(other error) error {
	if c.chain == otherchain.Dogecoin {
		return otherchain.ErrNodeSyncing
	}
	return other
}

// reorganisations: the funding, the claim and the refund each lose their
// block to invalidateblock.
func (c *caseRun) reorganisations(t *testing.T) {
	// Bitcoin Core and Litecoin Core put back in the mempool the
	// transactions of the first 10 blocks an invalidateblock disconnects,
	// and no deeper. The funding is MinDepth deep: 6 blocks on Bitcoin, back
	// in the mempool; 12 on Litecoin, gone from the node.
	t.Run("the funding's block is invalidated and reconsidered", func(t *testing.T) {
		r := c.r.on(t)
		s, lock := c.claimable(r)
		fb := r.blockOf(lock.OutPoint.TxID)
		r.call("invalidateblock", fb)
		want := c.whileInvalidated(map[otherchain.Chain]error{otherchain.Bitcoin: otherchain.ErrShallow, otherchain.Litecoin: otherchain.ErrSpent}[c.chain])
		if _, err := otherchain.Audit(c.ctx, r.rpc, r.p, lock.Contract, caseAmount, lock.OutPoint, 1); !errors.Is(err, want) {
			t.Fatalf("Audit with the funding's block invalidated: got %v, want %v", err, want)
		}
		cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if !errors.Is(err, want) || cid != "" {
			t.Fatalf("Redeem on the Lock audited before the funding's block was invalidated: %q, %v; want %v", cid, err, want)
		}
		r.call("reconsiderblock", fb)
		c.audited(r, lock)
		cid, err = otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err != nil {
			t.Fatalf("Redeem after reconsiderblock: %v", err)
		}
		r.mine(1)
		if r.confs(cid) != 1 {
			t.Fatalf("the claim has %d confirmations", r.confs(cid))
		}
	})

	t.Run("the claim's block is invalidated and the claim is mined on a second branch", func(t *testing.T) {
		r := c.r.on(t)
		s, lock := c.claimable(r)
		cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err != nil {
			t.Fatalf("Redeem: %v", err)
		}
		r.mine(1)
		first := r.blockOf(cid)
		read := func(where string, want error) {
			t.Helper()
			got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, cid, lock)
			if want != nil {
				if !errors.Is(err, want) {
					t.Errorf("the secret %s: got %x, %v; want %v", where, got, err, want)
				}
				return
			}
			if err != nil || got != s {
				t.Errorf("the secret %s: %x, %v", where, got, err)
			}
		}
		read("on the first branch", nil)
		r.call("invalidateblock", first)
		if !r.inMempool(cid) {
			t.Fatal("the claim did not return to the mempool")
		}
		read("from the mempool with the claim's block invalidated", c.whileInvalidated(nil))
		r.mine(1)
		if second := r.blockOf(cid); second == first {
			t.Fatalf("the claim is in the invalidated block %s again", first)
		}
		read("on the second branch", nil)
	})

	// The claim is mined, its block alone is invalidated, and a branch
	// without it reaches the lock height while the claim waits in the
	// mempool. The claim does not signal replacement (BIP 125). Bitcoin Core
	// 32.1 replaces it all the same, so the SDK's Refund refuses there and a
	// refund built by hand replaces it; Dogecoin Core 1.14.9 replaces only a
	// transaction that signals; Litecoin Core 0.21.5.8 replaces nothing
	// (DEFAULT_ENABLE_REPLACEMENT false, src/validation.h:80).
	t.Run("a branch past the lock height without the claim", func(t *testing.T) {
		r := c.r.on(t)
		if c.np != nil {
			r = c.np.on(t) // Dogecoin's priority area would mine the waiting claim
		}
		s, hash := newSecret()
		l := c.fund(r, hash, caseAmount, 2*c.depth+1+inclusion(c.chain))
		tOC := int64(l.Contract.LockTime)
		r.mine(c.depth)
		lock := c.audited(r, l)
		cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err != nil {
			t.Fatalf("Redeem %d blocks before the lock height: %v", tOC-r.height(), err)
		}
		r.mine(1)
		cb := r.blockOf(cid)
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, cid, lock); err != nil || got != s {
			t.Fatalf("the secret on the first branch: %x, %v", got, err)
		}

		r.call("invalidateblock", cb)
		if !r.inMempool(cid) {
			t.Fatal("the claim did not return to the mempool")
		}
		r.deprioritise(cid)
		r.mineTo(tOC)
		if r.confs(cid) != 0 || !r.inMempool(cid) {
			t.Fatalf("at the lock height on the second branch the claim has %d confirmations; want it waiting in the mempool", r.confs(cid))
		}
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, lock, c.refundKey, payTo(t, c.refundKey), 4*c.rate, nil)
		if c.chain == otherchain.Bitcoin {
			// The SDK's Refund refuses over the waiting claim; a refund
			// built by hand shows the node's own rule.
			if !errors.Is(err, otherchain.ErrClaimWaiting) || !r.inMempool(cid) {
				t.Fatalf("Refund on the second branch while the claim waits: %q, %v; want ErrClaimWaiting and the claim waiting", rid, err)
			}
			refund, err := otherchain.BuildRefund(r.p, lock, c.refundKey, payTo(t, c.refundKey), 4*c.rate)
			if err != nil {
				t.Fatal(err)
			}
			if rid, err = refund.ID(); err != nil {
				t.Fatal(err)
			}
			if err := r.send(refund); err != nil || r.inMempool(cid) || !r.inMempool(rid) {
				t.Fatalf("the refund built by hand on the second branch: %v; the claim still waits: %v", err, r.inMempool(cid))
			}
			r.mine(1)
			if r.confs(rid) != 1 || r.confs(cid) > 0 || r.paid(rid, payTo(t, c.refundKey)) <= 0 {
				t.Fatalf("on the second branch the refund has %d confirmations and the claim %d", r.confs(rid), r.confs(cid))
			}
			return
		}
		nodeRefused(t, err, "the refund on the second branch while the claim waits", "txn-mempool-conflict")
		if rid == "" || r.confs(rid) != -1 {
			t.Fatalf("want the refused refund's identifier, unknown to the node: %q", rid)
		}
		r.call("prioritisetransaction", cid, 0, 100_000_000) // undo deprioritise
		r.mine(1)
		if r.confs(cid) != 1 {
			t.Fatal("the waiting claim is not mined once it is no longer held back")
		}
	})

	t.Run("the refund's block is invalidated", func(t *testing.T) {
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		tOC := int64(l.Contract.LockTime)
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), c.rate, nil)
		if err != nil {
			t.Fatalf("Refund at the lock height: %v", err)
		}
		r.mine(1)
		rb := r.blockOf(rid)
		var tb string
		r.unmarshal(r.call("getblockhash", tOC), &tb)
		r.call("invalidateblock", rb)
		if !r.inMempool(rid) {
			t.Fatal("with its block invalidated the refund is not in the mempool at the lock height")
		}
		r.call("invalidateblock", tb)
		if r.inMempool(rid) {
			t.Fatal("with the tip below the lock height the refund is still in the mempool")
		}
		if _, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), c.rate, nil); !errors.Is(err, c.whileInvalidated(otherchain.ErrLocked)) {
			t.Fatalf("Refund with the tip below the lock height: got %v, want %v", err, c.whileInvalidated(otherchain.ErrLocked))
		}
		r.mine(1)
		if c.chain == otherchain.Dogecoin {
			r.mine(1) // to the height of the invalidated branch's tip, its best header
		}
		rid2, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, payTo(t, c.refundKey), c.rate, nil)
		if err != nil || rid2 != rid {
			t.Fatalf("Refund at the lock height on the new branch: %q (first %q), %v", rid2, rid, err)
		}
		r.mine(1)
		if r.confs(rid2) != 1 {
			t.Fatal("the refund is not mined on the new branch")
		}
	})
}

// feeFloor: a spend whose fee is too low is the package's refusal or the
// node's, never a broadcast that sits.
func (c *caseRun) feeFloor(t *testing.T) {
	var floor int64
	to := payTo(t, c.refundKey)

	t.Run("the package's own refusals", func(t *testing.T) {
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		nid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, -1, nil)
		toolRefused(t, err, nid, "Refund at rate -1")
		// A lock whose value is the chain's floor and twice the case rate's
		// fee: ten times the rate leaves less than the floor.
		built, err := otherchain.BuildRefund(r.p, l, c.refundKey, to, c.rate)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := built.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		fee := int64(len(raw)+1) * c.rate / 1000
		small := c.refundable(r, map[otherchain.Chain]int64{otherchain.Bitcoin: 546, otherchain.Litecoin: 5_460, otherchain.Dogecoin: 1_000_000}[c.chain]+2*fee)
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, small, c.refundKey, to, 10*c.rate, nil)
		toolRefused(t, err, rid, fmt.Sprintf("a refund of a %d-unit lock at %d per 1,000 bytes", small.Value, 10*c.rate))
		if rid, err = otherchain.Refund(c.ctx, r.rpc, r.p, small, c.refundKey, to, c.rate, nil); err != nil {
			t.Fatalf("the same refund at %d: %v", c.rate, err)
		}
		r.mine(1)
		if r.confs(rid) != 1 {
			t.Fatal("the small refund is not mined")
		}
	})

	t.Run("the node's floor", func(t *testing.T) {
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		var id string
		for _, rate := range []int64{1, 10, 50, 90, 95, 96, 97, 98, 99, 100, 200, 500, 1000, 2000, 5000, 10_000, 20_000, 50_000, 100_000, 1_000_000} {
			rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, rate, nil)
			if err == nil {
				floor, id = rate, rid
				break
			}
			nodeRefused(t, err, fmt.Sprintf("Refund at %d per 1,000 bytes", rate), lowFee(c.chain))
			if rid == "" || r.confs(rid) != -1 {
				t.Fatalf("the refused refund %q is known to the node, or came with no identifier", rid)
			}
		}
		if floor == 0 || !r.inMempool(id) {
			t.Fatal("no rate was taken")
		}
		r.mine(1)
		if r.confs(id) != 1 {
			t.Fatalf("the refund taken at %d is not in the next block", floor)
		}
		// The node's relay fee is 100 base units per 1,000 bytes on Bitcoin
		// Core 32.1, 1,000 on Litecoin Core 0.21.5.8 and 100,000 on Dogecoin
		// Core 1.14.9. The package measures a spend with a 73-byte signature
		// and rounds the fee up, so on Bitcoin 97 is the first rate of the
		// list whose fee meets the node's; on the other two the first rate
		// taken is the relay fee itself.
		var info struct {
			RelayFee json.Number `json:"relayfee"`
		}
		r.unmarshal(r.call("getnetworkinfo"), &info)
		want := map[otherchain.Chain]struct{ relay, floor int64 }{
			otherchain.Bitcoin:  {100, 97},
			otherchain.Litecoin: {1000, 1000},
			otherchain.Dogecoin: {100_000, 100_000},
		}[c.chain]
		if relay := units(t, info.RelayFee); relay != want.relay || floor != want.floor {
			t.Fatalf("on %s the relay fee is %d and the first rate taken %d per 1,000 bytes; want %d and %d", c.chain, relay, floor, want.relay, want.floor)
		}
	})

	// Dogecoin Core caps a raw transaction's fee at 100 DOGE
	// (DEFAULT_TRANSACTION_MAXFEE, src/validation.h:62 at v1.14.9), not by
	// rate; the other two cap the rate at 0.1 coin per 1,000 bytes.
	t.Run("a rate above the node's ceiling", func(t *testing.T) {
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, 50_000_000, nil)
		if c.chain == otherchain.Dogecoin {
			if err != nil {
				t.Fatalf("a refund at 50,000,000 per 1,000 bytes: %v", err)
			}
			r.mine(1)
			if r.confs(rid) != 1 {
				t.Fatal("the refund is not mined")
			}
			return
		}
		nodeRefused(t, err, "Refund at 50,000,000 per 1,000 bytes", "Fee exceeds maximum")
		if rid == "" || r.inMempool(rid) {
			t.Fatalf("the refused refund %q is in the mempool or came with no identifier", rid)
		}
	})

	// The refund signals replacement (BIP 125). Litecoin Core 0.21.5.8
	// replaces nothing (DEFAULT_ENABLE_REPLACEMENT false, src/validation.h:80),
	// so there the first refund stays and is mined.
	t.Run("a second Refund at a higher rate", func(t *testing.T) {
		floor := floor
		if floor == 0 { // the node's floor did not run before this case
			floor = c.rate
		}
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		r1, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, floor, nil)
		if err != nil {
			t.Fatalf("Refund at the floor: %v", err)
		}
		if again, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, floor, nil); err != nil || again != r1 {
			t.Fatalf("Refund again at the same rate: %q (first %q), %v", again, r1, err)
		}
		r2, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, 20*floor, nil)
		if c.chain == otherchain.Litecoin {
			nodeRefused(t, err, "Refund at twenty times the rate", "txn-mempool-conflict")
			if r2 == "" || !r.inMempool(r1) {
				t.Fatalf("want the refused second refund's identifier and the first waiting: %q", r2)
			}
			r.mine(1)
			if r.confs(r1) != 1 {
				t.Fatal("the first refund is not mined")
			}
			return
		}
		if err != nil {
			t.Fatalf("Refund at twenty times the rate: %v", err)
		}
		if r.inMempool(r1) || !r.inMempool(r2) {
			t.Fatalf("the mempool does not hold the second refund alone: %v", r.mempool())
		}
		r.mine(1)
		if r.confs(r2) != 1 {
			t.Fatal("the second refund is not mined")
		}
	})

	t.Run("a claim below the node's floor", func(t *testing.T) {
		r := c.r.on(t)
		s, lock := c.claimable(r)
		cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), 1, inclusion(c.chain), nil)
		nodeRefused(t, err, "Redeem at 1 per 1,000 bytes", lowFee(c.chain))
		if cid == "" || r.confs(cid) != -1 {
			t.Fatalf("the refused claim %q is known to the node, or came with no identifier", cid)
		}
		if cid, err = otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil); err != nil {
			t.Fatalf("Redeem at %d: %v", c.rate, err)
		}
		r.mine(1)
		if r.confs(cid) != 1 {
			t.Fatal("the claim is not mined")
		}
	})
}

// audit: a counterparty who locks something other than the agreed contract.
func (c *caseRun) audit(t *testing.T) {
	r := c.r.on(t)
	_, hash := newSecret()
	agreed := otherchain.Contract{SecretHash: hash, ClaimKeyHash: c.claimKey.KeyHash(), RefundKeyHash: c.refundKey.KeyHash(),
		LockTime: uint32(r.height() + 400), LockUnit: otherchain.Height}
	third := key(t, 3)
	fund := func(k otherchain.Contract, amount int64) otherchain.OutPoint {
		l, err := otherchain.Participate(c.ctx, r.rpc, r.p, k.SecretHash, k.ClaimKeyHash, k.RefundKeyHash, amount, k.LockTime, farInitiator(), nil)
		if err != nil {
			t.Fatalf("fund: %v", err)
		}
		return l.OutPoint
	}
	audit := func(at otherchain.OutPoint) (otherchain.Lock, error) {
		return otherchain.Audit(c.ctx, r.rpc, r.p, agreed, caseAmount, at, 1)
	}
	type bad struct {
		name string
		at   otherchain.OutPoint
		want error
	}
	var bads []bad
	mutated := func(name string, f func(*otherchain.Contract)) {
		k := agreed
		f(&k)
		bads = append(bads, bad{name, fund(k, caseAmount), otherchain.ErrWrongScript})
	}
	mutated("another hash", func(k *otherchain.Contract) { k.SecretHash[0] ^= 1 })
	mutated("a lock height ten blocks earlier", func(k *otherchain.Contract) { k.LockTime -= 10 })
	mutated("a lock height one block later", func(k *otherchain.Contract) { k.LockTime++ })
	mutated("the two keys the other way round", func(k *otherchain.Contract) {
		k.ClaimKeyHash, k.RefundKeyHash = k.RefundKeyHash, k.ClaimKeyHash
	})
	mutated("another claim key", func(k *otherchain.Contract) { k.ClaimKeyHash = third.KeyHash() })
	mutated("another refund key", func(k *otherchain.Contract) { k.RefundKeyHash = third.KeyHash() })
	bads = append(bads, bad{"one base unit less than the amount", fund(agreed, caseAmount-1), otherchain.ErrAmount})
	good := fund(agreed, caseAmount)
	more := fund(agreed, caseAmount+12_345)
	bads = append(bads, bad{"the other output of the agreed funding", otherchain.OutPoint{TxID: good.TxID, Index: good.Index ^ 1}, otherchain.ErrWrongScript})
	if c.chain != otherchain.Dogecoin {
		addr, err := agreed.Address(r.p, otherchain.P2WSH)
		if err != nil {
			t.Fatal(err)
		}
		script, err := agreed.OutputScript(r.p, otherchain.P2WSH)
		if err != nil {
			t.Fatal(err)
		}
		var txid string
		r.unmarshal(r.call("sendtoaddress", addr, 1), &txid)
		var tx struct {
			Vout []struct {
				N            uint32 `json:"n"`
				ScriptPubKey struct {
					Hex string `json:"hex"`
				} `json:"scriptPubKey"`
			} `json:"vout"`
		}
		r.unmarshal(r.call("getrawtransaction", txid, true), &tx)
		found := false
		for _, o := range tx.Vout {
			if o.ScriptPubKey.Hex == hex.EncodeToString(script) {
				bads = append(bads, bad{"the witness form of the agreed contract", otherchain.OutPoint{TxID: txid, Index: o.N}, otherchain.ErrWrongScript})
				found = true
			}
		}
		if !found {
			t.Fatal("the witness-form funding has no output to the contract")
		}
	}

	if _, err := audit(good); !errors.Is(err, otherchain.ErrShallow) {
		t.Fatalf("the agreed funding in the mempool: %v", err)
	}

	// A coinbase output that pays the agreed contract; its block also
	// confirms every funding above.
	addr, err := agreed.Address(r.p, otherchain.P2SH)
	if err != nil {
		t.Fatal(err)
	}
	var hashes []string
	r.unmarshal(r.call("generatetoaddress", 1, addr), &hashes)
	var blk struct {
		Tx []string `json:"tx"`
	}
	r.unmarshal(r.call("getblock", hashes[0]), &blk)
	coinbase := otherchain.OutPoint{TxID: blk.Tx[0], Index: 0}
	bads = append(bads, bad{"a coinbase output that pays the agreed contract", coinbase, otherchain.ErrCoinbase})

	r.mine(c.depth - 2)
	if _, err := audit(good); !errors.Is(err, otherchain.ErrShallow) {
		t.Fatalf("the agreed funding one confirmation below the depth: %v", err)
	}
	r.mine(1)
	for _, b := range bads {
		if _, err := audit(b.at); !errors.Is(err, b.want) {
			t.Errorf("%s: got %v, want %v", b.name, err, b.want)
		}
	}
	if _, err := audit(otherchain.OutPoint{TxID: strings.Repeat("ab", 32), Index: 0}); !errors.Is(err, otherchain.ErrSpent) {
		t.Errorf("an outpoint that does not exist: %v", err)
	}
	if l, err := audit(good); err != nil || l.Value != caseAmount {
		t.Fatalf("the agreed funding at the depth: %v, value %d", err, l.Value)
	}
	if l, err := audit(more); err != nil || l.Value != caseAmount+12_345 {
		t.Fatalf("a funding above the amount: %v, value %d", err, l.Value)
	}
	r.mine(110)
	if _, err := audit(coinbase); !errors.Is(err, otherchain.ErrCoinbase) {
		t.Fatalf("the coinbase output 110 blocks later: %v", err)
	}
}

// payee: the script a spend pays. "package" is the package's refusal before
// the node is asked, "node" the node's refusal, "taken" a refund the node
// takes and mines. Bitcoin Core 32.1 refuses a raw transaction that sends
// value to an unspendable script (maxburnamount); Litecoin Core 0.21.5.8 and
// Dogecoin Core 1.14.9 have no such check and take a data output with value.
func (c *caseRun) payee(t *testing.T) {
	r := c.r.on(t)
	kh := c.refundKey.KeyHash()
	all := func(s string) map[otherchain.Chain]string {
		return map[otherchain.Chain]string{otherchain.Bitcoin: s, otherchain.Litecoin: s, otherchain.Dogecoin: s}
	}
	variants := []struct {
		name string
		to   []byte
		want map[otherchain.Chain]string
	}{
		{"a bare OP_1", []byte{0x51}, all("node")},
		{"one undefined opcode", []byte{0xff}, all("node")},
		{"a data output (OP_RETURN and four bytes)", []byte{0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef},
			map[otherchain.Chain]string{otherchain.Bitcoin: "node", otherchain.Litecoin: "taken", otherchain.Dogecoin: "taken"}},
		{"a witness program of version 2 and two bytes", []byte{0x52, 0x02, 0xaa, 0xbb}, all("package")},
		{"a witness program of version 0 and the key hash", append([]byte{0x00, 0x14}, kh[:]...),
			map[otherchain.Chain]string{otherchain.Bitcoin: "taken", otherchain.Litecoin: "taken", otherchain.Dogecoin: "package"}},
		{"a key-hash output", payTo(t, c.refundKey), all("taken")},
	}
	l := c.refundable(r, caseAmount)
	for _, v := range variants {
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, v.to, c.rate, nil)
		switch v.want[c.chain] {
		case "package":
			toolRefused(t, err, rid, v.name)
		case "node":
			nodeRefused(t, err, v.name, "scriptpubkey", "maxburnamount")
			if rid == "" || r.confs(rid) != -1 {
				t.Errorf("%s: the refused refund %q is known to the node, or came with no identifier", v.name, rid)
			}
		case "taken":
			if err != nil {
				t.Errorf("%s: %v", v.name, err)
				continue
			}
			r.mine(1)
			if r.confs(rid) != 1 {
				t.Errorf("%s: taken and not mined", v.name)
			}
			l = c.refundable(r, caseAmount)
		}
	}
}

// lostAnswer: the node takes a transaction and its answer never arrives.
func (c *caseRun) lostAnswer(t *testing.T) {
	t.Run("the funding, then the claim", func(t *testing.T) {
		r := c.r.on(t)
		lost := &lossy{Node: r.rpc, method: "sendrawtransaction", forward: true}
		s, hash := newSecret()
		lock, err := otherchain.Participate(c.ctx, lost, r.p, hash, c.claimKey.KeyHash(), c.refundKey.KeyHash(), caseAmount, uint32(r.height()+2*c.depth+20), farInitiator(), nil)
		if err == nil || lock.OutPoint.TxID == "" || !r.inMempool(lock.OutPoint.TxID) {
			t.Fatalf("Participate with the answer lost: %v, outpoint %q", err, lock.OutPoint.TxID)
		}
		if _, err := otherchain.Audit(c.ctx, r.rpc, r.p, lock.Contract, caseAmount, lock.OutPoint, 1); !errors.Is(err, otherchain.ErrShallow) {
			t.Fatalf("Audit of the returned outpoint before a block: %v", err)
		}
		r.mine(c.depth)
		audited := c.audited(r, lock)
		cid, err := otherchain.Redeem(c.ctx, lost, r.p, audited, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err == nil || cid == "" || !r.inMempool(cid) {
			t.Fatalf("Redeem with the answer lost: %q, %v", cid, err)
		}
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, cid, audited); err != nil || got != s {
			t.Fatalf("the secret from the claim: %x, %v", got, err)
		}
		r.mine(1)
		if r.confs(cid) != 1 {
			t.Fatal("the claim is not mined")
		}
	})

	t.Run("the refund", func(t *testing.T) {
		r := c.r.on(t)
		lost := &lossy{Node: r.rpc, method: "sendrawtransaction", forward: true}
		l := c.refundable(r, caseAmount)
		rid, err := otherchain.Refund(c.ctx, lost, r.p, l, c.refundKey, payTo(t, c.refundKey), c.rate, nil)
		if err == nil || rid == "" || !r.inMempool(rid) {
			t.Fatalf("Refund with the answer lost: %q, %v", rid, err)
		}
		r.mine(1)
		if r.confs(rid) != 1 {
			t.Fatal("the refund is not mined")
		}
	})

	t.Run("a call that never reached the node", func(t *testing.T) {
		r := c.r.on(t)
		dead := &lossy{Node: r.rpc, method: "sendrawtransaction"}
		s, lock := c.claimable(r)
		cid, err := otherchain.Redeem(c.ctx, dead, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err == nil || cid == "" || r.confs(cid) != -1 {
			t.Fatalf("Redeem that never reached the node: %q, %v", cid, err)
		}
		cid2, err := otherchain.Redeem(c.ctx, r.rpc, r.p, lock, s, c.claimKey, payTo(t, c.claimKey), c.rate, inclusion(c.chain), nil)
		if err != nil || cid2 != cid || !r.inMempool(cid) {
			t.Fatalf("Redeem again: %q (first %q), %v", cid2, cid, err)
		}
		r.mine(1)
	})
}

// claimShapes: ExtractSecret over claims the chain takes and the package
// does not build. A shape relay refuses is mined with generateblock; Dogecoin
// Core 1.14.9 has none, so there such a shape is only shown refused.
func (c *caseRun) claimShapes(t *testing.T) {
	to := payTo(t, c.claimKey)
	const fee = 1_000_000 // about 3,000,000 per 1,000 bytes: above every chain's floor, below every ceiling
	newLock := func(r *regtest) ([32]byte, otherchain.Lock) {
		s, hash := newSecret()
		l := c.fund(r, hash, caseAmount, 900)
		r.mine(1)
		return s, l
	}
	own := func(s []byte) []byte { return append(push(s), 0x51) }
	shapes := []struct {
		name   string
		prefix func(s []byte) []byte
		branch func(s []byte) []byte
	}{
		{"the package's own form, <secret> OP_1", nil, own},
		{"OP_2 where the package writes OP_1", nil, func(s []byte) []byte { return append(push(s), 0x52) }},
		{"OP_16 where the package writes OP_1", nil, func(s []byte) []byte { return append(push(s), 0x60) }},
		{"the selector as a one-byte push of 0x01", nil, func(s []byte) []byte { return append(push(s), 0x01, 0x01) }},
		{"the secret pushed with OP_PUSHDATA1", nil, func(s []byte) []byte { return append(append([]byte{0x4c, 0x20}, s...), 0x51) }},
		{"the secret pushed with OP_PUSHDATA2", nil, func(s []byte) []byte { return append(append([]byte{0x4d, 0x20, 0x00}, s...), 0x51) }},
		{"the secret pushed with OP_PUSHDATA4", nil, func(s []byte) []byte { return append(append([]byte{0x4e, 0x20, 0x00, 0x00, 0x00}, s...), 0x51) }},
		{"32 bytes that are not the secret below the signature", func([]byte) []byte { return push(secretOf(0x77, 32)) }, own},
		{"the secret a second time below the signature", func(s []byte) []byte { return push(s) }, own},
		{"OP_0 and OP_1NEGATE below the signature", func([]byte) []byte { return []byte{0x00, 0x4f} }, own},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			r := c.r.on(t)
			s, l := newLock(r)
			var prefix []byte
			if sh.prefix != nil {
				prefix = sh.prefix(s[:])
			}
			tx := spendRaw(t, l, c.claimKey, prefix, sh.branch(s[:]), fee, to)
			id, err := tx.ID()
			if err != nil {
				t.Fatal(err)
			}
			if err := r.send(tx); err != nil {
				nodeRefused(t, err, "sent to the node", "script-verify-flag")
				if c.chain == otherchain.Dogecoin {
					t.Logf("relay refuses this shape and Dogecoin Core 1.14.9 has no generateblock to mine it")
					return
				}
				if err := r.mineWith(tx); err != nil {
					t.Fatalf("a block refuses it too: %v", err)
				}
			} else {
				r.mine(1)
			}
			if r.confs(id) != 1 {
				t.Fatalf("the claim %s is not in a block", id)
			}
			if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, id, l); err != nil || got != s {
				t.Fatalf("the chain took this claim and ExtractSecret gave %x, %v", got, err)
			}
		})
	}

	t.Run("the contract's input second, after a wallet input", func(t *testing.T) {
		r := c.r.on(t)
		s, l := newLock(r)
		var unspent []struct {
			TxID   string      `json:"txid"`
			Vout   uint32      `json:"vout"`
			Amount json.Number `json:"amount"`
		}
		r.unmarshal(r.call("listunspent"), &unspent)
		if len(unspent) == 0 {
			t.Fatal("the wallet has no coin")
		}
		u := unspent[0]
		contract, err := l.Contract.Script()
		if err != nil {
			t.Fatal(err)
		}
		tx := &otherchain.Tx{
			Version: 2,
			Inputs: []otherchain.TxIn{
				{Prev: otherchain.OutPoint{TxID: u.TxID, Index: u.Vout}, Sequence: 0xfffffffe},
				{Prev: l.OutPoint, Sequence: 0xfffffffe},
			},
			Outputs: []otherchain.TxOut{{Value: units(t, u.Amount) + l.Value - fee, Script: to}},
		}
		digest, err := otherchain.SignatureHash(tx, 1, contract)
		if err != nil {
			t.Fatal(err)
		}
		sc := append(push(c.claimKey.Sign(digest)), push(c.claimKey.PublicKey())...)
		sc = append(append(sc, push(s[:])...), 0x51)
		tx.Inputs[1].ScriptSig = append(sc, push(contract)...)
		raw, err := tx.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		sign := "signrawtransactionwithwallet"
		if c.chain == otherchain.Dogecoin {
			sign = "signrawtransaction"
		}
		var signed struct {
			Hex      string `json:"hex"`
			Complete bool   `json:"complete"`
		}
		r.unmarshal(r.call(sign, hex.EncodeToString(raw)), &signed)
		if !signed.Complete {
			t.Fatal("the wallet did not complete the transaction")
		}
		var id string
		r.unmarshal(r.call("sendrawtransaction", signed.Hex), &id)
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, id, l); err != nil || got != s {
			t.Fatalf("in the mempool: %x, %v", got, err)
		}
		r.mine(1)
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, id, l); err != nil || got != s {
			t.Fatalf("in a block: %x, %v", got, err)
		}
		t.Logf("witness serialisation: %v", len(signed.Hex) > 12 && signed.Hex[8:12] == "0001")
	})

	t.Run("a refund, a claim of another lock, an identifier in capitals", func(t *testing.T) {
		r := c.r.on(t)
		refunded := c.refundable(r, caseAmount)
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, refunded, c.refundKey, payTo(t, c.refundKey), c.rate, nil)
		if err != nil {
			t.Fatalf("Refund: %v", err)
		}
		if _, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, rid, refunded); !errors.Is(err, otherchain.ErrNoSecret) {
			t.Fatalf("ExtractSecret over a refund: %v", err)
		}
		s, l := c.claimable(r)
		cid, err := otherchain.Redeem(c.ctx, r.rpc, r.p, l, s, c.claimKey, to, c.rate, inclusion(c.chain), nil)
		if err != nil {
			t.Fatalf("Redeem: %v", err)
		}
		if _, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, cid, refunded); !errors.Is(err, otherchain.ErrNoSecret) {
			t.Fatalf("ExtractSecret over a claim of another lock: %v", err)
		}
		upper := l
		upper.OutPoint.TxID = strings.ToUpper(l.OutPoint.TxID)
		if got, err := otherchain.ExtractSecret(c.ctx, r.rpc, r.p, cid, upper); err != nil || got != s {
			t.Fatalf("with the outpoint's identifier in capitals: %x, %v", got, err)
		}
		_, err = otherchain.ExtractSecret(c.ctx, r.rpc, r.p, strings.Repeat("cd", 32), l)
		nodeRefused(t, err, "ExtractSecret over an identifier the node does not know", "No such mempool or blockchain transaction")
		r.mine(1)
	})
}

// dogecoinFeeGap: Dogecoin Core 1.14.9 relays a spend from 100,000 base
// units per 1,000 bytes (DEFAULT_MIN_RELAY_TX_FEE, src/validation.h:59) and
// its block producer takes one by fee from 1,000,000 (DEFAULT_BLOCK_MIN_TX_FEE,
// src/policy/policy.h:32, read at src/miner.cpp:494). Below that a spend
// enters a block only through the priority area (src/miner.cpp:555-634),
// which takes the spend of highest coin-age priority first, whatever its
// fee. A refund at 500,000 per 1,000 bytes, on a node on its defaults and on
// one with no priority area.
func (c *caseRun) dogecoinFeeGap(t *testing.T) {
	const between = 500_000
	to := payTo(t, c.refundKey)

	t.Run("a node on its defaults", func(t *testing.T) {
		r := c.r.on(t)
		l := c.refundable(r, caseAmount)
		if m := r.mempool(); len(m) != 0 {
			t.Fatalf("the mempool is not empty: %v", m)
		}
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, between, nil)
		if err != nil || !r.inMempool(rid) {
			t.Fatalf("Refund at %d per 1,000 bytes: %q, %v", between, rid, err)
		}
		r.mine(1)
		if r.confs(rid) != 1 {
			t.Fatalf("alone in the mempool, the refund at %d is not in the next block (%d confirmations)", between, r.confs(rid))
		}
	})

	t.Run("a node with no priority area", func(t *testing.T) {
		r := c.np.on(t)
		l := c.refundable(r, caseAmount)
		rid, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, between, nil)
		if err != nil || !r.inMempool(rid) {
			t.Fatalf("Refund at %d per 1,000 bytes: %q, %v", between, rid, err)
		}
		r.mine(6)
		if r.confs(rid) != 0 || !r.inMempool(rid) {
			t.Fatalf("after six blocks the refund at %d has %d confirmations; want it waiting in the mempool", between, r.confs(rid))
		}
		rid2, err := otherchain.Refund(c.ctx, r.rpc, r.p, l, c.refundKey, to, rateOf(otherchain.Dogecoin), nil)
		if err != nil || r.inMempool(rid) || !r.inMempool(rid2) {
			t.Fatalf("Refund again at %d: %q, %v; the first still waits: %v", rateOf(otherchain.Dogecoin), rid2, err, r.inMempool(rid))
		}
		r.mine(1)
		if r.confs(rid2) != 1 {
			t.Fatalf("the refund at %d is not in the next block", rateOf(otherchain.Dogecoin))
		}
	})
}

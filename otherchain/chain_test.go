package otherchain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

// The genesis block hashes the tests present, copied from each project's
// chainparams.cpp at the pinned release, independently of the table the
// package keeps.
const (
	bitcoinMainGenesis    = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	bitcoinRegtestGenesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
	litecoinRegGenesis    = "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9"
	dogecoinRegGenesis    = "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5"
)

// nodeState is what a fake node says about its chain.
type nodeState struct {
	chain, genesis  string
	blocks, headers int64
	ibd             string // the JSON of initialblockdownload; empty leaves it out
	best            string
}

// regtestAt is a synchronised regtest node of the fixture's chain at tip.
func regtestAt(f fixture, tip int64) nodeState {
	genesis := map[Chain]string{Bitcoin: bitcoinRegtestGenesis, Litecoin: litecoinRegGenesis, Dogecoin: dogecoinRegGenesis}[f.p.chain]
	return nodeState{chain: "regtest", genesis: genesis, blocks: tip, headers: tip, ibd: "false", best: "00"}
}

// onChain adds getblockchaininfo and getblockhash 0 answers to n.
func onChain(n *fakeNode, s nodeState) *fakeNode {
	if n.answers == nil {
		n.answers = map[string]func([]interface{}) (interface{}, error){}
	}
	ibd := ""
	if s.ibd != "" {
		ibd = `,"initialblockdownload":` + s.ibd
	}
	// A Bitcoin node's mempool with no spend of the output; Refund asks it.
	// The node names the output it was asked about.
	if _, ok := n.answers["gettxspendingprevout"]; !ok {
		n.answers["gettxspendingprevout"] = func(p []interface{}) (interface{}, error) {
			at := p[0].([]map[string]interface{})
			return []map[string]interface{}{{"txid": at[0]["txid"], "vout": at[0]["vout"]}}, nil
		}
	}
	n.answers["getblockchaininfo"] = fixed(json.RawMessage(fmt.Sprintf(
		`{"chain":%q,"blocks":%d,"headers":%d,"bestblockhash":%q%s}`, s.chain, s.blocks, s.headers, s.best, ibd)))
	n.answers["getblockhash"] = func(p []interface{}) (interface{}, error) {
		if len(p) != 1 || fmt.Sprint(p[0]) != "0" {
			return nil, fmt.Errorf("fake node: getblockhash %v", p)
		}
		return s.genesis, nil
	}
	return n
}

func called(n *fakeNode, method string) bool {
	for _, m := range n.calls {
		if m == method {
			return true
		}
	}
	return false
}

// B1: a pay-to-script-hash output script is the same bytes on every chain
// and network, so a node of another chain answers gettxout as the right one
// would. Audit asks the node which chain it is on before anything else.
func TestAuditRefusesANodeOfAnotherChainOrNetwork(t *testing.T) {
	f := newFixture(t, Bitcoin) // Bitcoin regtest
	good := regtestAt(f, 1_000)
	with := func(edit func(*nodeState)) nodeState { s := good; edit(&s); return s }
	for name, c := range map[string]struct {
		s    nodeState
		want error
	}{
		"litecoin regtest":           {with(func(s *nodeState) { s.genesis = litecoinRegGenesis }), ErrWrongChain},
		"bitcoin main":               {with(func(s *nodeState) { s.chain, s.genesis = "main", bitcoinMainGenesis }), ErrWrongChain},
		"regtest name, main genesis": {with(func(s *nodeState) { s.genesis = bitcoinMainGenesis }), ErrWrongChain},
		"main name, regtest genesis": {with(func(s *nodeState) { s.chain = "main" }), ErrWrongChain},
		"genesis in capitals":        {with(func(s *nodeState) { s.genesis = strings.ToUpper(s.genesis) }), ErrWrongChain},
		"in initial block download":  {with(func(s *nodeState) { s.ibd = "true" }), ErrNodeSyncing},
		"not saying":                 {with(func(s *nodeState) { s.ibd = "" }), ErrNodeSyncing},
		"behind its headers":         {with(func(s *nodeState) { s.headers++ }), ErrNodeSyncing},
	} {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
			"gettxout": txout(t, f, 6, "1.0", nil),
		}}, c.s)
		_, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1)
		if !errors.Is(err, c.want) || called(n, "gettxout") {
			t.Errorf("%s: got %v after %v, want %v before gettxout", name, err, n.calls, c.want)
		}
	}

	down := func([]interface{}) (interface{}, error) { return nil, errors.New("down") }
	for _, method := range []string{"getblockchaininfo", "getblockhash"} {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"gettxout": txout(t, f, 6, "1.0", nil)}}, good)
		n.answers[method] = down
		if _, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1); err == nil || called(n, "gettxout") {
			t.Errorf("%s fails: %v after %v", method, err, n.calls)
		}
	}

	moved := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"gettxout": txout(t, f, 6, "1.0", nil)}},
		with(func(s *nodeState) { s.best = "01" }))
	if _, err := Audit(context.Background(), moved, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1); !errors.Is(err, ErrTipMoved) {
		t.Errorf("gettxout at another tip: got %v, want ErrTipMoved", err)
	}
}

// Bitcoin's testnet Params take a testnet3, testnet4 or signet node, each
// only with its own genesis block.
func TestBitcoinTestnetTakesItsThreeNetworks(t *testing.T) {
	f := newFixture(t, Bitcoin)
	p, _ := ParamsFor(Bitcoin, Testnet)
	f.p = p
	for name, genesis := range map[string]string{
		"test":     "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
		"testnet4": "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
		"signet":   "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
	} {
		s := nodeState{chain: name, genesis: genesis, blocks: 10, headers: 10, ibd: "false", best: "00"}
		if _, err := checkNode(context.Background(), onChain(&fakeNode{}, s), f.p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		s.chain = map[string]string{"test": "testnet4", "testnet4": "signet", "signet": "test"}[name]
		if _, err := checkNode(context.Background(), onChain(&fakeNode{}, s), f.p); !errors.Is(err, ErrWrongChain) {
			t.Errorf("%s's genesis under the name %s: %v", name, s.chain, err)
		}
	}
}

// No node is accepted by two Params: every chain and network has its own
// pair of name and genesis block.
func TestEveryParamsTakesItsOwnNodes(t *testing.T) {
	seen := map[nodeChain]string{}
	for chain, nets := range networks {
		for network := range nets {
			accepted := nodeChains[chain][network]
			if len(accepted) == 0 {
				t.Errorf("%s %s accepts no node", chain, network)
			}
			for _, c := range accepted {
				if len(c.genesis) != 64 || strings.ToLower(c.genesis) != c.genesis {
					t.Errorf("%s %s: genesis %q is not 64 lower-case digits", chain, network, c.genesis)
				}
				if other, ok := seen[c]; ok {
					t.Errorf("%s %s and %s both accept %v", chain, network, other, c)
				}
				seen[c] = string(chain) + " " + string(network)
			}
		}
	}
}

// Every call that reads the node checks its chain first and stops there on
// a node of another chain.
func TestEveryNodeCallChecksTheChainFirst(t *testing.T) {
	f := newFixture(t, Dogecoin)
	c := f.lock.Contract
	wrong := regtestAt(f, 100)
	wrong.genesis = bitcoinRegtestGenesis
	ctx := context.Background()
	for name, run := range map[string]func(Node) error{
		"Initiate": func(n Node) error {
			_, err := Initiate(ctx, n, f.p, f.secret, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil)
			return err
		},
		"Participate": func(n Node) error {
			_, err := Participate(ctx, n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, farInitiator(), nil)
			return err
		},
		"Audit": func(n Node) error { _, err := Audit(ctx, n, f.p, c, 1, f.lock.OutPoint, 1); return err },
		"Redeem": func(n Node) error {
			_, err := Redeem(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, 10, nil)
			return err
		},
		"RedeemPublicSecret": func(n Node) error {
			_, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, nil)
			return err
		},
		"Refund": func(n Node) error {
			_, err := Refund(ctx, n, f.p, f.lock, f.refund, f.payTo, testRate, nil)
			return err
		},
		"ExtractSecret": func(n Node) error { _, err := ExtractSecret(ctx, n, f.p, "id", f.lock); return err },
	} {
		n := onChain(&fakeNode{}, wrong)
		if err := run(n); !errors.Is(err, ErrWrongChain) || strings.Join(n.calls, " ") != "getblockchaininfo getblockhash" {
			t.Errorf("%s: got %v after %v, want ErrWrongChain after the chain check alone", name, err, n.calls)
		}
	}
}

// B2: the package never refunds a contract locked to a time, so Refund
// says so before asking the node instead of answering ErrLocked for ever.
// Redeem and RedeemPublicSecret, its siblings, do the same.
func TestSpendsRefuseATimeLockBeforeAskingTheNode(t *testing.T) {
	f := newFixture(t, Bitcoin)
	l := f.lock
	l.Contract.LockUnit, l.Contract.LockTime = UnixTime, 1_700_000_000
	n := onChain(&fakeNode{}, regtestAt(f, 900_000))
	if _, err := Refund(context.Background(), n, f.p, l, f.refund, f.payTo, testRate, nil); !errors.Is(err, ErrNotHeight) {
		t.Errorf("Refund: got %v, want the not-a-height refusal", err)
	}
	if _, err := Redeem(context.Background(), n, f.p, l, f.secret, f.claim, f.payTo, testRate, 10, nil); !errors.Is(err, ErrNotHeight) {
		t.Errorf("Redeem: got %v, want the not-a-height refusal", err)
	}
	if _, err := RedeemPublicSecret(context.Background(), n, f.p, l, f.secret, f.claim, f.payTo, testRate, nil); !errors.Is(err, ErrNotHeight) {
		t.Errorf("RedeemPublicSecret: got %v, want the not-a-height refusal", err)
	}
	if len(n.calls) != 0 {
		t.Errorf("the node was asked %v", n.calls)
	}
}

// C1: a claim shows the secret. Sent while the funder can still refund the
// output before the claim is deep, it can lose this leg and hand the funder
// the secret for the other. Redeem audits again and keeps MinDepth +
// inclusion blocks before the lock height, before anything is signed.
func TestRedeemRefusesInsideTheLockMargin(t *testing.T) {
	f := newFixture(t, Bitcoin) // lock height 1,500, MinDepth 6
	lock := int64(f.lock.Contract.LockTime)
	redeem := func(tip, inclusion int64, gettxout func([]interface{}) (interface{}, error)) (*fakeNode, string, error) {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
			"gettxout":           gettxout,
			"sendrawtransaction": echoID,
		}}, regtestAt(f, tip))
		id, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, inclusion, nil)
		return n, id, err
	}
	atDepth := txout(t, f, 6, "1.0", nil)

	for _, inclusion := range []int64{3, 5} {
		n, _, err := redeem(lock-6-inclusion+1, inclusion, atDepth)
		if !errors.Is(err, ErrLockTooNear) || called(n, "sendrawtransaction") {
			t.Errorf("inclusion %d, one block inside the margin: got %v after %v", inclusion, err, n.calls)
		}
		n, id, err := redeem(lock-6-inclusion, inclusion, atDepth)
		if err != nil || id == "" || !called(n, "sendrawtransaction") {
			t.Errorf("inclusion %d, at the margin: got %q, %v", inclusion, id, err)
		}
	}
	n, _, err := redeem(lock, 3, atDepth)
	if !errors.Is(err, ErrLockTooNear) || called(n, "sendrawtransaction") {
		t.Errorf("at the lock height: got %v after %v", err, n.calls)
	}

	for name, c := range map[string]struct {
		answer func([]interface{}) (interface{}, error)
		want   error
	}{
		"spent since the audit":             {fixed(json.RawMessage("null")), ErrSpent},
		"back in the mempool after a reorg": {txout(t, f, 0, "1.0", nil), ErrShallow},
		"less than the lock's value":        {txout(t, f, 6, "0.99999999", nil), ErrAmount},
	} {
		n, _, err := redeem(100, 3, c.answer)
		if !errors.Is(err, c.want) || called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v", name, err, n.calls, c.want)
		}
	}

	for _, inclusion := range []int64{2, 0, -1, math.MaxInt64 - 5, math.MaxInt64} {
		n, _, err := redeem(100, inclusion, atDepth)
		if !errors.Is(err, ErrLockTooNear) || len(n.calls) != 0 {
			t.Errorf("inclusion %d: got %v after %v, want ErrLockTooNear before the node", inclusion, err, n.calls)
		}
	}
	// The largest inclusion the bound accepts reaches the node and is
	// refused by the margin, with no overflow.
	n, _, err = redeem(100, math.MaxInt64-6, atDepth)
	if !errors.Is(err, ErrLockTooNear) || !called(n, "gettxout") || called(n, "sendrawtransaction") {
		t.Errorf("inclusion MaxInt64 - MinDepth: got %v after %v, want ErrLockTooNear from the margin", err, n.calls)
	}
	n = onChain(&fakeNode{}, regtestAt(f, 100))
	if _, err := Redeem(context.Background(), n, Params{}, f.lock, f.secret, f.claim, f.payTo, testRate, 3, nil); err == nil || errors.Is(err, ErrLockTooNear) || len(n.calls) != 0 {
		t.Errorf("zero Params: %v after %v", err, n.calls)
	}

	// The claim is built on the value the node holds.
	n, _, err = redeem(100, 3, txout(t, f, 6, "1.00000700", nil))
	if err != nil {
		t.Fatal(err)
	}
	more := f.lock
	more.Value = 100_000_700
	want, _ := BuildClaim(f.p, more, f.secret, f.claim, f.payTo, testRate)
	if n.params["sendrawtransaction"][0] != txHex(t, want) {
		t.Error("the claim was not built on the node's value")
	}
}

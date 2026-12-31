package otherchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// fakeNode answers each method from a table and records every call.
type fakeNode struct {
	answers map[string]func(params []interface{}) (interface{}, error)
	calls   []string
	params  map[string][]interface{}
}

func (n *fakeNode) Call(_ context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	n.calls = append(n.calls, method)
	if n.params == nil {
		n.params = map[string][]interface{}{}
	}
	n.params[method] = params
	answer, ok := n.answers[method]
	if !ok {
		return nil, fmt.Errorf("fake node: no answer for %s", method)
	}
	v, err := answer(params)
	if err != nil {
		return nil, err
	}
	if raw, ok := v.(json.RawMessage); ok {
		return raw, nil
	}
	return json.Marshal(v)
}

func fixed(v interface{}) func([]interface{}) (interface{}, error) {
	return func([]interface{}) (interface{}, error) { return v, nil }
}

// echoID answers sendrawtransaction as a node does: with the identifier of
// the transaction sent.
func echoID(params []interface{}) (interface{}, error) {
	tx, err := parseHex(params[0].(string))
	if err != nil {
		return nil, err
	}
	return tx.ID()
}

func txHex(t *testing.T, tx *Tx) string {
	t.Helper()
	raw, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// fundingNode is a node whose wallet funds the fixture's contract with a
// change output first and the contract second, as a wallet may order them.
func fundingNode(t *testing.T, f fixture, signMethod string, outputs []TxOut) *fakeNode {
	t.Helper()
	signed := txHex(t, &Tx{
		Version:  2,
		Inputs:   []TxIn{{Prev: OutPoint{TxID: strings.Repeat("cd", 32)}, ScriptSig: []byte{1, 2}, Sequence: 0xffffffff}},
		Outputs:  outputs,
		LockTime: 0,
	})
	return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"createrawtransaction": fixed("00"),
		"fundrawtransaction":   fixed(map[string]string{"hex": "01"}),
		signMethod:             fixed(map[string]interface{}{"hex": signed, "complete": true}),
		"sendrawtransaction":   echoID,
	}}, regtestAt(f, 100))
}

func contractOutput(t *testing.T, f fixture, value int64) TxOut {
	t.Helper()
	script, err := f.lock.Contract.OutputScript(f.p, P2SH)
	if err != nil {
		t.Fatal(err)
	}
	return TxOut{Value: value, Script: script}
}

func TestParticipateFundsTheContractAndReadsItsPosition(t *testing.T) {
	for chain, sign := range map[Chain]string{Bitcoin: "signrawtransactionwithwallet", Dogecoin: "signrawtransaction"} {
		f := newFixture(t, chain)
		n := fundingNode(t, f, sign, []TxOut{{Value: 5, Script: f.payTo}, contractOutput(t, f, 250_000_000)})
		c := f.lock.Contract
		l, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 250_000_000, c.LockTime, farInitiator(), nil)
		if err != nil {
			t.Fatalf("%s: %v", chain, err)
		}
		sent, _ := echoID(n.params["sendrawtransaction"])
		want := Lock{Contract: c, OutPoint: OutPoint{TxID: sent.(string), Index: 1}, Value: 250_000_000, Tip: 100}
		if l != want {
			t.Fatalf("%s: %+v, want %+v", chain, l, want)
		}
		addr, _ := c.Address(f.p, P2SH)
		outs, _ := json.Marshal(n.params["createrawtransaction"][1])
		if string(outs) != `{"`+addr+`":2.50000000}` {
			t.Fatalf("%s: createrawtransaction outputs %s", chain, outs)
		}
		if got := strings.Join(n.calls, " "); got != "getblockchaininfo getblockhash createrawtransaction fundrawtransaction "+sign+" getblockchaininfo getblockhash sendrawtransaction" {
			t.Fatalf("%s: calls %s", chain, got)
		}
		if n.params[sign][0] != "01" {
			t.Fatalf("%s: the wallet signed %v, not the funded transaction", chain, n.params[sign][0])
		}
	}
}

// p2shScriptOf reads a pay-to-script-hash address back to its output
// script, as a wallet does: the 20 bytes after the version byte.
func p2shScriptOf(t *testing.T, addr string) []byte {
	t.Helper()
	n := new(big.Int)
	for _, c := range addr {
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(strings.IndexRune(base58Alphabet, c))))
	}
	raw := n.Bytes() // version, hash, checksum; the regtest version is not zero
	if len(raw) != 25 {
		t.Fatalf("address %s is %d bytes", addr, len(raw))
	}
	return append(append([]byte{opHash160, 20}, raw[1:21]...), opEqual)
}

// Initiate funds on the hash of the secret it is given, and NewSecret draws
// a new one each time.
func TestInitiateFundsOnTheHashOfTheSecretItIsGiven(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	secret := NewSecret()
	if secret == ([32]byte{}) || NewSecret() == secret {
		t.Fatal("NewSecret drew zero bytes or the same secret twice")
	}
	l, err := Initiate(context.Background(), payingWallet(t, f), f.p, secret, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Contract.SecretHash != sha256.Sum256(secret[:]) {
		t.Fatal("the contract is not on the hash of the secret given")
	}
	if l.Contract.ClaimKeyHash != c.ClaimKeyHash || l.Contract.RefundKeyHash != c.RefundKeyHash || l.Contract.LockTime != c.LockTime || l.Contract.LockUnit != Height {
		t.Fatalf("contract %+v", l.Contract)
	}
	n := payingWallet(t, f)
	if _, err := Initiate(context.Background(), n, f.p, [32]byte{}, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil); err == nil || len(n.calls) != 0 {
		t.Fatalf("a secret never set: got %v after %v, want a refusal before the node", err, n.calls)
	}
}

func TestParticipateRefusesAFundingItCannotUse(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	run := func(n *fakeNode, amount int64) error {
		_, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, amount, c.LockTime, farInitiator(), nil)
		return err
	}
	good := contractOutput(t, f, 1_000)
	cases := map[string]*fakeNode{
		"no output to the contract":   fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{{Value: 1_000, Script: f.payTo}}),
		"another amount":              fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{contractOutput(t, f, 999)}),
		"two outputs to the contract": fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good, good}),
	}
	incomplete := fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good})
	signedHex := txHex(t, &Tx{Inputs: []TxIn{{Prev: OutPoint{TxID: strings.Repeat("cd", 32)}}}, Outputs: []TxOut{good}})
	incomplete.answers["signrawtransactionwithwallet"] = fixed(map[string]interface{}{"hex": signedHex, "complete": false})
	cases["an incomplete signature"] = incomplete
	notHex := fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good})
	notHex.answers["signrawtransactionwithwallet"] = fixed(map[string]interface{}{"hex": "zz", "complete": true})
	cases["a signed hex that is not hex"] = notHex
	for _, method := range []string{"createrawtransaction", "fundrawtransaction", "signrawtransactionwithwallet", "sendrawtransaction"} {
		n := fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good})
		n.answers[method] = func([]interface{}) (interface{}, error) { return nil, errors.New("refused") }
		cases["the node refuses "+method] = n
		n = fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good})
		n.answers[method] = fixed(json.RawMessage(`[1]`))
		cases["the node answers "+method+" in another shape"] = n
	}
	for name, n := range cases {
		if err := run(n, 1_000); err == nil {
			t.Errorf("%s: no error", name)
		}
		if name == "two outputs to the contract" || name == "another amount" || name == "no output to the contract" || name == "an incomplete signature" {
			for _, m := range n.calls {
				if m == "sendrawtransaction" {
					t.Errorf("%s: sent", name)
				}
			}
		}
	}
	n := fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{good})
	if err := run(n, 0); err == nil || len(n.calls) != 0 {
		t.Errorf("an amount of 0: %v after %d calls", err, len(n.calls))
	}
	if _, err := Participate(context.Background(), n, Params{}, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, farInitiator(), nil); err == nil {
		t.Error("zero Params: no error")
	}
	if _, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, 0, farInitiator(), nil); err == nil {
		t.Error("a lock height of 0: no error")
	}
}

// txout is a gettxout answer for the fixture's contract.
func txout(t *testing.T, f fixture, confirmations int64, value string, script []byte) func([]interface{}) (interface{}, error) {
	t.Helper()
	if script == nil {
		script, _ = f.lock.Contract.OutputScript(f.p, P2SH)
	}
	return fixed(json.RawMessage(fmt.Sprintf(`{"bestblock":"00","confirmations":%d,"value":%s,"scriptPubKey":{"hex":"%x"},"coinbase":false}`, confirmations, value, script)))
}

func TestAuditAcceptsTheAgreedContractAtDepth(t *testing.T) {
	f := newFixture(t, Litecoin)
	n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"gettxout": txout(t, f, 12, "1.00000001", nil)}}, regtestAt(f, 100))
	l, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1)
	if err != nil {
		t.Fatal(err)
	}
	if l != (Lock{Contract: f.lock.Contract, OutPoint: f.lock.OutPoint, Value: 100_000_001, Tip: 100}) {
		t.Fatalf("%+v", l)
	}
	p := n.params["gettxout"]
	if p[0] != f.lock.OutPoint.TxID || p[1] != f.lock.OutPoint.Index || p[2] != true {
		t.Fatalf("gettxout %v", p)
	}
}

func TestAuditRefuses(t *testing.T) {
	f := newFixture(t, Dogecoin)
	other := f.lock.Contract
	other.SecretHash[0] ^= 1
	otherScript, _ := other.OutputScript(f.p, P2SH)
	for name, c := range map[string]struct {
		answer func([]interface{}) (interface{}, error)
		want   error
	}{
		"spent":             {fixed(json.RawMessage("null")), ErrSpent},
		"a node error":      {func([]interface{}) (interface{}, error) { return nil, errors.New("down") }, nil},
		"another script":    {txout(t, f, 60, "1.0", otherScript), ErrWrongScript},
		"less":              {txout(t, f, 60, "0.99999999", nil), ErrAmount},
		"one short":         {txout(t, f, 59, "1.0", nil), ErrShallow},
		"in the mempool":    {txout(t, f, 0, "1.0", nil), ErrShallow},
		"a value in floats": {txout(t, f, 60, "1e8", nil), nil},
	} {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"gettxout": c.answer}}, regtestAt(f, 100))
		_, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"gettxout": txout(t, f, 60, "1.0", nil)}}, regtestAt(f, 100))
	unix := f.lock.Contract
	unix.LockUnit, unix.LockTime = UnixTime, 1_700_000_000
	badID := f.lock.OutPoint
	badID.TxID = "xyz"
	for name, run := range map[string]func() error{
		"a lock to a time": func() error { _, err := Audit(context.Background(), n, f.p, unix, 1, f.lock.OutPoint, 1); return err },
		"an amount of 0": func() error {
			_, err := Audit(context.Background(), n, f.p, f.lock.Contract, 0, f.lock.OutPoint, 1)
			return err
		},
		"zero Params": func() error {
			_, err := Audit(context.Background(), n, Params{}, f.lock.Contract, 1, f.lock.OutPoint, 1)
			return err
		},
		"a bad outpoint": func() error { _, err := Audit(context.Background(), n, f.p, f.lock.Contract, 1, badID, 1); return err },
	} {
		if err := run(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if len(n.calls) != 0 {
		t.Errorf("the node was asked %v for a refused audit", n.calls)
	}
}

func TestRefundWaitsForTheLockHeight(t *testing.T) {
	f := newFixture(t, Bitcoin)
	var sent string
	n := &fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"gettxout":           txout(t, f, 6, "1.0", nil),
		"sendrawtransaction": func(p []interface{}) (interface{}, error) { sent = p[0].(string); return echoID(p) },
	}}
	onChain(n, regtestAt(f, int64(f.lock.Contract.LockTime)-1))
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("one block early: %v", err)
	}
	if sent != "" {
		t.Fatal("sent one block early")
	}
	onChain(n, regtestAt(f, int64(f.lock.Contract.LockTime)))
	txid, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil)
	if want, _ := echoID([]interface{}{sent}); err != nil || txid != want {
		t.Fatalf("at the lock height: %s, %v", txid, err)
	}
	want, _ := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if sent != txHex(t, want) {
		t.Fatal("the refund sent is not BuildRefund's")
	}
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.claim, f.payTo, testRate, nil); err == nil {
		t.Fatal("a refund by the claim key was sent")
	}
	calls := len(n.calls)
	if _, err := Refund(context.Background(), n, Params{}, f.lock, f.refund, f.payTo, testRate, nil); err == nil || len(n.calls) != calls {
		t.Fatalf("zero Params: %v after %v", err, n.calls[calls:])
	}
	n.answers["getblockchaininfo"] = func([]interface{}) (interface{}, error) { return nil, errors.New("down") }
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, testRate, nil); err == nil {
		t.Fatal("no tip, and no error")
	}
}

func TestRedeemSendsBuildClaim(t *testing.T) {
	f := newFixture(t, Litecoin)
	var sent string
	n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"gettxout":           txout(t, f, 12, "1.0", nil),
		"sendrawtransaction": func(p []interface{}) (interface{}, error) { sent = p[0].(string); return echoID(p) },
	}}, regtestAt(f, 100))
	if _, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, 6, nil); err != nil {
		t.Fatal(err)
	}
	want, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if sent != txHex(t, want) {
		t.Fatal("the claim sent is not BuildClaim's")
	}
	sent = ""
	if _, err := Redeem(context.Background(), n, f.p, f.lock, [32]byte{}, f.claim, f.payTo, testRate, 6, nil); err == nil || sent != "" {
		t.Fatal("a claim with a wrong secret was sent")
	}
}

func TestExtractSecretReadsTheSpendOfTheLock(t *testing.T) {
	f := newFixture(t, Dogecoin)
	claim, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	// The spend behind another input, and the caller's outpoint in
	// capitals, which a node also accepts.
	claim.Inputs = append([]TxIn{{Prev: OutPoint{TxID: strings.Repeat("99", 32)}}}, claim.Inputs...)
	n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){"getrawtransaction": fixed(txHex(t, claim))}}, regtestAt(f, 100))
	upper := f.lock
	upper.OutPoint.TxID = strings.ToUpper(upper.OutPoint.TxID)
	got, err := ExtractSecret(context.Background(), n, f.p, "id", upper)
	if err != nil || got != f.secret {
		t.Fatalf("got %x, %v", got, err)
	}

	other := f.lock
	other.OutPoint.Index = 0
	if _, err := ExtractSecret(context.Background(), n, f.p, "id", other); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("a transaction that spends another output: %v", err)
	}
	refund, _ := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	n.answers["getrawtransaction"] = fixed(txHex(t, refund))
	if _, err := ExtractSecret(context.Background(), n, f.p, "id", f.lock); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("a refund: %v", err)
	}
	n.answers["getrawtransaction"] = fixed("0102")
	if _, err := ExtractSecret(context.Background(), n, f.p, "id", f.lock); !errors.Is(err, ErrMalformedTx) {
		t.Fatalf("bytes that are not a transaction: %v", err)
	}
	n.answers["getrawtransaction"] = func([]interface{}) (interface{}, error) { return nil, errors.New("no such transaction") }
	if _, err := ExtractSecret(context.Background(), n, f.p, "id", f.lock); err == nil {
		t.Fatal("a node error, and no error")
	}
}

func TestCoinAmounts(t *testing.T) {
	for units, want := range map[int64]string{1: "0.00000001", 100_000_000: "1.00000000", 1_234_567_890_123: "12345.67890123"} {
		if got := coins(units); string(got) != want {
			t.Errorf("coins(%d) = %s, want %s", units, got, want)
		}
	}
	for text, want := range map[string]int64{"0": 0, "1": 100_000_000, "1.5": 150_000_000, "0.00000001": 1, "21000000.00000000": 2_100_000_000_000_000} {
		if got, err := baseUnits(json.Number(text)); err != nil || got != want {
			t.Errorf("baseUnits(%s) = %d, %v, want %d", text, got, err, want)
		}
	}
	for _, text := range []string{"", ".5", "1.000000001", "-1", "1e8", "1.2.3", "99999999999999999999"} {
		if _, err := baseUnits(json.Number(text)); err == nil {
			t.Errorf("baseUnits(%q): no error", text)
		}
	}
}

// A send whose answer is lost may still have reached the node, so the
// funding's outpoint and a spend's identifier come back with the error, and
// a node that names another identifier is refused.
func TestSendsKeepTheIdentifierOnAnError(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	lost := func([]interface{}) (interface{}, error) { return nil, errors.New("timeout") }
	other := fixed(strings.Repeat("0f", 32))
	for name, answer := range map[string]func([]interface{}) (interface{}, error){"lost": lost, "another id": other} {
		n := fundingNode(t, f, "signrawtransactionwithwallet", []TxOut{contractOutput(t, f, 1_000)})
		n.answers["sendrawtransaction"] = answer
		var recorded []OutPoint
		record := func(at OutPoint, _ string) error { recorded = append(recorded, at); return nil }
		l, err := Participate(context.Background(), n, f.p, c.SecretHash, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, farInitiator(), record)
		want, _ := echoID(n.params["sendrawtransaction"])
		if err == nil || l.OutPoint.TxID != want || l.OutPoint.Index != 0 || l.Value != 1_000 {
			t.Errorf("funding, %s: %+v, %v", name, l, err)
		}
		if len(recorded) != 1 || recorded[0] != l.OutPoint {
			t.Errorf("funding, %s: the record holds %+v, the Lock beside the error names %+v", name, recorded, l.OutPoint)
		}
		n.answers["sendrawtransaction"] = answer
		n.answers["gettxout"] = txout(t, f, 6, "1.0", nil)
		id, err := Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, 3, nil)
		claim, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
		if wantID, _ := claim.ID(); err == nil || id != wantID {
			t.Errorf("claim, %s: %s, %v", name, id, err)
		}
	}
}

func TestAuditRefusesACoinbaseFunding(t *testing.T) {
	f := newFixture(t, Bitcoin)
	script, _ := f.lock.Contract.OutputScript(f.p, P2SH)
	n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"gettxout": fixed(json.RawMessage(fmt.Sprintf(`{"bestblock":"00","confirmations":6,"value":1.0,"scriptPubKey":{"hex":"%x"},"coinbase":true}`, script))),
	}}, regtestAt(f, 100))
	if _, err := Audit(context.Background(), n, f.p, f.lock.Contract, 100_000_000, f.lock.OutPoint, 1); !errors.Is(err, ErrCoinbase) {
		t.Fatalf("got %v, want ErrCoinbase", err)
	}
}

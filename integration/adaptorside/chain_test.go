//go:build integration

// Package adaptorside tests the SOQ side of an adaptor-signature swap in which
// SOQ carries the script: a lock output whose claim reveals hash preimages,
// and a refund output whose spend reveals the other party's. Each preimage is
// a share of a key of the other coin, so a spend on SOQ hands the
// counterparty that key share.
//
// This file runs the two witness version 6 scripts and their five
// transactions against a regtest node. In each run the attacks on an output
// are sent first and must be refused; the transaction the protocol means is
// sent last and must confirm.
//
//	SOQUCOIND=/path/to/soqucoind go test -tags integration -v -count=1 ./integration/adaptorside
//
// The node is a build of soqucoin main that reports the activation heights of
// witness version 6. The transaction and key code is this module's.
package adaptorside

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

var (
	feeRate    int64 = types.RecommendedFeeRate
	lockAmount int64 = 10 * types.ShorsPerSOQ
)

const (
	delayT1    = 12 // blocks from the lock's block to the first block that can hold the refund
	delayT2    = 8  // blocks from the refund's block to the first block that can hold the late claim
	shareCount = 64

	opIf          = 0x63
	opElse        = 0x67
	opEndif       = 0x68
	opDrop        = 0x75
	opSize        = 0x82
	opEqualVerify = 0x88
	opSHA256      = 0xa8
	opCSV         = 0xb2
	opKeyHash     = 0xb6 // OP_CHECKDILITHIUMKEYHASH
	op1           = 0x51

	sigItemSize = 2421
	finalSeq    = 0xffffffff
)

var ctx = context.Background()

// ---- the two scripts ----

func push(b []byte) []byte {
	if len(b) == 0 || len(b) > 75 {
		panic("push of an unsupported length")
	}
	return append([]byte{byte(len(b))}, b...)
}

// scriptNum is a positive number as the script reads it: little-endian, with
// a zero byte added when the top bit of the last byte is set.
func scriptNum(v int64) []byte {
	var out []byte
	for x := v; x > 0; x >>= 8 {
		out = append(out, byte(x&0xff))
	}
	if out[len(out)-1]&0x80 != 0 {
		out = append(out, 0)
	}
	return out
}

func hashlocks(hashes [][32]byte) []byte {
	var s []byte
	for _, h := range hashes {
		s = append(s, opSize)
		s = append(s, push([]byte{32})...)
		s = append(s, opEqualVerify, opSHA256)
		s = append(s, push(h[:])...)
		s = append(s, opEqualVerify)
	}
	return s
}

func keyCheck(kh [32]byte) []byte { return append(push(kh[:]), opKeyHash) }

// lockScript: both signatures and the preimages of the follower's hashes, or
// both signatures after t1.
func lockScript(hF [][32]byte, khF, khL [32]byte, t1 int64) []byte {
	s := []byte{opIf}
	s = append(s, hashlocks(hF)...)
	s = append(s, keyCheck(khF)...)
	s = append(s, keyCheck(khL)...)
	s = append(s, op1, opElse)
	s = append(s, push(scriptNum(t1))...)
	s = append(s, opCSV, opDrop)
	s = append(s, keyCheck(khF)...)
	s = append(s, keyCheck(khL)...)
	return append(s, op1, opEndif)
}

// refundScript: the leader's signature and the preimages of the leader's
// hashes, or the follower's signature after t2.
func refundScript(hL [][32]byte, khL, khF [32]byte, t2 int64) []byte {
	s := []byte{opIf}
	s = append(s, hashlocks(hL)...)
	s = append(s, keyCheck(khL)...)
	s = append(s, op1, opElse)
	s = append(s, push(scriptNum(t2))...)
	s = append(s, opCSV, opDrop)
	s = append(s, keyCheck(khF)...)
	return append(s, op1, opEndif)
}

func outputOf(t *testing.T, script []byte) []byte {
	h := sha256.Sum256(script)
	out, err := tx.ScriptWitnessV6(h[:])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func trailer(key []byte) []byte { return append([]byte{0x00}, key...) }

// reversed returns the preimages deepest first: the script takes hash 1 from
// the top of the stack.
func reversed(pre [][]byte) [][]byte {
	out := make([][]byte, len(pre))
	for i := range pre {
		out[len(pre)-1-i] = pre[i]
	}
	return out
}

// The witnesses, first item deepest. The script checks the follower's key
// first, so its signature and key lie above the leader's.
func claimWitness(sigL, keyL, sigF, keyF []byte, pre [][]byte, script []byte) [][]byte {
	w := [][]byte{sigL, keyL, sigF, keyF}
	w = append(w, reversed(pre)...)
	return append(w, []byte{0x01}, script, trailer(keyF))
}

func refundWitness(sigL, keyL, sigF, keyF, script []byte) [][]byte {
	return [][]byte{sigL, keyL, sigF, keyF, {}, script, trailer(keyL)}
}

func refundSpendWitness(sigL, keyL []byte, pre [][]byte, script []byte) [][]byte {
	w := [][]byte{sigL, keyL}
	w = append(w, reversed(pre)...)
	return append(w, []byte{0x01}, script, trailer(keyL))
}

func lateClaimWitness(sigF, keyF, script []byte) [][]byte {
	return [][]byte{sigF, keyF, {}, script, trailer(keyF)}
}

// ---- the node ----

type node struct {
	t      *testing.T
	dir    string
	cmd    *exec.Cmd
	rpc    *rpc.Client
	exited chan struct{}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startNode(t *testing.T) *node {
	bin := os.Getenv("SOQUCOIND")
	if bin == "" {
		t.Skip("set SOQUCOIND to a regtest-capable soqucoind")
	}
	dir := t.TempDir()
	p2p, rpcPort := freePort(t), freePort(t)
	cmd := exec.Command(bin,
		"-regtest", "-server", "-listen=0", "-dnsseed=0", "-upnp=0", "-discover=0",
		"-disablewallet=1", "-enablemining=1", "-txindex=1", "-printtoconsole=0",
		// Regtest relays non-standard transactions unless told otherwise
		// (fRequireStandard is false in its chain parameters). With this
		// option the node applies the relay rules mainnet applies, so an
		// acceptance below is an acceptance at relay and in a block.
		"-acceptnonstdtxn=0",
		"-rpcuser=it", "-rpcpassword=it", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
		"-port="+strconv.Itoa(p2p), "-rpcport="+strconv.Itoa(rpcPort), "-datadir="+dir, "-daemon=0")
	logf, err := os.Create(filepath.Join(dir, "stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start soqucoind: %v", err)
	}
	n := &node{t: t, dir: dir, cmd: cmd, exited: make(chan struct{}),
		rpc: rpc.NewClient(fmt.Sprintf("http://127.0.0.1:%d", rpcPort), "it", "it", nil)}
	n.rpc.Network = types.Regtest
	go func() { cmd.Wait(); close(n.exited) }()
	t.Cleanup(func() {
		n.rpc.Call(ctx, "stop")
		select {
		case <-n.exited:
		case <-time.After(30 * time.Second):
			cmd.Process.Kill()
		}
	})
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := n.rpc.GetBlockCount(ctx); err == nil {
			break
		}
		select {
		case <-n.exited:
			data, _ := os.ReadFile(logf.Name())
			t.Fatalf("soqucoind exited during startup:\n%s", data)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the node did not come up")
		}
		time.Sleep(250 * time.Millisecond)
	}
	if g, _ := n.rpc.GetBlockHash(ctx, 0); g != types.Regtest.GenesisHash {
		t.Fatalf("genesis %s is not the regtest genesis", g)
	}
	return n
}

func (n *node) mine(to string, blocks int) []string {
	raw, err := n.rpc.Call(ctx, "generatetoaddress", blocks, to)
	if err != nil {
		n.t.Fatalf("generatetoaddress: %v", err)
	}
	var hashes []string
	json.Unmarshal(raw, &hashes)
	return hashes
}

func (n *node) height() int64 {
	h, err := n.rpc.GetBlockCount(ctx)
	if err != nil {
		n.t.Fatal(err)
	}
	return h
}

// ---- the bench ----

type party struct {
	name string
	addr string // the address of the key the scripts commit to
	pub  []byte
	kh   [32]byte
	pay  string // where the party is paid
}

type bench struct {
	t        *testing.T
	n        *node
	km       *keys.Manager
	hot      string
	stranger string
	L, F     party
	coins    []types.UTXO
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, n: startNode(t)}
	b.km = keys.NewManager(filepath.Join(t.TempDir(), "keys.enc"), "test")
	if err := b.km.LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	add := func() string {
		kp, err := keys.GenerateKeyForNetwork(types.Regtest.HRP)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.km.ImportPrivateKey(kp.PrivateKey, kp.PublicKey, kp.Address); err != nil {
			t.Fatal(err)
		}
		return kp.Address
	}
	mk := func(name string) party {
		p := party{name: name, addr: add(), pay: add()}
		pub, err := b.km.PublicKeyFor(p.addr)
		if err != nil {
			t.Fatal(err)
		}
		p.pub = bytes.Clone(pub)
		p.kh = sha256.Sum256(p.pub)
		return p
	}
	b.hot, b.stranger = add(), add()
	b.L, b.F = mk("leader"), mk("follower")
	hotScript := b.script(b.hot)
	for _, hash := range b.n.mine(b.hot, 8) {
		raw, err := b.n.rpc.GetBlock(ctx, hash, 2)
		if err != nil {
			t.Fatal(err)
		}
		var blk struct {
			Height int64 `json:"height"`
			Tx     []struct {
				Txid string `json:"txid"`
				Vout []struct {
					Value        float64 `json:"value"`
					N            uint32  `json:"n"`
					ScriptPubKey struct {
						Hex string `json:"hex"`
					} `json:"scriptPubKey"`
				} `json:"vout"`
			} `json:"tx"`
		}
		if err := json.Unmarshal(raw, &blk); err != nil {
			t.Fatal(err)
		}
		for _, o := range blk.Tx[0].Vout {
			if o.ScriptPubKey.Hex == hex.EncodeToString(hotScript) {
				b.coins = append(b.coins, types.UTXO{TxID: blk.Tx[0].Txid, Vout: o.N,
					Value: int64(math.Round(o.Value * float64(types.ShorsPerSOQ))), Height: blk.Height,
					ScriptPubKey: hotScript, Address: b.hot})
			}
		}
	}
	if len(b.coins) < 6 {
		t.Fatalf("%d coinbase outputs found for the funding key", len(b.coins))
	}
	b.n.mine(b.stranger, int(types.Regtest.CoinbaseMaturity)+2)
	return b
}

func (b *bench) script(addr string) []byte {
	s, err := address.ScriptFor(addr)
	if err != nil {
		b.t.Fatal(err)
	}
	return s
}

// send hands a transaction to the node and returns the node's answer.
func (b *bench) send(t *tx.Transaction) (string, error) {
	raw, err := b.n.rpc.Call(ctx, "sendrawtransaction", t.SerializeHex())
	if err != nil {
		return "", err
	}
	var id string
	json.Unmarshal(raw, &id)
	return id, nil
}

func (b *bench) unspent(u types.UTXO) bool {
	raw, err := b.n.rpc.Call(ctx, "gettxout", u.TxID, u.Vout, true)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(bytes.TrimSpace(raw)) != "null"
}

// fund pays amount to a version 6 output from a mature coinbase and mines it.
func (b *bench) fund(script []byte) types.UTXO {
	coin := b.coins[0]
	b.coins = b.coins[1:]
	out := outputOf(b.t, script)
	t := tx.NewTransaction()
	if err := t.AddInput(coin, coin.ScriptPubKey); err != nil {
		b.t.Fatal(err)
	}
	t.AddOutput(lockAmount, out)
	t.AddOutput(0, coin.ScriptPubKey)
	t.Outputs[1].Value = coin.Value - lockAmount - t.EstimateFee(feeRate)
	if err := t.SignAll(b.km); err != nil {
		b.t.Fatal(err)
	}
	id, err := b.send(t)
	if err != nil {
		b.t.Fatalf("the lock was refused: %v", err)
	}
	if id != t.TxID() {
		b.t.Fatalf("the node names the lock %s, the builder %s", id, t.TxID())
	}
	b.n.mine(b.stranger, 1)
	u := types.UTXO{TxID: id, Vout: 0, Value: lockAmount, Height: b.n.height(), ScriptPubKey: out}
	if !b.unspent(u) {
		b.t.Fatal("the lock output is not in the node's set")
	}
	return u
}

// draft is a one-input, one-output spend of a version 6 output with its fee
// taken from the witness shape given.
func (b *bench) draft(prev types.UTXO, seq uint32, pay []byte, shape [][]byte) *tx.Transaction {
	t := tx.NewTransaction()
	if err := t.AddInput(prev, prev.ScriptPubKey); err != nil {
		b.t.Fatal(err)
	}
	t.Inputs[0].Sequence = seq
	t.AddOutput(0, pay)
	t.Inputs[0].WitnessData = shape
	t.Outputs[0].Value = prev.Value - t.EstimateFee(feeRate)
	return t
}

func (b *bench) sign(t *tx.Transaction, script []byte, who party) []byte {
	digest, err := t.ComputeSigHashWithScriptCode(0, script, tx.SigHashAll)
	if err != nil {
		b.t.Fatal(err)
	}
	sig, err := b.km.Sign(who.addr, digest)
	if err != nil {
		b.t.Fatal(err)
	}
	return append(bytes.Clone(sig), tx.SigHashAll)
}

// The node's words for each refusal an attack below must meet. An attack
// refused for any other reason, a fee or a size, shows nothing about the
// script, so the case fails.
const (
	byHashlock = "Script failed an OP_EQUALVERIFY operation"
	byKey      = "keyhash mismatch or bad signature"
	byCSV      = "Locktime requirement not satisfied"
	byBIP68    = "non-BIP68-final"
	byRelay    = "bad-witness-nonstandard"
)

func (b *bench) refused(name, want string, t *tx.Transaction, witness [][]byte, still types.UTXO) {
	b.t.Helper()
	t.Inputs[0].WitnessData = witness
	id, err := b.send(t)
	if err == nil {
		b.t.Fatalf("%s: the node took it as %s", name, id)
	}
	if !b.unspent(still) {
		b.t.Fatalf("%s: the output is gone", name)
	}
	msg := err.Error()
	if !strings.Contains(msg, want) {
		b.t.Fatalf("%s: refused for another reason than %q: %s", name, want, msg)
	}
	if i := strings.Index(msg, "message"); i >= 0 {
		msg = msg[i:]
	}
	b.t.Logf("REFUSED  %-58s tip %d  %s", name, b.n.height(), strings.TrimSpace(msg))
}

func (b *bench) accepted(name string, t *tx.Transaction, witness [][]byte, script []byte) types.UTXO {
	b.t.Helper()
	t.Inputs[0].WitnessData = witness
	id, err := b.send(t)
	if err != nil {
		b.t.Fatalf("%s: refused: %v", name, err)
	}
	if id != t.TxID() {
		b.t.Fatalf("%s: the node names it %s, the builder %s", name, id, t.TxID())
	}
	sentAt := b.n.height()
	b.n.mine(b.stranger, 1)
	raw, err := b.n.rpc.Call(ctx, "getrawtransaction", id, true)
	if err != nil {
		b.t.Fatalf("%s: %v", name, err)
	}
	var v struct {
		Confirmations int64 `json:"confirmations"`
	}
	json.Unmarshal(raw, &v)
	if v.Confirmations != 1 {
		b.t.Fatalf("%s: %d confirmations after one block", name, v.Confirmations)
	}
	fee := t.Inputs[0].Value - t.Outputs[0].Value
	b.t.Logf("ACCEPTED %-58s sent at tip %d, in block %d  %s  script %d B, tx %d B, vsize %d, fee %d shors",
		name, sentAt, b.n.height(), id, len(script), len(t.Serialize()), t.VSize(), fee)
	return types.UTXO{TxID: id, Vout: 0, Value: t.Outputs[0].Value, Height: b.n.height(), ScriptPubKey: t.Outputs[0].ScriptPubKey}
}

// minedPreimages reads a confirmed spend back from the node and returns the m
// preimages of its witness in the order of the script's hashes. skip is the
// number of items below them: four for a claim, two for a refund spend.
func (b *bench) minedPreimages(txid string, skip, m int) [][]byte {
	raw, err := b.n.rpc.Call(ctx, "getrawtransaction", txid, true)
	if err != nil {
		b.t.Fatal(err)
	}
	var v struct {
		Vin []struct {
			Witness []string `json:"txinwitness"`
		} `json:"vin"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Vin) != 1 || len(v.Vin[0].Witness) != skip+m+3 {
		b.t.Fatalf("the mined witness has not the expected items: %v", err)
	}
	var pre [][]byte
	for k := 0; k < m; k++ {
		item, err := hex.DecodeString(v.Vin[0].Witness[skip+m-1-k])
		if err != nil {
			b.t.Fatal(err)
		}
		pre = append(pre, item)
	}
	return pre
}

// side is one party's key share of the other coin with its dealing and the
// outcome of the cut and choose on it.
type side struct {
	d      *dealing
	opened map[int][]byte
	hidden []int
}

func newSide(t *testing.T, m int) (*side, [][32]byte, [][]byte) {
	x := randScalar()
	d := deal(x, shareCount, m)
	challenge := randomSubset(shareCount, shareCount-m)
	opened, err := (&prover{d: d}).open(challenge)
	if err != nil || !verifyOpening(d.commits, d.hashes, opened, challenge) {
		t.Fatalf("the opening is refused: %v", err)
	}
	s := &side{d: d, opened: opened, hidden: complement(shareCount, challenge)}
	var hashes [][32]byte
	var pre [][]byte
	for _, i := range s.hidden {
		hashes = append(hashes, d.hashes[i-1])
		pre = append(pre, be32(d.shares[i-1]))
	}
	return s, hashes, pre
}

func (s *side) recovered(t *testing.T, revealed [][]byte) {
	got, err := keyShareFrom(s.d.commits, s.d.hashes, s.opened, s.hidden, revealed, s.d.t)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cmp(s.d.coeffs[0]) != 0 || !ptEq(ptMul(got, curveG), s.d.commits[0]) {
		t.Fatal("the key share read from the chain is not the one behind the public share")
	}
}

func randomPreimage() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func shapeSig() []byte { return make([]byte, sigItemSize) }

// swap is one set of scripts with its lock funded and its refund signed by
// both, which is the state in which the leader would wait for the other coin.
type swap struct {
	sF, sL       *side
	preF, preL   [][]byte
	lock, refund []byte
	lockOut      types.UTXO
	refundTx     *tx.Transaction
	refundWit    [][]byte
	lockHeight   int64
}

func (b *bench) newSwap(m int) *swap {
	s := &swap{}
	var hF, hL [][32]byte
	s.sF, hF, s.preF = newSide(b.t, m)
	s.sL, hL, s.preL = newSide(b.t, m)
	s.lock = lockScript(hF, b.F.kh, b.L.kh, delayT1)
	s.refund = refundScript(hL, b.L.kh, b.F.kh, delayT2)
	s.lockOut = b.fund(s.lock)
	s.lockHeight = b.n.height()
	s.refundTx = b.draft(s.lockOut, delayT1, outputOf(b.t, s.refund), refundWitness(shapeSig(), b.L.pub, shapeSig(), b.F.pub, s.lock))
	s.refundWit = refundWitness(b.sign(s.refundTx, s.lock, b.L), b.L.pub, b.sign(s.refundTx, s.lock, b.F), b.F.pub, s.lock)
	return s
}

func (b *bench) mineTo(height int64) {
	if d := height - b.n.height(); d > 0 {
		b.n.mine(b.stranger, int(d))
	}
}

// ---- the cases ----

// v6Deployments are the deployments of witness version 6 the two scripts run
// under, by the node's names for them.
var v6Deployments = []string{"p2wsh_dilithium", "dilithium_keyhash", "v6_controlflow"}

// lastVersionWithoutTheHeights is the node's number for release 2.6.1, the
// last release that does not report the activation heights of v6Deployments.
// A build of soqucoin main reports them under the same number until the next
// release.
const lastVersionWithoutTheHeights = 2060100

// v6Cases says what the cases can do on a node of that version whose
// getblockchaininfo printed member as activation_heights, nil when the reply
// carries none, with the first block of the cases at from. Both results
// empty: they run. skip set: the reply carries no member and the node is a
// release from before the heights were reported. fault set, and the cases
// fail: the node reports no version, or it is newer and carries no member, or
// the member is no object, or a deployment has no height the client reads
// from 0 to from. There the attacks would be refused or taken for want of the
// rules they test, and that is no result.
func v6Cases(version int64, member json.RawMessage, from int64) (skip, fault string) {
	switch {
	case version <= 0:
		return "", fmt.Sprintf("the node reports no version (%d)", version)
	case member == nil && version <= lastVersionWithoutTheHeights:
		return fmt.Sprintf("the node (version %d) reports no activation heights; these cases need a build of soqucoin main that reports those of witness version 6", version), ""
	case member == nil:
		return "", fmt.Sprintf("the node (version %d) reports no activation heights", version)
	}
	var printed map[string]json.RawMessage
	if err := json.Unmarshal(member, &printed); err != nil || printed == nil {
		return "", fmt.Sprintf("the node (version %d) prints activation_heights as %s, which is no object", version, member)
	}
	// The client's own reading of the member decides what a height is.
	var read rpc.ActivationHeights
	_ = read.UnmarshalJSON(member)
	for _, name := range v6Deployments {
		if h, ok := read[name]; !ok || h < 0 || h > from {
			return "", fmt.Sprintf("witness version 6 is not active at height %d: %s in %s", from, name, member)
		}
	}
	return "", ""
}

// needsWitnessV6 skips or fails the cases as v6Cases reads the node.
func (b *bench) needsWitnessV6(from int64) {
	b.t.Helper()
	raw, err := b.n.rpc.Call(ctx, "getblockchaininfo")
	if err != nil {
		b.t.Fatal(err)
	}
	// The member as printed: the client's reading turns a member that is no
	// object into nil, and that must not pass for a node that prints none.
	var chain struct {
		Heights json.RawMessage `json:"activation_heights"`
	}
	if err := json.Unmarshal(raw, &chain); err != nil {
		b.t.Fatalf("getblockchaininfo cannot be read: %s (%v)", raw, err)
	}
	raw, err = b.n.rpc.Call(ctx, "getnetworkinfo")
	if err != nil {
		b.t.Fatal(err)
	}
	// A pointer, so a reply without the member is not read as version 0.
	var network struct {
		Version *int64 `json:"version"`
	}
	if err := json.Unmarshal(raw, &network); err != nil || network.Version == nil {
		b.t.Fatalf("getnetworkinfo carries no version: %s (%v)", raw, err)
	}
	skip, fault := v6Cases(*network.Version, chain.Heights, from)
	if fault != "" {
		b.t.Fatal(fault)
	}
	if skip != "" {
		b.t.Skip(skip)
	}
}

// The reading of the node that decides between a run, a skip and a failure,
// held without a node: only a release from before the heights is skipped, and
// such a release is a reply with no member at all.
func TestTheCasesAreSkippedOnlyOnAReleaseFromBeforeTheHeights(t *testing.T) {
	const from = 10
	three := `{"p2wsh_dilithium":0,"dilithium_keyhash":0,"v6_controlflow":0}`
	cases := []struct {
		name        string
		version     int64
		member      string
		skip, fault bool
	}{
		{"a release with no member is skipped", lastVersionWithoutTheHeights, "", true, false},
		{"a release that reports the three runs them", lastVersionWithoutTheHeights, three, false, false},
		{"a later version with no member is at fault", lastVersionWithoutTheHeights + 1, "", false, true},
		{"a member printed as null is at fault", lastVersionWithoutTheHeights, "null", false, true},
		{"a member printed as an array is at fault", lastVersionWithoutTheHeights, "[]", false, true},
		{"a member printed as a string is at fault", lastVersionWithoutTheHeights, `"0"`, false, true},
		{"a member without one of the three is at fault", lastVersionWithoutTheHeights, `{"p2wsh_dilithium":0,"dilithium_keyhash":0}`, false, true},
		{"a height the client cannot read is at fault", lastVersionWithoutTheHeights, `{"p2wsh_dilithium":0,"dilithium_keyhash":0,"v6_controlflow":"0"}`, false, true},
		{"a negative height is at fault", lastVersionWithoutTheHeights, `{"p2wsh_dilithium":0,"dilithium_keyhash":0,"v6_controlflow":-1}`, false, true},
		{"a height above the first block of the cases is at fault", lastVersionWithoutTheHeights, `{"p2wsh_dilithium":0,"dilithium_keyhash":0,"v6_controlflow":11}`, false, true},
		{"a height at the first block of the cases runs them", lastVersionWithoutTheHeights, `{"p2wsh_dilithium":0,"dilithium_keyhash":0,"v6_controlflow":10}`, false, false},
		{"a node with no version is at fault, never skipped", 0, "", false, true},
	}
	for _, c := range cases {
		var member json.RawMessage
		if c.member != "" {
			member = json.RawMessage(c.member)
		}
		skip, fault := v6Cases(c.version, member, from)
		if (skip != "") != c.skip || (fault != "") != c.fault {
			t.Errorf("%s: skip %q, fault %q", c.name, skip, fault)
		}
	}
}

func TestTheFiveTransactionsOnRegtest(t *testing.T) {
	b := newBench(t)
	b.needsWitnessV6(b.n.height() + 1)
	info, err := b.n.rpc.Call(ctx, "getnetworkinfo")
	if err != nil {
		t.Fatal(err)
	}
	var ni struct {
		Subversion string `json:"subversion"`
	}
	json.Unmarshal(info, &ni)
	t.Logf("node %s on regtest, tip %d; %d shares, %d hashlocks, T1 %d, T2 %d, fee rate %d shors/vB",
		ni.Subversion, b.n.height(), shareCount, 16, delayT1, delayT2, feeRate)
	payL, payF := b.script(b.L.pay), b.script(b.F.pay)

	// Run A: the lock and the claim.
	t.Log("--- run A: the lock, the attacks on the lock output, the claim")
	a := b.newSwap(16)
	t.Logf("LOCK     %s in block %d, %d shors; lock script %d B, refund script %d B", a.lockOut.TxID, a.lockHeight, a.lockOut.Value, len(a.lock), len(a.refund))
	claim := b.draft(a.lockOut, finalSeq, payF, claimWitness(shapeSig(), b.L.pub, shapeSig(), b.F.pub, a.preF, a.lock))
	sigL, sigF := b.sign(claim, a.lock, b.L), b.sign(claim, a.lock, b.F)

	wrong := append([][]byte{}, a.preF...)
	wrong[3] = randomPreimage()
	b.refused("A1 the claim with one preimage that is no share", byHashlock, claim, claimWitness(sigL, b.L.pub, sigF, b.F.pub, wrong, a.lock), a.lockOut)
	long := append([][]byte{}, a.preF...)
	long[0] = append(bytes.Clone(a.preF[0]), 0x00)
	b.refused("A2 the claim with a preimage of 33 bytes", byHashlock, claim, claimWitness(sigL, b.L.pub, sigF, b.F.pub, long, a.lock), a.lockOut)
	b.refused("A3 the claim without the leader's signature", byKey, claim, claimWitness(sigF, b.F.pub, sigF, b.F.pub, a.preF, a.lock), a.lockOut)
	b.refused("A4 the claim's signatures in the branch with no preimage", byCSV, claim, refundWitness(sigL, b.L.pub, sigF, b.F.pub, a.lock), a.lockOut)
	b.refused("A5 the refund before T1, the tip at the lock's block", byBIP68, a.refundTx, a.refundWit, a.lockOut)
	b.refused("A6 the claim with 15 of the 16 preimages", byHashlock, claim, claimWitness(sigL, b.L.pub, sigF, b.F.pub, a.preF[:15], a.lock), a.lockOut)
	done := b.accepted("the claim", claim, claimWitness(sigL, b.L.pub, sigF, b.F.pub, a.preF, a.lock), a.lock)
	a.sF.recovered(t, b.minedPreimages(done.TxID, 4, 16))
	t.Log("         the leader reads the 16 preimages from the mined claim; one of them with the 48 opened shares gives the follower's key share, and it is the one behind the public share")
	if b.unspent(a.lockOut) {
		t.Fatal("the lock output is still unspent")
	}

	// Run B: the refund and the leader's refund spend.
	t.Log("--- run B: the refund, the attacks on the refund output, the refund spend")
	r := b.newSwap(16)
	t.Logf("LOCK     %s in block %d", r.lockOut.TxID, r.lockHeight)
	b.mineTo(r.lockHeight + delayT1 - 2)
	b.refused("B0 the refund one block early", byBIP68, r.refundTx, r.refundWit, r.lockOut)
	b.mineTo(r.lockHeight + delayT1 - 1)
	refundOut := b.accepted("the refund", r.refundTx, r.refundWit, r.lock)
	if refundOut.Height != r.lockHeight+delayT1 {
		t.Fatalf("the refund is in block %d, the lock in %d", refundOut.Height, r.lockHeight)
	}
	spend := b.draft(refundOut, finalSeq, payL, refundSpendWitness(shapeSig(), b.L.pub, r.preL, r.refund))
	sL := b.sign(spend, r.refund, b.L)
	wrongL := append([][]byte{}, r.preL...)
	wrongL[7] = randomPreimage()
	b.refused("B1 the refund spend with one preimage that is no share", byHashlock, spend, refundSpendWitness(sL, b.L.pub, wrongL, r.refund), refundOut)
	late := b.draft(refundOut, delayT2, payF, lateClaimWitness(shapeSig(), b.F.pub, r.refund))
	sLate := b.sign(late, r.refund, b.F)
	b.refused("B3 the follower's late claim before T2", byBIP68, late, lateClaimWitness(sLate, b.F.pub, r.refund), refundOut)
	grab := b.draft(refundOut, finalSeq, payF, refundSpendWitness(shapeSig(), b.F.pub, r.preL, r.refund))
	b.refused("B4 the follower in the leader's branch, the true preimages given", byKey, grab, refundSpendWitness(b.sign(grab, r.refund, b.F), b.F.pub, r.preL, r.refund), refundOut)
	spent := b.accepted("the refund spend", spend, refundSpendWitness(sL, b.L.pub, r.preL, r.refund), r.refund)
	r.sL.recovered(t, b.minedPreimages(spent.TxID, 2, 16))
	t.Log("         the follower reads the 16 preimages from the mined refund spend and recovers the leader's key share")

	// Run C: the refund and the follower's late claim.
	t.Log("--- run C: the refund left unspent by the leader, the follower's late claim")
	c := b.newSwap(16)
	t.Logf("LOCK     %s in block %d", c.lockOut.TxID, c.lockHeight)
	b.mineTo(c.lockHeight + delayT1 - 1)
	cOut := b.accepted("the refund", c.refundTx, c.refundWit, c.lock)
	lateC := b.draft(cOut, delayT2, payF, lateClaimWitness(shapeSig(), b.F.pub, c.refund))
	sLateC := b.sign(lateC, c.refund, b.F)
	b.mineTo(cOut.Height + delayT2 - 2)
	b.refused("C0 the late claim one block early", byBIP68, lateC, lateClaimWitness(sLateC, b.F.pub, c.refund), cOut)
	b.mineTo(cOut.Height + delayT2 - 1)
	steal := b.draft(cOut, delayT2, payL, lateClaimWitness(shapeSig(), b.L.pub, c.refund))
	b.refused("B2 the leader in the follower's branch after T2", byKey, steal, lateClaimWitness(b.sign(steal, c.refund, b.L), b.L.pub, c.refund), cOut)
	b.accepted("the follower's late claim", lateC, lateClaimWitness(sLateC, b.F.pub, c.refund), c.refund)

	// Run D: one hashlock more than relay allows in a script.
	t.Log("--- run D: 17 hashlocks")
	d := b.newSwap(17)
	claimD := b.draft(d.lockOut, finalSeq, payF, claimWitness(shapeSig(), b.L.pub, shapeSig(), b.F.pub, d.preF, d.lock))
	b.refused("D1 the claim of a lock script with 17 hashlocks", byRelay, claimD,
		claimWitness(b.sign(claimD, d.lock, b.L), b.L.pub, b.sign(claimD, d.lock, b.F), b.F.pub, d.preF, d.lock), d.lockOut)

	// Run E: one hashlock whose preimage is the key share itself.
	t.Log("--- run E: one hashlock, the preimage the key share itself")
	// E0 holds the size check alone: the hash is of the 33 bytes given, so
	// without OP_SIZE 32 the claim would pass. A2 cannot show it, since its
	// extra byte changes the hash as well.
	long33 := append(randomPreimage(), 0x00)
	e33 := lockScript([][32]byte{sha256.Sum256(long33)}, b.F.kh, b.L.kh, delayT1)
	e33Out := b.fund(e33)
	claim33 := b.draft(e33Out, finalSeq, payF, claimWitness(shapeSig(), b.L.pub, shapeSig(), b.F.pub, [][]byte{long33}, e33))
	b.refused("E0 the claim of a hashlock on 33 bytes, those 33 bytes given", byHashlock, claim33,
		claimWitness(b.sign(claim33, e33, b.L), b.L.pub, b.sign(claim33, e33, b.F), b.F.pub, [][]byte{long33}, e33), e33Out)
	x := randScalar()
	pre := [][]byte{be32(x)}
	e := lockScript([][32]byte{sha256.Sum256(pre[0])}, b.F.kh, b.L.kh, delayT1)
	eOut := b.fund(e)
	claimE := b.draft(eOut, finalSeq, payF, claimWitness(shapeSig(), b.L.pub, shapeSig(), b.F.pub, pre, e))
	doneE := b.accepted("the claim with one hashlock", claimE,
		claimWitness(b.sign(claimE, e, b.L), b.L.pub, b.sign(claimE, e, b.F), b.F.pub, pre, e), e)
	got := b.minedPreimages(doneE.TxID, 4, 1)
	if !bytes.Equal(got[0], pre[0]) {
		t.Fatal("the mined preimage is not the key share")
	}
	t.Log("         the mined preimage is the key share; the proof that binds its hash to the public share is not built")
}

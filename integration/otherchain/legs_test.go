//go:build integration

// Package otherchain_test drives the other chain's leg of a swap against a
// regtest node of Bitcoin Core, Litecoin Core and Dogecoin Core:
//
//	go test -tags integration ./integration/otherchain \
//	    -bitcoind /path/to/bitcoind -litecoind /path/to/litecoind -dogecoind /path/to/dogecoind
//
// Each flag defaults from BITCOIND, LITECOIND and DOGECOIND; a chain whose
// binary is not given is skipped. The node's own regtest wallet funds the
// contracts, as the tool in the field does; that wallet is a throwaway in a
// temporary directory.
//
// The attacks come first in each chain's run: every spend the contract or
// the node must refuse is sent, and the refusal is read from the node.
package otherchain_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

var binaries = map[otherchain.Chain]*string{
	otherchain.Bitcoin:  flag.String("bitcoind", os.Getenv("BITCOIND"), "path to bitcoind (Bitcoin Core 32.1)"),
	otherchain.Litecoin: flag.String("litecoind", os.Getenv("LITECOIND"), "path to litecoind (Litecoin Core 0.21.5.8)"),
	otherchain.Dogecoin: flag.String("dogecoind", os.Getenv("DOGECOIND"), "path to dogecoind (Dogecoin Core 1.14.9)"),
}

// cltvHeight is the first regtest height from which Litecoin and Dogecoin
// enforce CHECKLOCKTIMEVERIFY in a block (their chainparams.cpp, BIP65Height
// 1351). Bitcoin's is 1. Every run mines past it before any case.
const cltvHeight = 1351

// feePerKB is generous on all three, so no case fails for its fee.
const feePerKB = 1_000_000

type regtest struct {
	t     *testing.T
	chain otherchain.Chain
	p     otherchain.Params
	rpc   *rpc.Client
	cmd   *exec.Cmd
	dir   string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// start starts a regtest node of chain with the arguments every case uses
// and extra after them.
func start(t *testing.T, chain otherchain.Chain, extra ...string) *regtest {
	t.Helper()
	bin := *binaries[chain]
	if bin == "" {
		t.Skipf("set -%sd or %sD to run the %s cases", strings.TrimSuffix(string(chain), "coin")+"coin", strings.ToUpper(string(chain)), chain)
	}
	p, err := otherchain.ParamsFor(chain, otherchain.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rpcPort := freePort(t)
	args := []string{
		"-regtest", "-server", "-listen=0", "-dnsseed=0", "-printtoconsole=0", "-daemon=0", "-txindex=1",
		"-rpcuser=it", "-rpcpassword=it", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
		"-port=" + strconv.Itoa(freePort(t)), "-rpcport=" + strconv.Itoa(rpcPort), "-datadir=" + dir,
	}
	if chain != otherchain.Dogecoin {
		args = append(args, "-fallbackfee=0.0002")
	}
	if chain == otherchain.Litecoin {
		// Litecoin's regtest starts MWEB's deployment at genesis, and its
		// miner cannot build the first extension block without a peg-in
		// (bad-txns-vin-empty). The leg uses no MWEB, so it stays off
		// (NEVER_ACTIVE, src/consensus/params.h line 51 at v0.21.5.8).
		args = append(args, "-vbparams=mweb:-2:0")
	}
	args = append(args, extra...)
	cmd := exec.Command(bin, args...)
	logf, err := os.Create(filepath.Join(dir, "stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	r := &regtest{t: t, chain: chain, p: p, cmd: cmd, dir: dir,
		rpc: rpc.NewClient(fmt.Sprintf("http://127.0.0.1:%d", rpcPort), "it", "it", nil)}
	r.rpc.SetTimeout(5 * time.Minute) // mining a few hundred blocks takes longer than the default
	t.Cleanup(r.stop)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := r.rpc.Call(context.Background(), "getblockcount"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not answer within 90 s", chain)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if chain != otherchain.Dogecoin {
		r.call("createwallet", "it")
	}
	return r
}

func (r *regtest) stop() {
	r.rpc.Call(context.Background(), "stop")
	done := make(chan struct{})
	go func() { r.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		r.cmd.Process.Kill()
		<-done
	}
}

func (r *regtest) call(method string, params ...interface{}) json.RawMessage {
	r.t.Helper()
	out, err := r.rpc.Call(context.Background(), method, params...)
	if err != nil {
		r.t.Fatalf("%s %s: %v", r.chain, method, err)
	}
	return out
}

func (r *regtest) height() int64 {
	r.t.Helper()
	var h int64
	if err := json.Unmarshal(r.call("getblockcount"), &h); err != nil {
		r.t.Fatal(err)
	}
	return h
}

// mine mines n blocks to the wallet, in steps the node accepts in one call.
func (r *regtest) mine(n int64) {
	r.t.Helper()
	var addr string
	json.Unmarshal(r.call("getnewaddress"), &addr)
	for n > 0 {
		step := min(n, 200)
		r.call("generatetoaddress", step, addr)
		n -= step
	}
}

func (r *regtest) mineTo(height int64) {
	r.t.Helper()
	if h := r.height(); h < height {
		r.mine(height - h)
	}
}

// send sends raw and returns the node's error, if any.
func (r *regtest) send(t *otherchain.Tx) error {
	r.t.Helper()
	raw, err := t.Bytes()
	if err != nil {
		r.t.Fatal(err)
	}
	_, err = r.rpc.Call(context.Background(), "sendrawtransaction", hex.EncodeToString(raw))
	return err
}

// refused requires the node to have refused a spend for the given reason.
func refused(t *testing.T, err error, reason string) {
	t.Helper()
	var e *rpc.Error
	if !errors.As(err, &e) {
		t.Fatalf("want the node to refuse with %q; got %v", reason, err)
	}
	if !strings.Contains(e.Message, reason) {
		t.Fatalf("want the node to refuse with %q; got %q", reason, e.Message)
	}
}

func key(t *testing.T, b byte) otherchain.Key {
	t.Helper()
	seed := make([]byte, 32)
	seed[31] = b
	seed[0] = 0x11
	k, err := otherchain.NewKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func secretOf(b byte, n int) []byte {
	s := make([]byte, n)
	for i := range s {
		s[i] = b ^ byte(i)
	}
	return s
}

func push(b []byte) []byte {
	switch {
	case len(b) < 0x4c:
		return append([]byte{byte(len(b))}, b...)
	case len(b) <= 0xff:
		return append([]byte{0x4c, byte(len(b))}, b...)
	default:
		return append([]byte{0x4d, byte(len(b)), byte(len(b) >> 8)}, b...)
	}
}

// spend builds a one-input, one-output spend of lock by hand, signed by k,
// with the given branch items between the public key and the contract. It
// is how the attacks build what the package refuses to.
func spend(t *testing.T, lock otherchain.Lock, k otherchain.Key, branch [][]byte, lockTime, sequence uint32, payTo []byte) *otherchain.Tx {
	t.Helper()
	contract, err := lock.Contract.Script()
	if err != nil {
		t.Fatal(err)
	}
	tx := &otherchain.Tx{
		Version:  2,
		Inputs:   []otherchain.TxIn{{Prev: lock.OutPoint, Sequence: sequence}},
		Outputs:  []otherchain.TxOut{{Value: lock.Value - 1_000_000, Script: payTo}},
		LockTime: lockTime,
	}
	digest, err := otherchain.SignatureHash(tx, 0, contract)
	if err != nil {
		t.Fatal(err)
	}
	sig := k.Sign(digest)
	script := append(push(sig), push(k.PublicKey())...)
	for _, item := range branch {
		if len(item) == 0 {
			script = append(script, 0x00)
		} else if len(item) == 1 && item[0] == 1 {
			script = append(script, 0x51)
		} else {
			script = append(script, push(item)...)
		}
	}
	tx.Inputs[0].ScriptSig = append(script, push(contract)...)
	return tx
}

// highS returns tx with the S of its one signature replaced by N-S.
func highS(t *testing.T, tx *otherchain.Tx) *otherchain.Tx {
	t.Helper()
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	s := tx.Inputs[0].ScriptSig
	sigLen := int(s[0])
	sig := s[1 : 1+sigLen]
	rLen := int(sig[3])
	sStart := 4 + rLen + 2
	sLen := int(sig[4+rLen+1])
	sv := new(big.Int).SetBytes(sig[sStart : sStart+sLen])
	hi := new(big.Int).Sub(n, sv).Bytes()
	if hi[0]&0x80 != 0 {
		hi = append([]byte{0}, hi...)
	}
	der := append([]byte{}, sig[2:4+rLen]...)
	der = append(der, 0x02, byte(len(hi)))
	der = append(der, hi...)
	der = append([]byte{0x30, byte(len(der))}, der...)
	der = append(der, sig[len(sig)-1])
	out := *tx
	out.Inputs = []otherchain.TxIn{tx.Inputs[0]}
	out.Inputs[0].ScriptSig = append(push(der), s[1+sigLen:]...)
	return &out
}

// inclusion is the fewest blocks Redeem allows a claim on chain to get into
// a block: lockpair's floor for the chain.
func inclusion(chain otherchain.Chain) int64 {
	return lockpair.MinInclusion(lockpair.Chain(chain))
}

func payTo(t *testing.T, k otherchain.Key) []byte {
	t.Helper()
	h := k.KeyHash()
	return append(append([]byte{0x76, 0xa9, 0x14}, h[:]...), 0x88, 0xac)
}

func TestLegs(t *testing.T) {
	for _, chain := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		t.Run(string(chain), func(t *testing.T) { runChain(t, chain) })
	}
}

func runChain(t *testing.T, chain otherchain.Chain) {
	r := start(t, chain)
	ctx := context.Background()
	r.mineTo(cltvHeight + 100)

	claimKey, refundKey := key(t, 1), key(t, 2)
	depth := otherchain.MinDepth(chain)
	const amount = 10_000_000_000

	// The initiator's lock, claimed in the end; every attack on the claim
	// branch is sent against it first. It leaves room to claim after the
	// audit: MinDepth + 20 blocks, against the MinDepth + lockpair.MinInclusion
	// Redeem keeps.
	lockAt := uint32(r.height() + 2*depth + 20)
	secret := otherchain.NewSecret()
	lock, err := otherchain.Initiate(ctx, r.rpc, r.p, secret, claimKey.KeyHash(), refundKey.KeyHash(), amount, lockAt, nil)
	if err != nil {
		t.Fatalf("initiate: %v", err)
	}

	// The wallet's funding, in the witness form on Bitcoin and Litecoin,
	// reads back to the identifier the node gave.
	t.Run("the funding reads back to the node's identifier", func(t *testing.T) {
		var raw string
		json.Unmarshal(r.call("getrawtransaction", lock.OutPoint.TxID), &raw)
		b, _ := hex.DecodeString(raw)
		tx, err := otherchain.ParseTx(b)
		if err != nil {
			t.Fatal(err)
		}
		if id, _ := tx.ID(); id != lock.OutPoint.TxID {
			t.Fatalf("read back as %s, sent as %s", id, lock.OutPoint.TxID)
		}
	})

	t.Run("audit below the depth is refused", func(t *testing.T) {
		r.mine(depth - 1)
		if _, err := otherchain.Audit(ctx, r.rpc, r.p, lock.Contract, amount, lock.OutPoint, 1); !errors.Is(err, otherchain.ErrShallow) {
			t.Fatalf("got %v, want ErrShallow", err)
		}
	})
	r.mine(1)

	t.Run("audit of another contract is refused", func(t *testing.T) {
		for name, mutate := range map[string]func(*otherchain.Contract){
			"hash":   func(c *otherchain.Contract) { c.SecretHash[0] ^= 1 },
			"key":    func(c *otherchain.Contract) { c.ClaimKeyHash[0] ^= 1 },
			"height": func(c *otherchain.Contract) { c.LockTime++ },
		} {
			want := lock.Contract
			mutate(&want)
			if _, err := otherchain.Audit(ctx, r.rpc, r.p, want, amount, lock.OutPoint, 1); !errors.Is(err, otherchain.ErrWrongScript) {
				t.Errorf("%s: got %v, want ErrWrongScript", name, err)
			}
		}
		if _, err := otherchain.Audit(ctx, r.rpc, r.p, lock.Contract, amount+1, lock.OutPoint, 1); !errors.Is(err, otherchain.ErrAmount) {
			t.Errorf("amount: got %v, want ErrAmount", err)
		}
	})

	t.Run("a node of another chain or network is refused", func(t *testing.T) {
		others := map[otherchain.Chain]otherchain.Chain{otherchain.Bitcoin: otherchain.Litecoin, otherchain.Litecoin: otherchain.Dogecoin, otherchain.Dogecoin: otherchain.Bitcoin}
		for _, wrong := range []struct {
			chain   otherchain.Chain
			network otherchain.Network
		}{{others[chain], otherchain.Regtest}, {chain, otherchain.Mainnet}, {chain, otherchain.Testnet}} {
			p, err := otherchain.ParamsFor(wrong.chain, wrong.network)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := otherchain.Audit(ctx, r.rpc, p, lock.Contract, amount, lock.OutPoint, 1); !errors.Is(err, otherchain.ErrWrongChain) {
				t.Errorf("%s %s: got %v, want ErrWrongChain", wrong.chain, wrong.network, err)
			}
		}
	})

	audited, err := otherchain.Audit(ctx, r.rpc, r.p, lock.Contract, amount, lock.OutPoint, 1)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}

	t.Run("a wrong 32-byte secret is refused", func(t *testing.T) {
		tx := spend(t, audited, claimKey, [][]byte{secretOf(0x5a, 32), {1}}, 0, 0xfffffffe, payTo(t, claimKey))
		refused(t, r.send(tx), "OP_EQUALVERIFY")
	})

	t.Run("a claim signed by the refund key is refused", func(t *testing.T) {
		tx := spend(t, audited, refundKey, [][]byte{secret[:], {1}}, 0, 0xfffffffe, payTo(t, refundKey))
		refused(t, r.send(tx), "OP_EQUALVERIFY")
	})

	t.Run("a refund before the lock height is refused", func(t *testing.T) {
		before, err := otherchain.BuildRefund(r.p, audited, refundKey, payTo(t, refundKey), feePerKB)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, r.send(before), "non-final")
		if _, err := otherchain.Refund(ctx, r.rpc, r.p, audited, refundKey, payTo(t, refundKey), feePerKB, nil); !errors.Is(err, otherchain.ErrLocked) {
			t.Fatalf("Refund before the lock height: got %v, want ErrLocked", err)
		}
	})

	claim, err := otherchain.BuildClaim(r.p, audited, secret, claimKey, payTo(t, claimKey), feePerKB)
	if err != nil {
		t.Fatalf("build claim: %v", err)
	}

	t.Run("a claim with a high-S signature is refused", func(t *testing.T) {
		refused(t, r.send(highS(t, claim)), "S value is unnecessarily high")
	})

	t.Run("the claim, then the secret from it", func(t *testing.T) {
		txid, err := otherchain.Redeem(ctx, r.rpc, r.p, audited, secret, claimKey, payTo(t, claimKey), feePerKB, inclusion(chain), nil)
		if err != nil {
			t.Fatalf("redeem: %v", err)
		}
		if id, _ := claim.ID(); id != txid {
			t.Fatalf("the node's id %s is not the built claim's %s", txid, id)
		}
		r.mine(1)
		got, err := otherchain.ExtractSecret(ctx, r.rpc, r.p, txid, audited)
		if err != nil || got != secret {
			t.Fatalf("extract: got %x, %v", got, err)
		}
	})

	// The participant's lock on a hash of a 33-byte secret: the size check
	// refuses the claim that opens it.
	t.Run("a secret of another length is refused", func(t *testing.T) {
		long := secretOf(0x33, 33)
		l, err := otherchain.Participate(ctx, r.rpc, r.p, sha256.Sum256(long), claimKey.KeyHash(), refundKey.KeyHash(), amount, uint32(r.height()+depth+40), farInitiator(), nil)
		if err != nil {
			t.Fatalf("participate: %v", err)
		}
		r.mine(1)
		tx := spend(t, l, claimKey, [][]byte{long, {1}}, 0, 0xfffffffe, payTo(t, claimKey))
		refused(t, r.send(tx), "OP_EQUALVERIFY")
	})

	// The third lock is audited 5 blocks before its lock height, inside the
	// margin a claim needs: Redeem refuses it, and it ends in the refund.
	t.Run("the refund at the first height it is valid", func(t *testing.T) {
		var s [32]byte
		copy(s[:], secretOf(0x44, 32))
		mine := uint32(r.height() + depth + 5)
		l, err := otherchain.Participate(ctx, r.rpc, r.p, sha256.Sum256(s[:]), claimKey.KeyHash(), refundKey.KeyHash(), amount, mine, farInitiator(), nil)
		if err != nil {
			t.Fatalf("participate: %v", err)
		}
		r.mine(depth)
		l, err = otherchain.Audit(ctx, r.rpc, r.p, l.Contract, amount, l.OutPoint, 1)
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if _, err := otherchain.Redeem(ctx, r.rpc, r.p, l, s, claimKey, payTo(t, claimKey), feePerKB, inclusion(chain), nil); !errors.Is(err, otherchain.ErrLockTooNear) {
			t.Fatalf("a claim %d blocks before the lock height: got %v, want ErrLockTooNear", int64(mine)-r.height(), err)
		}
		if _, err := otherchain.Audit(ctx, r.rpc, r.p, l.Contract, amount, l.OutPoint, 1); err != nil {
			t.Fatalf("the output after the refused claim, mempool included: %v", err)
		}
		lower := spend(t, l, refundKey, [][]byte{{}}, uint32(r.height()), 0xfffffffd, payTo(t, refundKey))
		refused(t, r.send(lower), "Locktime requirement not satisfied")
		r.mineTo(int64(mine) - 1) // the next block is at the lock height
		before, err := otherchain.BuildRefund(r.p, l, refundKey, payTo(t, refundKey), feePerKB)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, r.send(before), "non-final")
		if _, err := otherchain.Refund(ctx, r.rpc, r.p, l, refundKey, payTo(t, refundKey), feePerKB, nil); !errors.Is(err, otherchain.ErrLocked) {
			t.Fatalf("one block early: got %v, want ErrLocked", err)
		}
		r.mine(1)
		if _, err := otherchain.Refund(ctx, r.rpc, r.p, l, refundKey, payTo(t, refundKey), feePerKB, nil); err != nil {
			t.Fatalf("refund at the lock height: %v", err)
		}
		r.mine(1)
		if _, err := otherchain.Audit(ctx, r.rpc, r.p, l.Contract, amount, l.OutPoint, 1); !errors.Is(err, otherchain.ErrSpent) {
			t.Fatalf("audit after the refund: got %v, want ErrSpent", err)
		}
	})
}

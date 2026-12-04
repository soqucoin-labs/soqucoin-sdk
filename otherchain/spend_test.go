package otherchain

import (
	"bytes"
	"crypto/sha256"
	"math"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const testRate = 10_001 // base units per 1,000 bytes; not a multiple of 1,000, so the fee rounds

type fixture struct {
	p             Params
	claim, refund Key
	secret        [32]byte
	lock          Lock
	contract      []byte
	payTo         []byte
}

func newFixture(t *testing.T, chain Chain) fixture {
	t.Helper()
	p, err := ParamsFor(chain, Regtest)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := NewKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	refund, err := NewKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	copy(secret[:], bytes.Repeat([]byte{0x5e}, 32))
	c := Contract{
		SecretHash:    sha256.Sum256(secret[:]),
		ClaimKeyHash:  claim.KeyHash(),
		RefundKeyHash: refund.KeyHash(),
		LockTime:      1_500,
		LockUnit:      Height,
	}
	script, err := c.Script()
	if err != nil {
		t.Fatal(err)
	}
	h := claim.KeyHash()
	return fixture{
		p: p, claim: claim, refund: refund, secret: secret, contract: script,
		lock:  Lock{Contract: c, OutPoint: OutPoint{TxID: strings.Repeat("ab", 32), Index: 1}, Value: 100_000_000},
		payTo: append(append([]byte{opDup, opHash160, 20}, h[:]...), opEqualVerify, opCheckSig),
	}
}

// pushes splits a scriptSig into its items, OP_0 and OP_1 as one-byte
// markers, for the layout checks below.
func pushes(t *testing.T, s []byte) [][]byte {
	t.Helper()
	var items [][]byte
	for i := 0; i < len(s); {
		op := s[i]
		i++
		switch {
		case op == op0 || op == op1:
			items = append(items, []byte{op})
		case op < opPushData1:
			items = append(items, s[i:i+int(op)])
			i += int(op)
		case op == opPushData1:
			n := int(s[i])
			items = append(items, s[i+1:i+1+n])
			i += 1 + n
		default:
			t.Fatalf("opcode %#x in a scriptSig", op)
		}
	}
	return items
}

// checkSpend checks what both spends share: one input and one output, the
// signature over SignatureHash with the contract as the script code, by
// the key, and the fee from the size with a 73-byte signature.
func checkSpend(t *testing.T, f fixture, tx *Tx, k Key, items [][]byte) {
	t.Helper()
	if tx.Version != 2 || len(tx.Inputs) != 1 || len(tx.Outputs) != 1 {
		t.Fatalf("shape: %+v", tx)
	}
	if tx.Inputs[0].Prev != f.lock.OutPoint || !bytes.Equal(tx.Outputs[0].Script, f.payTo) {
		t.Fatalf("outpoint or payee: %+v", tx)
	}
	if !bytes.Equal(items[1], k.PublicKey()) || !bytes.Equal(items[len(items)-1], f.contract) {
		t.Fatalf("the public key or the contract is not where it belongs")
	}
	sig := items[0]
	digest, err := SignatureHash(tx, 0, f.contract)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ecdsa.ParseDERSignature(sig[:len(sig)-1])
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := secp256k1.ParsePubKey(k.PublicKey())
	if sig[len(sig)-1] != sigHashAll || !parsed.Verify(digest[:], pub) {
		t.Fatal("the signature is not the key's over the legacy digest with SIGHASH_ALL")
	}
	raw, _ := tx.Bytes()
	size := int64(len(raw) - len(sig) + sigSlot)
	fee := (size*testRate + 999) / 1000
	if tx.Outputs[0].Value != f.lock.Value-fee {
		t.Fatalf("output %d, want %d less a fee of %d for %d bytes", tx.Outputs[0].Value, f.lock.Value, fee, size)
	}
}

func TestBuildClaimLayout(t *testing.T) {
	f := newFixture(t, Bitcoin)
	tx, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	if tx.LockTime != 0 || tx.Inputs[0].Sequence != 0xfffffffe {
		t.Fatalf("lock time %d, sequence %#x", tx.LockTime, tx.Inputs[0].Sequence)
	}
	items := pushes(t, tx.Inputs[0].ScriptSig)
	if len(items) != 5 || !bytes.Equal(items[2], f.secret[:]) || !bytes.Equal(items[3], []byte{op1}) {
		t.Fatalf("scriptSig is not <sig> <pubkey> <secret> OP_1 <contract>: %x", tx.Inputs[0].ScriptSig)
	}
	checkSpend(t, f, tx, f.claim, items)
	got, err := SecretFromScriptSig(tx.Inputs[0].ScriptSig, f.lock.Contract.SecretHash)
	if err != nil || got != f.secret {
		t.Fatalf("the claim does not yield its secret: %v", err)
	}
}

func TestBuildRefundLayout(t *testing.T) {
	f := newFixture(t, Litecoin)
	tx, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	if tx.LockTime != f.lock.Contract.LockTime || tx.Inputs[0].Sequence != 0xfffffffd {
		t.Fatalf("lock time %d, sequence %#x", tx.LockTime, tx.Inputs[0].Sequence)
	}
	items := pushes(t, tx.Inputs[0].ScriptSig)
	if len(items) != 4 || !bytes.Equal(items[2], []byte{op0}) {
		t.Fatalf("scriptSig is not <sig> <pubkey> OP_0 <contract>: %x", tx.Inputs[0].ScriptSig)
	}
	checkSpend(t, f, tx, f.refund, items)
}

func TestSpendsRefuseTheWrongKeyOrSecret(t *testing.T) {
	f := newFixture(t, Bitcoin)
	if _, err := BuildClaim(f.p, f.lock, f.secret, f.refund, f.payTo, testRate); err == nil {
		t.Error("a claim by the refund key was built")
	}
	if _, err := BuildRefund(f.p, f.lock, f.claim, f.payTo, testRate); err == nil {
		t.Error("a refund by the claim key was built")
	}
	wrong := f.secret
	wrong[0] ^= 1
	if _, err := BuildClaim(f.p, f.lock, wrong, f.claim, f.payTo, testRate); err == nil {
		t.Error("a claim with a wrong secret was built")
	}
	if _, err := BuildRefund(f.p, f.lock, Key{}, f.payTo, testRate); err == nil {
		t.Error("a refund by a zero Key was built")
	}
}

func TestSpendsRefuseBadInputs(t *testing.T) {
	f := newFixture(t, Bitcoin)
	unix := f.lock
	unix.Contract.LockUnit = UnixTime
	unix.Contract.LockTime = 1_700_000_000
	zeroLock := f.lock
	zeroLock.Contract.LockTime = 0
	badID := f.lock
	badID.OutPoint.TxID = "ab"
	for name, c := range map[string]struct {
		p     Params
		l     Lock
		payTo []byte
		rate  int64
	}{
		"zero Params":           {Params{}, f.lock, f.payTo, testRate},
		"a lock to a time":      {f.p, unix, f.payTo, testRate},
		"a lock height of 0":    {f.p, zeroLock, f.payTo, testRate},
		"no payee script":       {f.p, f.lock, nil, testRate},
		"a fee rate of 0":       {f.p, f.lock, f.payTo, 0},
		"a negative fee rate":   {f.p, f.lock, f.payTo, -1},
		"a fee rate that wraps": {f.p, f.lock, f.payTo, math.MaxInt64 / 100},
		"a bad outpoint":        {f.p, badID, f.payTo, testRate},
	} {
		if _, err := BuildRefund(c.p, c.l, f.refund, c.payTo, c.rate); err == nil {
			t.Errorf("%s: a refund was built", name)
		}
	}
}

// Each chain's floor is the least a spend may pay out: a value that leaves
// exactly the floor after the fee is built, one unit less is refused.
func TestSpendsHoldTheChainsFloor(t *testing.T) {
	for chain, floor := range map[Chain]int64{Bitcoin: 546, Litecoin: 5_460, Dogecoin: 1_000_000} {
		f := newFixture(t, chain)
		tx, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
		if err != nil {
			t.Fatal(err)
		}
		fee := f.lock.Value - tx.Outputs[0].Value
		f.lock.Value = floor + fee
		if _, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate); err != nil {
			t.Errorf("%s: the floor itself refused: %v", chain, err)
		}
		f.lock.Value--
		if _, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate); err == nil {
			t.Errorf("%s: one unit below the floor was built", chain)
		}
		// A value below the fee must not wrap into a large output.
		f.lock.Value = math.MinInt64
		if _, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate); err == nil {
			t.Errorf("%s: a negative value was built", chain)
		}
	}
}

func TestMinDepth(t *testing.T) {
	for chain, want := range map[Chain]int64{Bitcoin: 6, Litecoin: 12, Dogecoin: 60, "dash": math.MaxInt64} {
		if got := MinDepth(chain); got != want {
			t.Errorf("%s: %d, want %d", chain, got, want)
		}
	}
}

func TestPushDataIsMinimal(t *testing.T) {
	if got := pushData(make([]byte, 75)); got[0] != 75 || len(got) != 76 {
		t.Errorf("75 bytes: %x", got[:2])
	}
	if got := pushData(make([]byte, 76)); got[0] != opPushData1 || got[1] != 76 || len(got) != 78 {
		t.Errorf("76 bytes: %x", got[:2])
	}
}

// A witness program is anyone-can-spend where no node enforces it. Dogecoin
// enforces none, so it refuses every one as the payee. Bitcoin and Litecoin
// enforce version 0 and version 1 of 32 bytes, and refuse the rest: versions
// 2 to 16, and version 1 of another length, the anchor form included. A
// version 0 program of other than 20 or 32 bytes can never be spent, and is
// refused on every chain.
func TestSpendsRefuseAWitnessPayeeWhereThereIsNoWitness(t *testing.T) {
	h := make([]byte, 20)
	enforced := map[string][]byte{
		"version 0, 20 bytes": append([]byte{op0, 20}, h...),
		"version 1, 32 bytes": append([]byte{op1, 32}, make([]byte, 32)...),
		"version 0, 32 bytes": append([]byte{op0, 32}, make([]byte, 32)...),
	}
	unenforced := map[string][]byte{
		"version 16, 2 bytes":        {op16, 2, 0, 0},
		"version 2, 32 bytes":        append([]byte{op1 + 1, 32}, make([]byte, 32)...),
		"version 1, 20 bytes":        append([]byte{op1, 20}, h...),
		"version 1, 33 bytes":        append([]byte{op1, 33}, make([]byte, 33)...),
		"version 1, the anchor form": {op1, 2, 0x4e, 0x73},
		"version 16, 40 bytes":       append([]byte{op16, 40}, make([]byte, 40)...),
		"version 0, 40 bytes":        append([]byte{op0, 40}, make([]byte, 40)...),
		"version 0, 21 bytes":        append([]byte{op0, 21}, make([]byte, 21)...),
		"version 0, 31 bytes":        append([]byte{op0, 31}, make([]byte, 31)...),
	}
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		for name, payTo := range enforced {
			_, err := BuildRefund(f.p, f.lock, f.refund, payTo, testRate)
			if chain == Dogecoin && err == nil {
				t.Errorf("%s, %s: built", chain, name)
			}
			if chain != Dogecoin && err != nil {
				t.Errorf("%s, %s: %v", chain, name, err)
			}
		}
		for name, payTo := range unenforced {
			if _, err := BuildRefund(f.p, f.lock, f.refund, payTo, testRate); err == nil {
				t.Errorf("%s, %s: built", chain, name)
			}
			if _, err := BuildClaim(f.p, f.lock, f.secret, f.claim, payTo, testRate); err == nil {
				t.Errorf("%s, %s: claim built", chain, name)
			}
		}
	}
	for name, script := range map[string][]byte{
		"a key hash":             newFixture(t, Dogecoin).payTo,
		"one byte of program":    {op0, 1, 0},
		"41 bytes of program":    append([]byte{op0, 41}, make([]byte, 41)...),
		"a push length too long": {op0, 3, 0, 0},
		"OP_1NEGATE":             {op1Negate, 2, 0, 0},
		"OP_PUSHDATA1":           {opPushData1, 2, 0, 0},
	} {
		if isWitnessProgram(script) {
			t.Errorf("%s: read as a witness program", name)
		}
	}
	doge := newFixture(t, Dogecoin)
	if _, err := BuildRefund(doge.p, doge.lock, doge.refund, doge.payTo, testRate); err != nil {
		t.Errorf("Dogecoin, a key hash: %v", err)
	}
}

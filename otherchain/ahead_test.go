package otherchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// aheadRate is a rate every one of the three chains takes.
const aheadRate = 1_000_000

func (f fixture) ahead(t *testing.T) *Tx {
	t.Helper()
	tx, err := BuildClaimAhead(f.p, f.lock, f.claim, f.payTo, testRate)
	if err != nil {
		t.Fatalf("BuildClaimAhead: %v", err)
	}
	return tx
}

// signAs signs tx with k over the script code given and writes the scriptSig
// of a claim signed ahead around it.
func (f fixture) signAs(t *testing.T, tx *Tx, k Key, scriptCode []byte) {
	t.Helper()
	digest, err := SignatureHash(tx, 0, scriptCode)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].ScriptSig = scriptSig(k.Sign(digest), k.PublicKey(), []byte{op0, op1}, f.contract)
}

func TestAddSecretRefusesWhatIsNotTheSecret(t *testing.T) {
	f := newFixture(t, Bitcoin)
	tx := f.ahead(t)
	wrong := f.secret
	wrong[31] ^= 1
	for name, secret := range map[string][]byte{
		"one bit changed": wrong[:],
		"no secret":       nil,
		"31 bytes":        f.secret[:31],
		"33 bytes":        append(bytes.Clone(f.secret[:]), 0),
		"32 zero bytes":   make([]byte, 32),
		"the hash itself": f.lock.Contract.SecretHash[:],
	} {
		got, err := AddSecret(tx, f.lock, secret)
		if !errors.Is(err, ErrWrongSecret) || got != nil {
			t.Errorf("%s: got %v, %v; want ErrWrongSecret and no claim", name, got, err)
		}
	}
	l := f.lock
	l.Contract.SecretHash = sha256.Sum256(f.secret[:31])
	if _, err := AddSecret(tx, l, f.secret[:31]); !errors.Is(err, ErrWrongSecret) {
		t.Errorf("a preimage of 31 bytes: got %v, want ErrWrongSecret", err)
	}
}

func TestAddSecretRefusesEachOtherCopy(t *testing.T) {
	f := newFixture(t, Bitcoin)
	other := f.lock.Contract
	other.LockTime++
	otherScript, err := other.Script()
	if err != nil {
		t.Fatal(err)
	}
	resign := func(change func(tx *Tx)) func(tx *Tx) {
		return func(tx *Tx) { change(tx); f.signAs(t, tx, f.claim, f.contract) }
	}
	// with writes the scriptSig again from its parts after a change to them.
	with := func(change func(sig, pub, branch, contract *[]byte)) func(tx *Tx) {
		return func(tx *Tx) {
			items := pushes(t, tx.Inputs[0].ScriptSig)
			sig, pub, branch, contract := bytes.Clone(items[0]), bytes.Clone(items[1]), []byte{op0, op1}, f.contract
			change(&sig, &pub, &branch, &contract)
			tx.Inputs[0].ScriptSig = scriptSig(sig, pub, branch, contract)
		}
	}
	// highS gives the signature its other S, which verifies as well.
	highS := func(sig []byte) []byte {
		n := int(sig[3])
		var s secp256k1.ModNScalar
		s.SetByteSlice(sig[6+n : len(sig)-1])
		b := s.Negate().Bytes()
		high := append([]byte{0}, b[:]...)
		out := append([]byte{0x30, byte(4 + n + len(high))}, sig[2:4+n]...)
		return append(append(append(out, 2, byte(len(high))), high...), sigHashAll)
	}

	for name, change := range map[string]func(tx *Tx){
		"the signature pushed in two bytes": func(tx *Tx) {
			tx.Inputs[0].ScriptSig = append([]byte{opPushData1}, tx.Inputs[0].ScriptSig...)
		},
		"a second output, signed": resign(func(tx *Tx) {
			tx.Outputs[0].Value -= 1000
			tx.Outputs = append(tx.Outputs, TxOut{Value: 1000, Script: f.payTo})
		}),
		"no output, signed":                              resign(func(tx *Tx) { tx.Outputs = nil }),
		"more paid than the output holds, signed":        resign(func(tx *Tx) { tx.Outputs[0].Value = f.lock.Value + 1 }),
		"nothing paid, signed":                           resign(func(tx *Tx) { tx.Outputs[0].Value = 0 }),
		"a negative amount, signed":                      resign(func(tx *Tx) { tx.Outputs[0].Value = -1 }),
		"another transaction's output, signed":           resign(func(tx *Tx) { tx.Inputs[0].Prev.TxID = strings.Repeat("ac", 32) }),
		"another output of the transaction, signed":      resign(func(tx *Tx) { tx.Inputs[0].Prev.Index++ }),
		"another version, signed":                        resign(func(tx *Tx) { tx.Version = 1 }),
		"a lock time, signed":                            resign(func(tx *Tx) { tx.LockTime = 1 }),
		"another sequence, signed":                       resign(func(tx *Tx) { tx.Inputs[0].Sequence = refundSequence }),
		"no identifier":                                  func(tx *Tx) { tx.Inputs[0].Prev.TxID = "zz" },
		"a second input":                                 func(tx *Tx) { tx.Inputs = append(tx.Inputs, tx.Inputs[0]) },
		"no input":                                       func(tx *Tx) { tx.Inputs = nil },
		"another contract's script":                      with(func(_, _, _, c *[]byte) { *c = otherScript }),
		"the place already holds the secret":             with(func(_, _, b, _ *[]byte) { *b = append(pushData(f.secret[:]), op1) }),
		"the place filled twice":                         with(func(_, _, b, _ *[]byte) { *b = append(append(pushData(f.secret[:]), pushData(f.secret[:])...), op1) }),
		"the secret beside the empty place":              with(func(_, _, b, _ *[]byte) { *b = append(pushData(f.secret[:]), op0, op1) }),
		"two empty places":                               with(func(_, _, b, _ *[]byte) { *b = []byte{op0, op0, op1} }),
		"no place for the secret":                        with(func(_, _, b, _ *[]byte) { *b = []byte{op1} }),
		"the empty place written in two bytes":           with(func(_, _, b, _ *[]byte) { *b = []byte{opPushData1, 0, op1} }),
		"the refund's selector":                          with(func(_, _, b, _ *[]byte) { *b = []byte{op0, op0} }),
		"another hash type":                              with(func(s, _, _, _ *[]byte) { (*s)[len(*s)-1] = 2 }),
		"a signature of the hash type alone":             with(func(s, _, _, _ *[]byte) { *s = []byte{0x30, sigHashAll} }),
		"no signature":                                   with(func(s, _, _, _ *[]byte) { *s = nil }),
		"the higher S":                                   with(func(s, _, _, _ *[]byte) { *s = highS(*s) }),
		"a key the contract does not name":               with(func(_, k, _, _ *[]byte) { *k = f.refund.PublicKey() }),
		"a byte after the contract":                      func(tx *Tx) { tx.Inputs[0].ScriptSig = append(tx.Inputs[0].ScriptSig, op1) },
		"a scriptSig cut short":                          func(tx *Tx) { s := tx.Inputs[0].ScriptSig; tx.Inputs[0].ScriptSig = s[:len(s)-1] },
		"an output changed after signing":                func(tx *Tx) { tx.Outputs[0].Value-- },
		"signed by the refund key":                       func(tx *Tx) { f.signAs(t, tx, f.refund, f.contract) },
		"another contract signed, the right one written": func(tx *Tx) { f.signAs(t, tx, f.claim, otherScript) },
	} {
		tx := f.ahead(t)
		change(tx)
		if got, err := AddSecret(tx, f.lock, f.secret[:]); !errors.Is(err, ErrClaimForm) || got != nil {
			t.Errorf("%s: got %v, want ErrClaimForm and no claim", name, err)
		}
	}
	// AddSecret would refuse it later as well, so the check is read itself.
	two := f.ahead(t)
	resign(func(tx *Tx) { tx.Outputs = append(tx.Outputs, TxOut{Value: 1000, Script: f.payTo}) })(two)
	if err := verifyClaim(two, f.lock, nil); !errors.Is(err, ErrClaimForm) {
		t.Errorf("a second output read by verifyClaim: %v", err)
	}
	timed := f.lock
	timed.Contract.LockUnit, timed.Contract.LockTime = UnixTime, 1_800_000_000
	if _, err := AddSecret(f.ahead(t), timed, f.secret[:]); !errors.Is(err, ErrNotHeight) {
		t.Errorf("a lock to a time: got %v, want ErrNotHeight", err)
	}
	if _, err := AddSecret(nil, f.lock, f.secret[:]); !errors.Is(err, ErrClaimForm) {
		t.Errorf("no copy: %v", err)
	}
	for name, change := range map[string]func(l *Lock){
		"the lock's identifier is none": func(l *Lock) { l.OutPoint.TxID = "zz" },
		"a lock height of zero":         func(l *Lock) { l.Contract.LockTime = 0 },
	} {
		l := f.lock
		change(&l)
		if got, err := AddSecret(f.ahead(t), l, f.secret[:]); err == nil || got != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A copy for other terms: as made, and with the right contract put in by hand.
func TestAddSecretRefusesASignatureOverOtherTerms(t *testing.T) {
	f := newFixture(t, Bitcoin)
	for name, change := range map[string]func(*Contract){
		"another lock height": func(c *Contract) { c.LockTime++ },
		"another refund key":  func(c *Contract) { c.RefundKeyHash[0] ^= 1 },
	} {
		l := f.lock
		change(&l.Contract)
		tx, err := BuildClaimAhead(f.p, l, f.claim, f.payTo, testRate)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AddSecret(tx, f.lock, f.secret[:]); !errors.Is(err, ErrClaimForm) {
			t.Errorf("%s: got %v, want ErrClaimForm", name, err)
		}
		items := pushes(t, tx.Inputs[0].ScriptSig)
		tx.Inputs[0].ScriptSig = scriptSig(items[0], items[1], []byte{op0, op1}, f.contract)
		if _, err := AddSecret(tx, f.lock, f.secret[:]); !errors.Is(err, ErrClaimForm) || !strings.Contains(err.Error(), "does not cover") {
			t.Errorf("%s, the right contract put in: got %v, want the signature refused", name, err)
		}
	}
}

// RFC 6979 makes a signature the same each time, so the finished claim is
// BuildClaim's, byte for byte, the fee included.
func TestAClaimSignedAheadBecomesTheClaimOfBuildClaim(t *testing.T) {
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		for _, rate := range []int64{testRate, aheadRate} {
			want, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, rate)
			if err != nil {
				t.Fatal(err)
			}
			ahead, err := BuildClaimAhead(f.p, f.lock, f.claim, f.payTo, rate)
			if err != nil {
				t.Fatal(err)
			}
			items := pushes(t, ahead.Inputs[0].ScriptSig)
			if len(items) != 5 || !bytes.Equal(items[2], []byte{op0}) || !bytes.Equal(items[3], []byte{op1}) {
				t.Fatalf("%s: scriptSig is not <sig> <pubkey> OP_0 OP_1 <contract>: %x", chain, ahead.Inputs[0].ScriptSig)
			}
			before, _ := ahead.Bytes()
			wantRaw, _ := want.Bytes()
			if len(wantRaw) != len(before)+32 || ahead.Outputs[0].Value != want.Outputs[0].Value {
				t.Errorf("%s: a copy of %d bytes that pays %d, a claim of %d that pays %d", chain, len(before), ahead.Outputs[0].Value, len(wantRaw), want.Outputs[0].Value)
			}
			parsed, err := ParseTx(before)
			if err != nil {
				t.Fatal(err)
			}
			for name, tx := range map[string]*Tx{"as built": ahead, "read from its bytes": parsed} {
				full, err := AddSecret(tx, f.lock, f.secret[:])
				if err != nil {
					t.Fatalf("%s, %s: %v", chain, name, err)
				}
				if raw, _ := full.Bytes(); !bytes.Equal(raw, wantRaw) {
					t.Errorf("%s, %s: the finished claim is not BuildClaim's", chain, name)
				}
				if raw, _ := tx.Bytes(); !bytes.Equal(raw, before) {
					t.Errorf("%s, %s: AddSecret changed the copy it was given", chain, name)
				}
				if _, err := AddSecret(full, f.lock, f.secret[:]); !errors.Is(err, ErrClaimForm) {
					t.Errorf("%s, %s: the secret added twice: %v", chain, name, err)
				}
				full.Outputs[0].Script[0] ^= 1
				full.Inputs[0].ScriptSig[5] ^= 1
				if raw, _ := tx.Bytes(); !bytes.Equal(raw, before) {
					t.Errorf("%s, %s: the claim shares a slice with the copy", chain, name)
				}
			}
		}
	}
}

func TestBuildClaimAheadRefusesWhatBuildClaimRefuses(t *testing.T) {
	f := newFixture(t, Dogecoin)
	poor := f.lock
	poor.Value = 1_000_000
	witness := append([]byte{op0, 20}, make([]byte, 20)...)
	for name, build := range map[string]func() (*Tx, error){
		"the refund key":           func() (*Tx, error) { return BuildClaimAhead(f.p, f.lock, f.refund, f.payTo, testRate) },
		"a key not from NewKey":    func() (*Tx, error) { return BuildClaimAhead(f.p, f.lock, Key{}, f.payTo, testRate) },
		"no parameters":            func() (*Tx, error) { return BuildClaimAhead(Params{}, f.lock, f.claim, f.payTo, testRate) },
		"no destination":           func() (*Tx, error) { return BuildClaimAhead(f.p, f.lock, f.claim, nil, testRate) },
		"a witness payee":          func() (*Tx, error) { return BuildClaimAhead(f.p, f.lock, f.claim, witness, testRate) },
		"a rate of zero":           func() (*Tx, error) { return BuildClaimAhead(f.p, f.lock, f.claim, f.payTo, 0) },
		"less left than the floor": func() (*Tx, error) { return BuildClaimAhead(f.p, poor, f.claim, f.payTo, testRate) },
		"an outpoint of no form": func() (*Tx, error) {
			l := f.lock
			l.OutPoint.TxID = "zz"
			return BuildClaimAhead(f.p, l, f.claim, f.payTo, testRate)
		},
		"BuildClaim, a zero secret": func() (*Tx, error) { return BuildClaim(f.p, f.lock, [32]byte{}, f.claim, f.payTo, testRate) },
	} {
		if got, err := build(); err == nil || got != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// aheadClaim is a case of testdata/claims_ahead.json: a claim signed ahead
// for the contract of these tests, and the claim after its secret was added. A
// program in another language that reads the form can test itself on it.
type aheadClaim struct {
	Chain         string `json:"chain"`
	Secret        string `json:"secret"`
	Hash          string `json:"hash"`
	ClaimKeyHash  string `json:"claim_hash"`
	RefundKeyHash string `json:"refund_hash"`
	LockTime      uint32 `json:"lock_time"`
	TxID          string `json:"txid"`
	Vout          uint32 `json:"vout"`
	Value         int64  `json:"value"`
	FeePerKB      int64  `json:"fee_per_kb"`
	OutputValue   int64  `json:"output_value"`
	OutputScript  string `json:"output_script"`
	Ahead         string `json:"ahead"`
	AheadID       string `json:"ahead_id"`
	Claim         string `json:"claim"`
	ClaimID       string `json:"claim_id"`
}

// The file is built again here and compared. UPDATE_VECTORS=1 writes it.
func TestClaimsSignedAheadAreTheVectors(t *testing.T) {
	const path = "testdata/claims_ahead.json"
	rates := map[Chain][]int64{
		Bitcoin:  {2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 512_000},
		Litecoin: {1_000_000},
		Dogecoin: {100_000_000},
	}
	values := map[Chain]int64{Bitcoin: 10_000_000, Litecoin: 500_000_000, Dogecoin: 500_000_000_000}
	var built []aheadClaim
	for _, chain := range threeChains {
		f := newFixture(t, chain)
		// Backwards these bytes are another identifier, so a reader that takes
		// the wrong order fails.
		f.lock.OutPoint.TxID = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
		f.lock.Value = values[chain]
		for _, rate := range rates[chain] {
			ahead, err := BuildClaimAhead(f.p, f.lock, f.claim, f.payTo, rate)
			if err != nil {
				t.Fatal(err)
			}
			full, err := AddSecret(ahead, f.lock, f.secret[:])
			if err != nil {
				t.Fatal(err)
			}
			aheadRaw, _ := ahead.Bytes()
			fullRaw, _ := full.Bytes()
			c := f.lock.Contract
			built = append(built, aheadClaim{
				Chain: string(chain), Secret: hex.EncodeToString(f.secret[:]), Hash: hex.EncodeToString(c.SecretHash[:]),
				ClaimKeyHash: hex.EncodeToString(c.ClaimKeyHash[:]), RefundKeyHash: hex.EncodeToString(c.RefundKeyHash[:]),
				LockTime: c.LockTime, TxID: f.lock.OutPoint.TxID, Vout: f.lock.OutPoint.Index, Value: f.lock.Value, FeePerKB: rate,
				OutputValue: ahead.Outputs[0].Value, OutputScript: hex.EncodeToString(ahead.Outputs[0].Script),
				Ahead: hex.EncodeToString(aheadRaw), AheadID: idOf(aheadRaw), Claim: hex.EncodeToString(fullRaw), ClaimID: idOf(fullRaw),
			})
		}
	}
	want, err := json.MarshalIndent(map[string]any{
		"source": "BuildClaimAhead and AddSecret of this package on the contract of its tests; no node was asked",
		"claims": built,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("testdata/claims_ahead.json is not what the package builds")
	}
}

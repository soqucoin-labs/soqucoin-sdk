package otherchain

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// legacySighashVectors are entries of Bitcoin Core v32.1
// src/test/data/sighash.json, at the line given, whose hash type the nodes
// treat as SIGHASH_ALL (low five bits neither 2 nor 3, ANYONECANPAY clear)
// and whose script holds no OP_CODESEPARATOR. The expected digest is printed
// in the file with its bytes reversed.
var legacySighashVectors = []struct {
	tx       string
	script   string
	input    int
	hashType int32
	want     string
}{
	{ // line 3
		tx:     "907c2bc503ade11cc3b04eb2918b6f547b0630ab569273824748c87ea14b0696526c66ba740200000004ab65ababfd1f9bdd4ef073c7afc4ae00da8a66f429c917a0081ad1e1dabce28d373eab81d8628de802000000096aab5253ab52000052ad042b5f25efb33beec9f3364e8a9139e8439d9d7e26529c3c30b6c3fd89f8684cfd68ea0200000009ab53526500636a52ab599ac2fe02a526ed040000000008535300516352515164370e010000000003006300ab2ec229",
		script: "", input: 2, hashType: 1864164639,
		want: "31af167a6cf3f9d5f6875caa4d31704ceb0eba078d132b78dab52c3b8997317e",
	},
	{ // line 4
		tx:     "a0aa3126041621a6dea5b800141aa696daf28408959dfb2df96095db9fa425ad3f427f2f6103000000015360290e9c6063fa26912c2e7fb6a0ad80f1c5fea1771d42f12976092e7a85a4229fdb6e890000000001abc109f6e47688ac0e4682988785744602b8c87228fcef0695085edf19088af1a9db126e93000000000665516aac536affffffff8fe53e0806e12dfd05d67ac68f4768fdbe23fc48ace22a5aa8ba04c96d58e2750300000009ac51abac63ab5153650524aa680455ce7b000000000000499e50030000000008636a00ac526563ac5051ee030000000003abacabd2b6fe000000000003516563910fb6b5",
		script: "65", input: 0, hashType: -1391424484,
		want: "48d6a1bd2cd9eec54eb866fc71209418a950402b5d7e52363bfb75c98e141175",
	},
	{ // line 12
		tx:     "04bac8c5033460235919a9c63c42b2db884c7c8f2ed8fcd69ff683a0a2cccd9796346a04050200000003655351fcad3a2c5a7cbadeb4ec7acc9836c3f5c3e776e5c566220f7f965cf194f8ef98efb5e3530200000007526a006552526526a2f55ba5f69699ece76692552b399ba908301907c5763d28a15b08581b23179cb01eac03000000075363ab6a516351073942c2025aa98a05000000000765006aabac65abd7ffa6030000000004516a655200000000",
		script: "53ac6365ac526a", input: 1, hashType: 764174870,
		want: "bf5fdc314ded2372a0ad078568d76c5064bf2affbde0764c335009e56634481b",
	},
	{ // line 15
		tx:     "fd878840031e82fdbe1ad1d745d1185622b0060ac56638290ec4f66b1beef4450817114a2c0000000009516a63ab53650051abffffffff37b7a10322b5418bfd64fb09cd8a27ddf57731aeb1f1f920ffde7cb2dfb6cdb70300000008536a5365ac53515369ecc034f1594690dbe189094dc816d6d57ea75917de764cbf8eccce4632cbabe7e116cd0100000003515352ffffffff035777fc000000000003515200abe9140300000000050063005165bed6d10200000000076300536363ab65195e9110",
		script: "635265", input: 0, hashType: 1729787658,
		want: "6e3735d37a4b28c45919543aabcb732e7a3e1874db5315abb7cc6b143d62ff10",
	},
	{ // line 32
		tx:     "4504cb1904c7a4acf375ddae431a74de72d5436efc73312cf8e9921f431267ea6852f9714a01000000066a656a656553a2fbd587c098b3a1c5bd1d6480f730a0d6d9b537966e20efc0e352d971576d0f87df0d6d01000000016321aeec3c4dcc819f1290edb463a737118f39ab5765800547522708c425306ebfca3f396603000000055300ac656a1d09281d05bfac57b5eb17eb3fa81ffcedfbcd3a917f1be0985c944d473d2c34d245eb350300000007656a51525152ac263078d9032f470f0500000000066aac00000052e12da60200000000003488410200000000076365006300ab539981e432",
		script: "52536a52526a", input: 1, hashType: -31909119,
		want: "f0a2deee7fd8a3a9fad6927e763ded11c940ee47e9e6d410f94fda5001f82e0c",
	},
	{ // line 44
		tx:     "f10a0356031cd569d652dbca8e7a4d36c8da33cdff428d003338602b7764fe2c96c505175b010000000465ac516affffffffbb54563c71136fa944ee20452d78dc87073ac2365ba07e638dce29a5d179da600000000003635152ffffffff9a411d8e2d421b1e6085540ee2809901e590940bbb41532fa38bd7a16b68cc350100000007535251635365636195df1603b61c45010000000002ab65bf6a310400000000026352fcbba10200000000016aa30b7ff0",
		script: "5351", input: 0, hashType: 1552495929,
		want: "9eb8adf2caecb4bf9ac59d7f46bd20e83258472db2f569ee91aba4cf5ee78e29",
	},
}

func TestSignatureHashMatchesBitcoinCoreVectors(t *testing.T) {
	for _, v := range legacySighashVectors {
		tx, err := ParseTx(mustHex(t, v.tx))
		if err != nil {
			t.Fatalf("parse %s...: %v", v.tx[:16], err)
		}
		got, err := legacySignatureHash(tx, v.input, mustHex(t, v.script), uint32(v.hashType))
		if err != nil {
			t.Fatal(err)
		}
		reverse(got[:])
		if hex.EncodeToString(got[:]) != v.want {
			t.Errorf("vector %s...: got %x, want %s", v.tx[:16], got, v.want)
		}
	}
}

func TestSignatureHashIsHashTypeAll(t *testing.T) {
	v := legacySighashVectors[0]
	tx, err := ParseTx(mustHex(t, v.tx))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := legacySignatureHash(tx, 1, []byte{0x51}, sigHashAll)
	got, err := SignatureHash(tx, 1, []byte{0x51})
	if err != nil || got != want {
		t.Fatalf("SignatureHash is not the legacy digest with SIGHASH_ALL: %x, %v", got, err)
	}
}

func TestSignatureHashRefusesAnInputOutOfRange(t *testing.T) {
	tx := &Tx{Inputs: []TxIn{{Prev: OutPoint{TxID: strings.Repeat("00", 32)}}}}
	for _, i := range []int{-1, 1} {
		if _, err := SignatureHash(tx, i, nil); err == nil {
			t.Errorf("input %d of one: no error", i)
		}
	}
	tx.Inputs[0].Prev.TxID = "00"
	if _, err := SignatureHash(tx, 0, nil); err == nil {
		t.Error("a short transaction id: no error")
	}
}

// The legacy vectors read back to the same bytes, so Bytes is the inverse of
// ParseTx on the legacy form.
func TestLegacySerialisationRoundTrips(t *testing.T) {
	for _, v := range legacySighashVectors {
		raw := mustHex(t, v.tx)
		tx, err := ParseTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tx.Bytes()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("vector %s...: the bytes do not round-trip (%v)", v.tx[:16], err)
		}
	}
}

// witnessTx is a payment a Bitcoin Core v32.1 regtest wallet signed from a
// P2WPKH input, read with getrawtransaction: the hex, then the txid and the
// wtxid the node printed.
const (
	witnessTx    = "020000000001011c2c26559112b3ea218594d38b6de1ad49a5589b37ef4ac128b5799463919fda0000000000fdffffff0280d1f008000000001976a914853a08a7b0afddac80bbff30f0dcbeed95417e3d88ac04151521010000001976a9149e0af771d2355b5b1ab710ccda3b288a3588dd8d88ac02473044022029c5cc94f0f7f22f43baf6f3dbe397396c840cc298425dba49775f710f50c2c702201b7505acf7f5885e94f516dbc1c0ba271b5cfcc8f5f126dc4711f06ca3f482020121036400fba483ca86d0d6cbeedf37e881d41142e007ec0987ad87b1bce9d5d7b32365000000"
	witnessTxID  = "3c14c81635ddbbe885a296ccc970aaa7f9fe9dea1cf1ed972697fdac5285ce60"
	witnessWTxID = "ac2b4b89dbdf6152f7d563d9f1293517c0831abc2bb063b52df92e940edfab0d"
)

func TestParseTxReadsTheWitnessFormAndDropsTheWitness(t *testing.T) {
	tx, err := ParseTx(mustHex(t, witnessTx))
	if err != nil {
		t.Fatal(err)
	}
	id, err := tx.ID()
	if err != nil || id != witnessTxID {
		t.Fatalf("ID %s (%v), want the node's txid %s, not the wtxid %s", id, err, witnessTxID, witnessWTxID)
	}
	if tx.Version != 2 || len(tx.Inputs) != 1 || len(tx.Outputs) != 2 || tx.LockTime != 101 {
		t.Fatalf("fields: %+v", tx)
	}
	if tx.Inputs[0].Sequence != 0xfffffffd || len(tx.Inputs[0].ScriptSig) != 0 {
		t.Fatalf("input: %+v", tx.Inputs[0])
	}
	if tx.Outputs[0].Value != 150_000_000 || hex.EncodeToString(tx.Outputs[0].Script) != "76a914853a08a7b0afddac80bbff30f0dcbeed95417e3d88ac" {
		t.Fatalf("output 0: %+v", tx.Outputs[0])
	}
	if tx.Inputs[0].Prev.TxID != "da9f91639479b528c14aef379b58a549ade16d8bd3948521eab3129155262c1c" || tx.Inputs[0].Prev.Index != 0 {
		t.Fatalf("outpoint: %+v", tx.Inputs[0].Prev)
	}
}

func TestParseTxRefusesMalformedBytes(t *testing.T) {
	good := mustHex(t, legacySighashVectors[0].tx)
	// The witness form with one input, one output and an empty witness stack.
	emptyWitness := []byte{1, 0, 0, 0, 0, 1, 1}
	emptyWitness = append(emptyWitness, make([]byte, 36)...)
	emptyWitness = append(emptyWitness, 0, 0xff, 0xff, 0xff, 0xff, 1)
	emptyWitness = append(emptyWitness, make([]byte, 9)...)
	emptyWitness = append(emptyWitness, 0, 0, 0, 0, 0)
	cases := map[string][]byte{
		"empty":                    {},
		"cut in the version":       good[:3],
		"cut in an input":          good[:50],
		"cut before the lock time": good[:len(good)-1],
		"a byte after it":          append(append([]byte{}, good...), 0),
		"a long length for one":    append([]byte{1, 0, 0, 0, 0xfd, 1, 0}, good[5:]...),
		"a count over the data":    {1, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0x7f},
		"cut in a 2-byte count":    {1, 0, 0, 0, 0xfd, 1},
		"cut in an 8-byte count":   {1, 0, 0, 0, 0xff, 1, 0, 0},
		// Two inputs pass the count's bound of 82 bytes; the first one's
		// scriptSig takes them all, so the second outpoint is cut.
		"cut in an outpoint":              append(append(append([]byte{1, 0, 0, 0, 2}, make([]byte, 36)...), 45), make([]byte, 45)...),
		"an unknown flag":                 {1, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0},
		"a flag with no witness":          {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0},
		"a witness flag, empty witnesses": emptyWitness,
	}
	for name, b := range cases {
		if _, err := ParseTx(b); !errors.Is(err, ErrMalformedTx) {
			t.Errorf("%s: got %v, want ErrMalformedTx", name, err)
		}
	}
}

func TestBytesRefusesWhatCannotBeReadBack(t *testing.T) {
	if _, err := (&Tx{}).Bytes(); err == nil {
		t.Error("no input: no error")
	}
	tx := &Tx{Inputs: []TxIn{{Prev: OutPoint{TxID: strings.Repeat("zz", 32)}}}}
	if _, err := tx.Bytes(); err == nil {
		t.Error("a transaction id that is not hex: no error")
	}
	if _, err := tx.ID(); err == nil {
		t.Error("ID of it: no error")
	}
}

func TestCompactSizeUsesTheShortestEncoding(t *testing.T) {
	for _, c := range []struct {
		n    uint64
		want string
	}{
		{0xfc, "fc"}, {0xfd, "fdfd00"}, {0xffff, "fdffff"}, {0x10000, "fe00000100"},
		{0xffffffff, "feffffffff"}, {0x100000000, "ff0000000001000000"},
	} {
		if got := hex.EncodeToString(appendCompactSize(nil, c.n)); got != c.want {
			t.Errorf("%#x: got %s, want %s", c.n, got, c.want)
		}
	}
	// Small values in long encodings, with data enough behind them that only
	// the encoding can be the reason for the refusal.
	for _, b := range [][]byte{{0xfd, 0xfc, 0}, {0xfe, 0xfc, 0, 0, 0}, {0xff, 0xfc, 0, 0, 0, 0, 0, 0, 0}} {
		r := &reader{b: append(b, make([]byte, 300)...)}
		if r.count(1); r.err == nil || !strings.Contains(r.err.Error(), "shortest") {
			t.Errorf("%x: a long encoding was read (%v)", b, r.err)
		}
	}
	r := &reader{b: append([]byte{0xfd, 0xfd, 0}, make([]byte, 0xfd)...)}
	if n := r.count(1); n != 0xfd || r.err != nil {
		t.Errorf("0xfd in three bytes: %d, %v", n, r.err)
	}
}

// A count is held to what the data left could hold, before anything is
// allocated for it.
func TestCountRefusesMoreItemsThanTheDataHolds(t *testing.T) {
	r := &reader{b: append([]byte{3}, make([]byte, 82)...)}
	if n := r.count(41); n != 0 || !errors.Is(r.err, ErrMalformedTx) {
		t.Fatalf("three inputs in 82 bytes: %d, %v", n, r.err)
	}
	r = &reader{b: append([]byte{2}, make([]byte, 82)...)}
	if n := r.count(41); n != 2 || r.err != nil {
		t.Fatalf("two inputs in 82 bytes: %d, %v", n, r.err)
	}
}

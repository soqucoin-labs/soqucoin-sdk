package otherchain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// ErrMalformedTx reports bytes that are not a transaction in either
// serialisation.
var ErrMalformedTx = errors.New("otherchain: malformed transaction")

// sigHashAll is the one hash type the package signs with: the signature
// covers every input and every output.
const sigHashAll = 1

// OutPoint names an output of a transaction.
type OutPoint struct {
	// TxID is the transaction's identifier in the hexadecimal the nodes
	// print, with its bytes reversed from the order a transaction holds.
	TxID string
	// Index is the output's position in that transaction.
	Index uint32
}

// TxIn is an input of a transaction.
type TxIn struct {
	Prev      OutPoint
	ScriptSig []byte
	Sequence  uint32
}

// TxOut is an output of a transaction.
type TxOut struct {
	// Value is in the chain's base unit: satoshis, litoshis or koinu.
	Value  int64
	Script []byte
}

// Tx is a transaction without witness data, the form every spend of this
// package takes on all three chains.
type Tx struct {
	Version  int32
	Inputs   []TxIn
	Outputs  []TxOut
	LockTime uint32
}

// Bytes returns the transaction in the legacy serialisation, the form a node
// accepts from sendrawtransaction. It refuses a transaction with no input,
// whose serialisation a reader takes for the start of the witness form, and
// an input whose TxID is not 64 hexadecimal digits.
func (t *Tx) Bytes() ([]byte, error) {
	if len(t.Inputs) == 0 {
		return nil, errors.New("otherchain: a transaction with no input cannot be read back")
	}
	b := binary.LittleEndian.AppendUint32(nil, uint32(t.Version))
	b = appendCompactSize(b, uint64(len(t.Inputs)))
	for i, in := range t.Inputs {
		id, err := txidBytes(in.Prev.TxID)
		if err != nil {
			return nil, fmt.Errorf("otherchain: input %d: %w", i, err)
		}
		b = append(b, id[:]...)
		b = binary.LittleEndian.AppendUint32(b, in.Prev.Index)
		b = appendCompactSize(b, uint64(len(in.ScriptSig)))
		b = append(b, in.ScriptSig...)
		b = binary.LittleEndian.AppendUint32(b, in.Sequence)
	}
	b = appendCompactSize(b, uint64(len(t.Outputs)))
	for _, out := range t.Outputs {
		b = binary.LittleEndian.AppendUint64(b, uint64(out.Value))
		b = appendCompactSize(b, uint64(len(out.Script)))
		b = append(b, out.Script...)
	}
	return binary.LittleEndian.AppendUint32(b, t.LockTime), nil
}

// ID returns the transaction's identifier in the hexadecimal the nodes print:
// the double SHA-256 of the legacy serialisation, bytes reversed.
func (t *Tx) ID() (string, error) {
	raw, err := t.Bytes()
	if err != nil {
		return "", err
	}
	return idOf(raw), nil
}

// idOf is the identifier of a legacy serialisation.
func idOf(raw []byte) string {
	h := doubleSHA256(raw)
	reverse(h[:])
	return hex.EncodeToString(h[:])
}

// SignatureHash returns the digest a signature with SIGHASH_ALL commits to
// for the given input, in the legacy form all three chains use for a
// pay-to-script-hash spend: the transaction with every scriptSig emptied,
// the signed input's scriptSig set to scriptCode, and the hash type appended
// as four bytes, hashed twice with SHA-256 (Bitcoin Core v32.1
// src/script/interpreter.cpp lines 1264 and 1610, Litecoin Core v0.21.5.8
// lines 1274 and 1577, Dogecoin Core v1.14.9 lines 1054 and 1178).
//
// scriptCode is the contract. The digest does not remove OP_CODESEPARATOR,
// which the contract of this package never holds.
func SignatureHash(t *Tx, input int, scriptCode []byte) ([32]byte, error) {
	return legacySignatureHash(t, input, scriptCode, sigHashAll)
}

// legacySignatureHash is SignatureHash for any hash type that the nodes treat
// as SIGHASH_ALL: one whose low five bits are neither 2 nor 3 and whose
// ANYONECANPAY bit is clear. The tests read Bitcoin Core's vectors through it.
func legacySignatureHash(t *Tx, input int, scriptCode []byte, hashType uint32) ([32]byte, error) {
	if input < 0 || input >= len(t.Inputs) {
		return [32]byte{}, fmt.Errorf("otherchain: input %d of a transaction with %d", input, len(t.Inputs))
	}
	c := *t
	c.Inputs = make([]TxIn, len(t.Inputs))
	for i, in := range t.Inputs {
		in.ScriptSig = nil
		if i == input {
			in.ScriptSig = scriptCode
		}
		c.Inputs[i] = in
	}
	raw, err := c.Bytes()
	if err != nil {
		return [32]byte{}, err
	}
	return doubleSHA256(binary.LittleEndian.AppendUint32(raw, hashType)), nil
}

// ParseTx reads a transaction in either serialisation: the legacy form, and
// the witness form a node's wallet returns when it signs a SegWit input. The
// witness data is read and dropped, so ID gives the identifier the chain uses
// for the transaction. The reading follows UnserializeTransaction in Bitcoin
// Core v32.1 src/primitives/transaction.h: a length must use its shortest
// encoding, a witness flag must be followed by at least one non-empty
// witness, no other flag is known, and no byte may follow the lock time.
func ParseTx(b []byte) (*Tx, error) {
	r := &reader{b: b}
	t := &Tx{Version: int32(r.uint32())}
	t.Inputs = r.inputs()
	var flags byte
	if len(t.Inputs) == 0 && r.err == nil {
		flags = r.byte()
		if flags != 0 {
			t.Inputs = r.inputs()
			t.Outputs = r.outputs()
		}
	} else {
		t.Outputs = r.outputs()
	}
	if flags&1 != 0 {
		flags ^= 1
		witnessed := false
		for range t.Inputs {
			for n := r.count(1); n > 0 && r.err == nil; n-- {
				r.bytes(r.count(1))
				witnessed = true
			}
		}
		if !witnessed && r.err == nil {
			return nil, fmt.Errorf("%w: a witness flag with no witness", ErrMalformedTx)
		}
	}
	if flags != 0 && r.err == nil {
		return nil, fmt.Errorf("%w: unknown flag %#x", ErrMalformedTx, flags)
	}
	t.LockTime = r.uint32()
	if r.err != nil {
		return nil, r.err
	}
	if r.at != len(b) {
		return nil, fmt.Errorf("%w: %d bytes after the lock time", ErrMalformedTx, len(b)-r.at)
	}
	return t, nil
}

// reader walks a serialised transaction. Its first failure is kept in err,
// and every read after it returns zero values.
type reader struct {
	b   []byte
	at  int
	err error
}

func (r *reader) fail(what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s at byte %d", ErrMalformedTx, what, r.at)
	}
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.b)-r.at {
		r.fail("the data ends")
		return nil
	}
	out := r.b[r.at : r.at+n]
	r.at += n
	return out
}

func (r *reader) byte() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) uint16() uint16 {
	if b := r.bytes(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}

func (r *reader) uint32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

func (r *reader) uint64() uint64 {
	if b := r.bytes(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// count reads a length and refuses one that is not in its shortest encoding
// or that more items of at least minSize bytes each than the data left could
// hold, so a short input cannot ask for a large allocation.
func (r *reader) count(minSize int) int {
	var n, floor uint64
	switch first := r.byte(); first {
	case 0xfd:
		n, floor = uint64(r.uint16()), 0xfd
	case 0xfe:
		n, floor = uint64(r.uint32()), 0x10000
	case 0xff:
		n, floor = r.uint64(), 0x100000000
	default:
		n = uint64(first)
	}
	if r.err != nil {
		return 0
	}
	if n < floor {
		r.fail("a length not in its shortest encoding")
		return 0
	}
	if n > uint64(len(r.b)-r.at)/uint64(minSize) {
		r.fail("a length longer than the data")
		return 0
	}
	return int(n)
}

func (r *reader) inputs() []TxIn {
	n := r.count(41) // an outpoint, an empty scriptSig and a sequence
	if n == 0 {
		return nil
	}
	ins := make([]TxIn, n)
	for i := range ins {
		id := r.bytes(32)
		if id == nil {
			return nil
		}
		var rev [32]byte
		copy(rev[:], id)
		reverse(rev[:])
		ins[i].Prev = OutPoint{TxID: hex.EncodeToString(rev[:]), Index: r.uint32()}
		ins[i].ScriptSig = r.bytes(r.count(1))
		ins[i].Sequence = r.uint32()
	}
	return ins
}

func (r *reader) outputs() []TxOut {
	n := r.count(9) // a value and an empty script
	if n == 0 {
		return nil
	}
	outs := make([]TxOut, n)
	for i := range outs {
		outs[i].Value = int64(r.uint64())
		outs[i].Script = r.bytes(r.count(1))
	}
	return outs
}

func appendCompactSize(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(n))
	case n <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(b, 0xfe), uint32(n))
	default:
		return binary.LittleEndian.AppendUint64(append(b, 0xff), n)
	}
}

// txidBytes reads an identifier in the order the nodes print it and returns
// it in the order a transaction holds it.
func txidBytes(s string) ([32]byte, error) {
	var id [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("otherchain: transaction id %q is not 64 hexadecimal digits", s)
	}
	copy(id[:], b)
	reverse(id[:])
	return id, nil
}

func doubleSHA256(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return sha256.Sum256(h[:])
}

func reverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

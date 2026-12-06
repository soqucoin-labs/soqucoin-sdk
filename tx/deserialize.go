// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package tx

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// ErrMalformed marks bytes that are not a transaction in the form Serialize
// writes.
var ErrMalformed = errors.New("tx: not a transaction in the form Serialize writes")

// Deserialize reads a transaction in the form Serialize writes, and only in
// it: empty input scripts, the witness marker and flag exactly when an input
// carries a witness, the shortest encoding of every count and length, and no
// byte after the lock time. What it returns serializes to the same bytes.
//
// A transaction with no inputs is refused: its input count reads as the
// witness marker, as it does at the node.
//
// The serialization does not carry what an input spends, so each input's
// Value, ScriptPubKey and Address are empty. A caller that verifies or signs
// the transaction sets them from the outputs spent.
func Deserialize(b []byte) (*Transaction, error) {
	r := reader{b: b}
	t := &Transaction{Version: r.u32()}
	witness := false
	if len(r.b) >= 2 && r.b[0] == WitnessMarker {
		if r.b[1] != WitnessFlag {
			return nil, fmt.Errorf("%w: witness flag %#02x", ErrMalformed, r.b[1])
		}
		r.b = r.b[2:]
		witness = true
	}
	n := r.count()
	if n == 0 && r.err == nil {
		r.fail("no inputs")
	}
	for i := uint64(0); i < n && r.err == nil; i++ {
		var in TxInput
		copy(in.TxID[:], r.take(32))
		in.Vout = r.u32()
		if script := r.count(); script != 0 && r.err == nil {
			r.err = fmt.Errorf("%w: input %d has a script of %d bytes", ErrMalformed, i, script)
		}
		in.Sequence = r.u32()
		t.Inputs = append(t.Inputs, in)
	}
	n = r.count()
	for i := uint64(0); i < n && r.err == nil; i++ {
		value := int64(binary.LittleEndian.Uint64(r.take(8)))
		script := r.take(int(r.count()))
		t.Outputs = append(t.Outputs, TxOutput{Value: value, ScriptPubKey: append([]byte(nil), script...)})
	}
	if witness {
		carried := false
		for i := range t.Inputs {
			items := r.count()
			for j := uint64(0); j < items && r.err == nil; j++ {
				t.Inputs[i].WitnessData = append(t.Inputs[i].WitnessData, append([]byte{}, r.take(int(r.count()))...))
			}
			carried = carried || items > 0
		}
		if !carried && r.err == nil {
			r.err = fmt.Errorf("%w: the witness marker with no witness", ErrMalformed)
		}
	}
	t.LockTime = r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if len(r.b) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the lock time", ErrMalformed, len(r.b))
	}
	return t, nil
}

// DeserializeHex is Deserialize of hexadecimal digits.
func DeserializeHex(s string) (*Transaction, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return Deserialize(b)
}

// reader takes bytes from the front of b and keeps the first error.
type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	// After an error the bytes returned are zeros, never more than the 32 a
	// fixed field takes: a length read from the input is not allocated.
	if r.err != nil {
		return make([]byte, min(max(n, 0), 32))
	}
	if n < 0 || n > len(r.b) {
		r.err = fmt.Errorf("%w: %d bytes wanted, %d left", ErrMalformed, n, len(r.b))
		return make([]byte, min(max(n, 0), 32))
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }

// count reads a compact size in its shortest form and refuses one larger than
// the bytes left.
func (r *reader) count() uint64 {
	first := r.take(1)[0]
	var v uint64
	switch first {
	case 0xfd:
		v = uint64(binary.LittleEndian.Uint16(r.take(2)))
		if v < 0xfd {
			r.fail("a compact size of %d in three bytes", v)
		}
	case 0xfe:
		v = uint64(binary.LittleEndian.Uint32(r.take(4)))
		if v <= 0xffff {
			r.fail("a compact size of %d in five bytes", v)
		}
	case 0xff:
		v = binary.LittleEndian.Uint64(r.take(8))
		if v <= 0xffffffff {
			r.fail("a compact size of %d in nine bytes", v)
		}
	default:
		v = uint64(first)
	}
	// A count of items or bytes larger than the bytes left can never be met;
	// refusing it here keeps it from the conversion to int, which a 32-bit
	// platform would truncate.
	if r.err == nil && v > uint64(len(r.b)) {
		r.fail("a count of %d with %d bytes left", v, len(r.b))
	}
	if r.err != nil {
		return 0
	}
	return v
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, args...)...)
	}
}

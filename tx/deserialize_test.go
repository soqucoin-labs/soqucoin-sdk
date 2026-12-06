// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package tx

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Deserialize reads back what Serialize writes: every field, and the same
// bytes again, for a signed payment, an unsigned one and a witness with an
// empty item and items of every length class of a compact size.
func TestDeserializeReadsBackWhatSerializeWrites(t *testing.T) {
	signer, pairs := realKeys(t, 2)
	inputs := []types.UTXO{
		{TxID: displayTxID, Vout: 3, Value: 5_000_000_000, Address: pairs[0].Address},
		{TxID: displayTxID, Vout: 70_000, Value: 5_000_000_000, Address: pairs[1].Address},
	}
	signed, err := BuildSignedTransaction(inputs, ScriptP2WPKH(hash32(0x02)), 1_000_000_000, ScriptP2WPKH(hash32(0x03)), 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := BuildSendTransaction(inputs, ScriptP2WPKH(hash32(0x02)), 1_000_000_000, ScriptP2WPKH(hash32(0x03)), 1000)
	if err != nil {
		t.Fatal(err)
	}
	odd := *signed
	odd.Inputs = append([]TxInput(nil), signed.Inputs...)
	odd.Inputs[0].WitnessData = [][]byte{{}, make([]byte, 0xfc), make([]byte, 0xfd), make([]byte, 0x10000)}
	odd.Inputs[1].WitnessData = nil
	odd.Inputs[1].Sequence = 0xfffffffd
	odd.LockTime = 70_000
	odd.Version = 1

	for name, want := range map[string]*Transaction{"a signed payment": signed, "an unsigned payment": unsigned, "a witness of every length class": &odd} {
		raw := want.Serialize()
		got, err := Deserialize(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got.Serialize(), raw) || got.TxID() != want.TxID() {
			t.Errorf("%s: read back as other bytes", name)
		}
		if got.Version != want.Version || got.LockTime != want.LockTime || len(got.Inputs) != len(want.Inputs) || len(got.Outputs) != len(want.Outputs) {
			t.Fatalf("%s: read back as %+v", name, got)
		}
		for i, in := range got.Inputs {
			w := want.Inputs[i]
			if in.TxID != w.TxID || in.Vout != w.Vout || in.Sequence != w.Sequence || len(in.WitnessData) != len(w.WitnessData) {
				t.Errorf("%s: input %d read back as %+v", name, i, in)
			}
			if in.Value != 0 || in.ScriptPubKey != nil || in.Address != "" {
				t.Errorf("%s: input %d carries what the bytes do not hold", name, i)
			}
		}
		for i, out := range got.Outputs {
			if out.Value != want.Outputs[i].Value || !bytes.Equal(out.ScriptPubKey, want.Outputs[i].ScriptPubKey) {
				t.Errorf("%s: output %d read back as %+v", name, i, out)
			}
		}
		if hexGot, err := DeserializeHex(want.SerializeHex()); err != nil || hexGot.TxID() != want.TxID() {
			t.Errorf("%s: DeserializeHex: %v", name, err)
		}
	}
}

// Bytes Serialize does not write are refused with ErrMalformed: every
// truncation, a byte after the lock time, an input script, another witness
// flag, the marker with no witness, a count in a longer form than it needs,
// a count the bytes left cannot hold, and no inputs.
func TestDeserializeRefusesWhatSerializeDoesNotWrite(t *testing.T) {
	signer, pairs := realKeys(t, 1)
	inputs := []types.UTXO{{TxID: displayTxID, Vout: 0, Value: 5_000_000_000, Address: pairs[0].Address}}
	signed, err := BuildSignedTransaction(inputs, ScriptP2WPKH(hash32(0x02)), 1_000_000_000, ScriptP2WPKH(hash32(0x03)), 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	raw := signed.Serialize()
	for n := range raw {
		if _, err := Deserialize(raw[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("the first %d of %d bytes: got %v, want ErrMalformed", n, len(raw), err)
		}
	}
	unsigned, err := BuildSendTransaction(inputs, ScriptP2WPKH(hash32(0x02)), 1_000_000_000, ScriptP2WPKH(hash32(0x03)), 1000)
	if err != nil {
		t.Fatal(err)
	}
	plain := unsigned.Serialize()
	// version 4 | marker flag 2 | input count 1 at 6 | txid 32 | vout 4 | script length at 43
	edit := func(b []byte, at int, cut int, put ...byte) []byte {
		out := append([]byte(nil), b[:at]...)
		out = append(out, put...)
		return append(out, b[at+cut:]...)
	}
	for name, b := range map[string][]byte{
		"a byte after the lock time":          append(append([]byte(nil), raw...), 0),
		"an input script":                     edit(raw, 43, 1, 1, 0x51),
		"witness flag 2":                      edit(raw, 5, 1, 2),
		"the marker with no witness":          edit(edit(plain, len(plain)-4, 0, 0), 4, 0, 0, 1),
		"an input count in three bytes":       edit(raw, 6, 1, 0xfd, 1, 0),
		"an input count of a thousand":        edit(raw, 6, 1, 0xfd, 0xe8, 3),
		"an output script length in 9 bytes":  edit(plain, 4+1+41+1+8, 1, 0xff, 34, 0, 0, 0, 0, 0, 0, 0),
		"an output count in five bytes":       edit(plain, 4+1+41, 1, 0xfe, plain[4+1+41], 0, 0, 0),
		"an output script of 2^63-1 bytes":    edit(plain, 4+1+41+1+8, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f),
		"an output script of 2^32 bytes":      edit(plain, 4+1+41+1+8, 1, 0xff, 0, 0, 0, 0, 1, 0, 0, 0),
		"no inputs and no witness":            edit(plain, 4, 42, 0),
		"hexadecimal digits that are not hex": []byte("zz"),
	} {
		var err error
		if name == "hexadecimal digits that are not hex" {
			_, err = DeserializeHex(string(b))
		} else {
			_, err = Deserialize(b)
		}
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}

	// A count or length larger than the bytes left is refused where it is
	// read, before it is converted to int: on a 32-bit platform 2^32 would
	// convert to zero.
	_, err = Deserialize(edit(plain, 4+1+41+1+8, 1, 0xff, 0, 0, 0, 0, 1, 0, 0, 0))
	if err == nil || !strings.Contains(err.Error(), "a count of 4294967296") {
		t.Errorf("a script length of 2^32: got %v, want the count refused where it is read", err)
	}
}

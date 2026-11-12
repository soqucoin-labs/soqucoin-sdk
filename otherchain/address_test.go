package otherchain

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func testForm(t *testing.T, name string) OutputForm {
	t.Helper()
	switch name {
	case "p2sh":
		return P2SH
	case "p2wsh":
		return P2WSH
	}
	t.Fatalf("vector output form %q", name)
	return 0
}

// Dogecoin has no SegWit, and a witness output there can be spent by anyone.
// The form must be refused on every Dogecoin network, and so must a form that
// was never named.
func TestAddressRefusesWitnessFormWithoutSegWit(t *testing.T) {
	c := vectorContract(t, loadVectors(t))
	for _, network := range []Network{Mainnet, Testnet, Regtest} {
		p, err := ParamsFor(Dogecoin, network)
		if err != nil {
			t.Fatalf("ParamsFor(dogecoin, %s): %v", network, err)
		}
		if addr, err := c.Address(p, P2WSH); err == nil {
			t.Errorf("dogecoin %s: witness address %q, want a refusal", network, addr)
		}
		if script, err := c.OutputScript(p, P2WSH); err == nil {
			t.Errorf("dogecoin %s: witness output script %x, want a refusal", network, script)
		}
		if _, err := c.Address(p, P2SH); err != nil {
			t.Errorf("dogecoin %s: script-hash address refused: %v", network, err)
		}
		if _, err := c.OutputScript(p, P2SH); err != nil {
			t.Errorf("dogecoin %s: script-hash output script refused: %v", network, err)
		}
	}

	p, err := ParamsFor(Bitcoin, Regtest)
	if err != nil {
		t.Fatalf("ParamsFor: %v", err)
	}
	for _, form := range []OutputForm{0, 3} {
		if addr, err := c.Address(p, form); err == nil {
			t.Errorf("form %d: address %q, want a refusal", form, addr)
		}
		if script, err := c.OutputScript(p, form); err == nil {
			t.Errorf("form %d: output script %x, want a refusal", form, script)
		}
	}
}

// Parameters that did not come from ParamsFor carry a version byte of zero,
// which on Bitcoin is the version of a key-hash address. An address built
// from them would be paid to a key nobody holds, and an output script built
// from them belongs to no chain.
func TestAddressRefusesParamsNotFromTheTable(t *testing.T) {
	c := vectorContract(t, loadVectors(t))
	for _, form := range []OutputForm{P2SH, P2WSH} {
		if addr, err := c.Address(Params{}, form); err == nil {
			t.Errorf("form %d: address %q from empty parameters, want a refusal", form, addr)
		}
		if script, err := c.OutputScript(Params{}, form); err == nil {
			t.Errorf("form %d: output script %x from empty parameters, want a refusal", form, script)
		}
	}
	for _, tc := range []struct {
		chain   Chain
		network Network
	}{
		{"", Mainnet}, {Bitcoin, ""}, {"bitcoincash", Mainnet}, {Dogecoin, "signet"}, {"Bitcoin", Mainnet},
	} {
		if p, err := ParamsFor(tc.chain, tc.network); err == nil {
			t.Errorf("ParamsFor(%q, %q) = %+v, want a refusal", tc.chain, tc.network, p)
		}
	}
}

// A lock the builder refuses has no output script and no address either.
func TestOutputAndAddressRefuseARefusedContract(t *testing.T) {
	c := vectorContract(t, loadVectors(t))
	c.LockUnit = Height // the vector's lock time is a UNIX time
	p, err := ParamsFor(Bitcoin, Regtest)
	if err != nil {
		t.Fatalf("ParamsFor: %v", err)
	}
	for _, form := range []OutputForm{P2SH, P2WSH} {
		if script, err := c.OutputScript(p, form); err == nil {
			t.Errorf("form %d: output script %x, want a refusal", form, script)
		}
		if addr, err := c.Address(p, form); err == nil {
			t.Errorf("form %d: address %q, want a refusal", form, addr)
		}
	}
}

// The output script holds a hash of the contract and nothing of the chain, so
// it is the same on every chain that has the form.
func TestOutputScriptForms(t *testing.T) {
	v := loadVectors(t)
	c := vectorContract(t, v)
	for _, tc := range []struct {
		form   OutputForm
		want   string
		chains []Chain
	}{
		{P2SH, v.Contract.P2SHScript, []Chain{Bitcoin, Litecoin, Dogecoin}},
		{P2WSH, v.Contract.P2WSHScript, []Chain{Bitcoin, Litecoin}},
	} {
		for _, chain := range tc.chains {
			for _, network := range []Network{Mainnet, Testnet, Regtest} {
				p, err := ParamsFor(chain, network)
				if err != nil {
					t.Fatalf("ParamsFor(%s, %s): %v", chain, network, err)
				}
				got, err := c.OutputScript(p, tc.form)
				if err != nil {
					t.Errorf("%s %s form %d: %v", chain, network, tc.form, err)
					continue
				}
				if want := mustHex(t, tc.want); !bytes.Equal(got, want) {
					t.Errorf("%s %s form %d: output script %x, want %x", chain, network, tc.form, got, want)
				}
			}
		}
	}
}

// One address for each chain, network and form. Bitcoin's, Litecoin's and
// Dogecoin's test networks share a script version byte only where their
// parameters say so.
func TestAddressVectors(t *testing.T) {
	v := loadVectors(t)
	c := vectorContract(t, v)
	if len(v.Addresses) != 15 {
		t.Fatalf("%d address vectors, want 15: nine script-hash and six witness", len(v.Addresses))
	}
	for _, a := range v.Addresses {
		p, err := ParamsFor(Chain(a.Chain), Network(a.Network))
		if err != nil {
			t.Errorf("ParamsFor(%s, %s): %v", a.Chain, a.Network, err)
			continue
		}
		got, err := c.Address(p, testForm(t, a.Form))
		if err != nil {
			t.Errorf("%s %s %s: %v", a.Chain, a.Network, a.Form, err)
			continue
		}
		if got != a.Address {
			t.Errorf("%s %s %s: address %s, want %s", a.Chain, a.Network, a.Form, got, a.Address)
		}
	}
}

// The script-hash address of a contract the reference tool printed, with the
// address it printed beside it.
func TestScriptHashAddressOfTheReferenceExample(t *testing.T) {
	v := loadVectors(t)
	p, err := ParamsFor(Bitcoin, Testnet)
	if err != nil {
		t.Fatalf("ParamsFor: %v", err)
	}
	hash := hash160(mustHex(t, v.ReferenceFirstForm.Script))
	if got := base58Check(p.scriptVersion, hash[:]); got != v.ReferenceFirstForm.BitcoinTestnetAddress {
		t.Fatalf("address %s, want %s", got, v.ReferenceFirstForm.BitcoinTestnetAddress)
	}
}

// Leading zero bytes become leading ones. No script version in the table is
// zero, so only this test reaches the rule.
func TestBase58CheckLeadingZeros(t *testing.T) {
	for _, tc := range []struct {
		payload string
		want    string
	}{
		{"010966776006953d5567439e5e39f86a0d273bee", "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM"},
		{"0000000000000000000000000000000000000000", "1111111111111111111114oLvT2"},
	} {
		if got := base58Check(0, mustHex(t, tc.payload)); got != tc.want {
			t.Errorf("payload %s: %s, want %s", tc.payload, got, tc.want)
		}
	}
}

func TestWitnessAddressOfTheBIP173Examples(t *testing.T) {
	v := loadVectors(t)
	program := sha256.Sum256(mustHex(t, v.BIP173.Script))
	for _, tc := range []struct {
		hrp  string
		want string
	}{
		{"bc", v.BIP173.BitcoinMainnetAddress},
		{"tb", v.BIP173.BitcoinTestnetAddress},
	} {
		if got := bech32WitnessV0(tc.hrp, program[:]); got != tc.want {
			t.Errorf("hrp %s: %s, want %s", tc.hrp, got, tc.want)
		}
	}
}

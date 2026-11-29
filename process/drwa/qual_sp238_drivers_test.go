package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38: the driver operations of a registration, over SP2-33's world: the
// real metachain owners (admin effects, readiness, funding) on a real store
// and three real shard stores with the destination of protected legs. The
// member is recorded and funded as a registration leaves it. Fixtures: the
// prices, the shards' binding source, the family reader.

type sp238Prices struct{}

func (*sp238Prices) IsInterfaceNil() bool { return false }
func (*sp238Prices) CarrierPrice(class string) (CarrierPrice, error) {
	if class != RegistryDeltaCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return sp279Delta, nil
}

type sp238Families struct {
	family string
	err    error
	asked  int
}

func (f *sp238Families) IsInterfaceNil() bool { return f == nil }
func (f *sp238Families) TokenFamily([]byte) ([]byte, error) {
	f.asked++
	return []byte(f.family), f.err
}

type sp238Drivers struct {
	*sp233World
	members  *RegistrationEffectsOwner
	families *sp238Families
	drivers  *RegistrationDrivers
}

func sp238DriversNew(t *testing.T) *sp238Drivers {
	t.Helper()
	w := &sp238Drivers{sp233World: sp233New(t, true), families: &sp238Families{family: core.SemiFungibleESDT}}
	delta, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher,
		Block: w.meta.block, Prices: &sp238Prices{}, Limits: w.limits, RecordBytes: 4096})
	require.NoError(t, err)
	w.members, err = NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: w.meta.hasher, Block: w.meta.block, Funding: delta, Gas: func() uint64 { return 0 }, Shards: 3, Limits: w.limits, RecordBytes: 4096})
	require.NoError(t, err)
	w.drivers, err = NewRegistrationDrivers(ArgsRegistrationDrivers{Members: w.members, Readiness: w.readiness, Effects: w.effects, Families: w.families})
	require.NoError(t, err)
	// The member as a registration leaves it: funded for three shards, recorded.
	_, err = delta.Accept(RegistryDeltaCarrierClass, registryDeltaEffect([]byte(sp232Token), 0), 3, sp279Total(sp279Delta, 3))
	require.NoError(t, err)
	require.NoError(t, w.members.Withhold(w.accounts, []byte(sp232Token), 0, nil))
	// The binding a pre-activation leg names, held by every shard.
	for _, shard := range w.shards {
		shard.binding.held[sp232Context("PREPARED_CEB", 1, nil, nil, nil)] = struct{}{}
	}
	return w
}

func sp238Call(function string, arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{5}, 32), CallValue: big.NewInt(0),
		CallType: vmData.DirectCall, Arguments: arguments, CurrentTxHash: bytes.Repeat([]byte{0x7a}, 32)},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: function}
}

func sp238Index(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func (w *sp238Drivers) acknowledgeMember(shards ...uint32) {
	w.t.Helper()
	for _, shard := range shards {
		_, _, err := w.members.Acknowledge(sp279Callback(sp232Token, 0, shard, sp279Delta.Success+sp279Delta.Completion))
		require.NoError(w.t, err)
	}
}

func TestQualSP238DriversOpenAcknowledgeAndRedrive(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	ample := uint64(1 << 20)
	open := sp238Call(RegistrationReadinessFunctionName, token)

	// No other effect of a registration before every shard acknowledged the member.
	w.denied("readiness before any acknowledgement", func() error { _, _, e := w.drivers.Drive(open, ample); return e })
	w.acknowledgeMember(0, 2)
	w.denied("readiness with one shard missing", func() error { _, _, e := w.drivers.Drive(open, ample); return e })
	require.Zero(t, w.families.asked, "the family is not read before the gate holds")
	w.acknowledgeMember(1)

	price := 2 * (100 + 3*uint64(sp232LegGas))
	w.denied("less gas than both effects cost", func() error { _, _, e := w.drivers.Drive(open, price-1); return e })
	output, remaining, err := w.drivers.Drive(open, price+13)
	require.NoError(t, err)
	require.EqualValues(t, 13, remaining)
	legs := sp232Transfers(output)
	require.Len(t, legs, 6, "the type effect's and the burn-normalisation effect's legs, one per shard each")
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	// The effects name the genesis binding and the driving transaction.
	envelope := w.envelope(legs[0])
	require.Equal(t, "PREPARED_CEB", string(envelope.binding))
	require.EqualValues(t, 1, envelope.cebEpoch)
	require.Equal(t, open.CurrentTxHash, envelope.origin)
	require.Equal(t, core.SemiFungibleESDT, string(envelope.tokenType), "the family the metachain's record gives")
	w.denied("readiness a second time", func() error { _, _, e := w.drivers.Drive(open, ample); return e })

	// Shards 0 and 1 apply both legs; shard 2 only the type leg.
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, legs[shard])
		if shard != 2 {
			w.apply(shard, legs[3+shard])
		}
	}
	require.ErrorIs(t, w.readiness.Verify(token), ErrBurnForAllNotReady)
	present := func(effect int, shard uint32) error {
		evidence := w.evidence(w.shards[shard], ids[effect], shard)
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), evidence), ample)
		return e
	}
	for shard := uint32(0); shard < 3; shard++ {
		require.NoError(t, present(0, shard))
		if shard != 2 {
			require.NoError(t, present(1, shard))
		}
	}
	require.ErrorIs(t, w.readiness.Verify(token), ErrBurnForAllNotReady, "one leg is neither applied nor acknowledged")

	// The missing leg is sent again by anyone who pays for it, and only it.
	w.denied("redrive of an acknowledged leg", func() error {
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectRedriveFunctionName, ids[1], sp238Index(0)), ample)
		return e
	})
	again, _, err := w.drivers.Drive(sp238Call(AdminEffectRedriveFunctionName, ids[1], sp238Index(2)), ample)
	require.NoError(t, err)
	redriven := sp232Transfers(again)
	require.Len(t, redriven, 1)
	require.Equal(t, legs[5].Data, redriven[0].Data, "the retained leg, byte for byte")
	w.apply(2, redriven[0])
	require.NoError(t, present(1, 2))
	require.NoError(t, w.readiness.Verify(token))

	// A member's delta is redriven only for a shard that did not acknowledge it.
	w.denied("redrive of an acknowledged delta", func() error {
		_, _, e := w.drivers.Drive(sp238Call(RegistryDeltaRedriveFunctionName, token, sp238Index(1)), ample)
		return e
	})
}

func TestQualSP238DriverRefusals(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	ample := uint64(1 << 20)
	w.acknowledgeMember(0, 1)

	// The delta of the shard that did not answer is sent again.
	output, _, err := w.drivers.Drive(sp238Call(RegistryDeltaRedriveFunctionName, token, sp238Index(2)), ample)
	require.NoError(t, err)
	require.Len(t, sp279Deltas(t, output), 1)
	w.acknowledgeMember(2)

	alter := func(change func(*vmcommon.ContractCallInput)) *vmcommon.ContractCallInput {
		input := sp238Call(RegistrationReadinessFunctionName, token)
		change(input)
		return input
	}
	id := bytes.Repeat([]byte{3}, 32)
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"no call":                                   nil,
		"an asynchronous call":                      alter(func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCall }),
		"a callback":                                alter(func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCallBack }),
		"attached value":                            alter(func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) }),
		"no value field":                            alter(func(i *vmcommon.ContractCallInput) { i.CallValue = nil }),
		"an attached token transfer":                alter(func(i *vmcommon.ContractCallInput) { i.ESDTTransfers = []*vmcommon.ESDTTransfer{{}} }),
		"another contract":                          alter(func(i *vmcommon.ContractCallInput) { i.RecipientAddr = bytes.Repeat([]byte{4}, 32) }),
		"a function that is no driver":              alter(func(i *vmcommon.ContractCallInput) { i.Function = "issue" }),
		"readiness without a transaction hash":      alter(func(i *vmcommon.ContractCallInput) { i.CurrentTxHash = nil }),
		"readiness with two arguments":              sp238Call(RegistrationReadinessFunctionName, token, token),
		"readiness of a token never registered":     sp238Call(RegistrationReadinessFunctionName, []byte("OTHER-abcdef")),
		"readiness of a nonce-qualified identifier": sp238Call(RegistrationReadinessFunctionName, append(bytes.Clone(token), 1)),
		"acknowledge with a short leg index":        sp238Call(AdminEffectAcknowledgeFunctionName, id, []byte{0, 0, 1}, []byte("e")),
		"acknowledge with a padded leg index":       sp238Call(AdminEffectAcknowledgeFunctionName, id, []byte{0, 0, 0, 0, 1}, []byte("e")),
		"acknowledge without evidence":              sp238Call(AdminEffectAcknowledgeFunctionName, id, sp238Index(1)),
		"acknowledge of an effect never opened":     sp238Call(AdminEffectAcknowledgeFunctionName, id, sp238Index(1), []byte("e")),
		"redrive of an effect never opened":         sp238Call(AdminEffectRedriveFunctionName, id, sp238Index(1)),
		"redrive with a short leg index":            sp238Call(AdminEffectRedriveFunctionName, id, []byte{1}),
		"redrive with an extra argument":            sp238Call(AdminEffectRedriveFunctionName, id, sp238Index(1), id),
		"delta redrive with a short shard":          sp238Call(RegistryDeltaRedriveFunctionName, token, []byte{2}),
		"delta redrive of an unknown shard":         sp238Call(RegistryDeltaRedriveFunctionName, token, sp238Index(3)),
		"delta redrive of an unknown token":         sp238Call(RegistryDeltaRedriveFunctionName, []byte("OTHER-abcdef"), sp238Index(0)),
		"delta redrive without a shard":             sp238Call(RegistryDeltaRedriveFunctionName, token),
	} {
		w.denied(label, func() error {
			out, left, e := w.drivers.Drive(input, ample)
			require.Nil(t, out, label)
			require.Zero(t, left, label)
			if e != nil {
				require.ErrorIs(t, e, ErrRegistrationDriver, label)
			}
			return e
		})
	}
	// The family cannot be read from the metachain's record: refused.
	w.families.err = errSP232
	w.denied("the token's family cannot be read", func() error {
		_, _, e := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), ample)
		return e
	})
	w.families.err = nil
	w.families.family = "NotAFamily"
	w.denied("a family the readiness owner does not know", func() error {
		_, _, e := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), ample)
		return e
	})

	for _, function := range []string{RegistrationReadinessFunctionName, AdminEffectAcknowledgeFunctionName, AdminEffectRedriveFunctionName, RegistryDeltaRedriveFunctionName} {
		require.True(t, IsRegistrationDriver(function))
	}
	for _, function := range []string{"", "issue", "callBack", "DRWARegisterToken", "DRWARegisterBootstrapIntent", AdminEffectFunctionName} {
		require.False(t, IsRegistrationDriver(function), function)
	}
	good := w.drivers.args
	for label, change := range map[string]func(*ArgsRegistrationDrivers){
		"no member owner":    func(a *ArgsRegistrationDrivers) { a.Members = nil },
		"no readiness owner": func(a *ArgsRegistrationDrivers) { a.Readiness = nil },
		"no effects owner":   func(a *ArgsRegistrationDrivers) { a.Effects = nil },
		"no family reader":   func(a *ArgsRegistrationDrivers) { a.Families = nil },
	} {
		args := good
		change(&args)
		drivers, constructErr := NewRegistrationDrivers(args)
		require.ErrorIs(t, constructErr, ErrRegistrationDriver, label)
		require.Nil(t, drivers, label)
	}
	require.False(t, w.drivers.IsInterfaceNil())
	require.True(t, (*RegistrationDrivers)(nil).IsInterfaceNil())
}

// The applied-leg item of a shard's leg, read through the destination's one
// exported reader (for the shard's readiness acknowledgement, Lane H's part):
// the key is the fixture's own derivation, the value is what the shard's
// store holds under it, and a leg not applied here is an error.
func TestQualSP238AppliedLegItemOfAShard(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	w.acknowledgeMember(0, 1, 2)
	output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 6)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)

	// Shard 0 applies both of its legs; shard 1 only the type leg; shard 2 none.
	w.apply(0, legs[0])
	w.apply(0, legs[3])
	w.apply(1, legs[1])
	for effect, id := range ids {
		key, value, readErr := w.shards[0].function.AppliedLeg(id)
		require.NoError(t, readErr)
		require.Equal(t, w.appliedKey(id, 0), key, "the item's key, derived independently")
		account, loadErr := w.shards[0].store.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		stored, _, loadErr := account.(interface {
			RetrieveValue([]byte) ([]byte, uint32, error)
		}).RetrieveValue(key)
		require.NoError(t, loadErr)
		require.NotEmpty(t, stored)
		require.Equal(t, stored, value, "the exact item of the shard's store")
		value[0] ^= 1
		_, again, readErr := w.shards[0].function.AppliedLeg(id)
		require.NoError(t, readErr)
		require.Equal(t, stored, again, "a copy each time")

		_, _, readErr = w.shards[2].function.AppliedLeg(id)
		require.ErrorIs(t, readErr, ErrInvalidAdminEffect, "shard 2 applied nothing")
		key1, _, readErr := w.shards[1].function.AppliedLeg(id)
		if effect == 0 {
			require.NoError(t, readErr)
			require.Equal(t, w.appliedKey(id, 1), key1, "the leg index is the shard's own number")
			require.NotEqual(t, key, key1)
		} else {
			require.ErrorIs(t, readErr, ErrInvalidAdminEffect, "shard 1 has not applied the second effect's leg")
		}
	}
	require.NotEqual(t, ids[0], ids[1])
	_, _, err = w.shards[0].function.AppliedLeg(ids[0][:31])
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	_, _, err = w.shards[0].function.AppliedLeg(bytes.Repeat([]byte{9}, 32))
	require.ErrorIs(t, err, ErrInvalidAdminEffect, "an effect never opened")
	_, _, err = (*AdminEffectFunction)(nil).AppliedLeg(ids[0])
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
}

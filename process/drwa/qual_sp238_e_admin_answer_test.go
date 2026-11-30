package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 67 (measured by Lane S, 3b750645c4): an admin leg is a native
// asynchronous call, so the shard's answer comes back to the metachain ESDT
// system contract as the native callback, carrying what the leg brought less
// the destination work. No reader took it: it ended at the contract's own
// "invalid method to call", its whole gas burned. Remedy (1), decided by
// Claude A on the recorded decisions:
//   - owner decision 29.1 A: "evidence only, as built" - the native callback
//     sets no bit;
//   - 29.2 A: the outcome is the Acknowledge with evidence, paid by its sender;
//   - Part A L5500: the origin prepays the "ack return";
//   - L5460-5461: no ack is silently dropped.
// The answer names its carrier first, as every other carrier's does; the
// metachain's reader takes an answer of an open leg of an open effect, writes
// nothing, applies no outcome, and uses only the answer work of the effect's
// retained price - the rest of the callback's gas goes back.

// sp238EAnswer is the native callback of one leg's answer, as processor V2
// delivers it to the metachain ESDT system contract: the return code, then
// the answer's return data.
func sp238EAnswer(shard uint32, gas uint64, returnData ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(shard), CallValue: big.NewInt(0),
		GasProvided: gas, CallType: vmData.AsynchronousCallBack, Arguments: append([][]byte{{byte(vmcommon.Ok)}}, returnData...)},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
}

func TestQualSP238TheAdminLegsAnswerNamesItsCarrierFirst(t *testing.T) {
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	for shard := uint32(0); shard < 3; shard++ {
		output, err := w.shards[shard].deliver(transfers[shard])
		require.NoError(t, err)
		require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), id, w.envelope(transfers[shard]).legID}, output.ReturnData)
		require.Equal(t, uint64(sp232LegGas-40), output.GasRemaining, "what the leg brought less the destination work")
	}
}

func TestQualSP238TheAdminAnswerIsAcceptedWithoutAnOutcome(t *testing.T) {
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	price := sp232Price()
	for _, shard := range []uint32{2, 0, 1} {
		output, err := w.shards[shard].deliver(transfers[shard])
		require.NoError(t, err)
		answer := sp238EAnswer(shard, output.GasRemaining, output.ReturnData...)

		before := w.fundingState(id)
		root, journal := w.metaRoot(), w.meta.store.JournalLen()
		used, err := w.effects.Answer(answer)
		require.NoError(t, err, "shard %d", shard)
		require.Equal(t, price.Success, used, "only the answer work of the retained price")
		require.Less(t, used, answer.GasProvided, "the rest of the callback's gas goes back")
		require.Equal(t, root, w.metaRoot(), "the answer writes nothing")
		require.Equal(t, journal, w.meta.store.JournalLen(), "the answer writes nothing")
		require.Equal(t, before, w.fundingState(id), "no outcome is applied")
		open, err := w.effects.Read(id)
		require.NoError(t, err)
		require.False(t, open.HasAcknowledged(shard), "the callback sets no bit (owner decision 29.1 A)")

		// The outcome is the Acknowledge with evidence, unchanged.
		w.shards[shard].settle()
		progress, err := w.acknowledge(w.shards[shard], id, shard)
		require.NoError(t, err)
		require.True(t, progress.Applied)
		require.True(t, w.fundingState(id).HasOutcome(shard), "the outcome only by the Acknowledge")
	}
	open, err := w.effects.Read(id)
	require.NoError(t, err)
	require.Nil(t, open, "the effect closed by its last Acknowledge")
}

// Everything but the answer of an open leg of an open effect, delivered by
// that leg's shard, is refused with nothing written: the contract then gives
// its own answer, an ordinary denial.
func TestQualSP238TheAdminAnswerReaderRefusals(t *testing.T) {
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	other, _ := w.open(w.grant(1, core.ESDTRoleLocalMint))
	legID := func(shard uint32) []byte { return w.envelope(transfers[shard]).legID }
	gas := uint64(sp232LegGas - 40)
	good := func() *vmcommon.ContractCallInput {
		return sp238EAnswer(0, gas, []byte(AdminEffectFunctionName), id, legID(0))
	}
	_, err := w.effects.Answer(good())
	require.NoError(t, err, "control")

	var nilOwner *AdminEffects
	_, err = nilOwner.Answer(good())
	require.ErrorIs(t, err, ErrInvalidAdminEffect, "no owner")
	for label, change := range map[string]func(input *vmcommon.ContractCallInput){
		"a direct call":           func(input *vmcommon.ContractCallInput) { input.CallType = vmData.DirectCall },
		"an asynchronous call":    func(input *vmcommon.ContractCallInput) { input.CallType = vmData.AsynchronousCall },
		"another function":        func(input *vmcommon.ContractCallInput) { input.Function = AdminEffectFunctionName },
		"another recipient":       func(input *vmcommon.ContractCallInput) { input.RecipientAddr = bytes.Clone(core.SystemAccountAddress) },
		"a value":                 func(input *vmcommon.ContractCallInput) { input.CallValue = big.NewInt(1) },
		"no value":                func(input *vmcommon.ContractCallInput) { input.CallValue = nil },
		"a refusal's return code": func(input *vmcommon.ContractCallInput) { input.Arguments[0] = []byte{byte(vmcommon.UserError)} },
		"an empty return code":    func(input *vmcommon.ContractCallInput) { input.Arguments[0] = nil },
		"another carrier's name":  func(input *vmcommon.ContractCallInput) { input.Arguments[1] = []byte(BootstrapStateFunctionName) },
		"the answer's old form": func(input *vmcommon.ContractCallInput) {
			input.Arguments = [][]byte{{byte(vmcommon.Ok)}, id, legID(0)}
		},
		"three fields":   func(input *vmcommon.ContractCallInput) { input.Arguments = input.Arguments[:3] },
		"five fields":    func(input *vmcommon.ContractCallInput) { input.Arguments = append(input.Arguments, []byte("x")) },
		"a short caller": func(input *vmcommon.ContractCallInput) { input.CallerAddr = input.CallerAddr[:31] },
		// Lane S's pre-check (M05): without the length check the shard byte
		// is read from an empty caller - only an empty caller shows it.
		"an empty caller": func(input *vmcommon.ContractCallInput) { input.CallerAddr = nil },
		"a caller beside the system account": func(input *vmcommon.ContractCallInput) {
			input.CallerAddr = bytes.Repeat([]byte{7}, 32)
			input.CallerAddr[31] = 0
		},
		"a shard the chain does not have": func(input *vmcommon.ContractCallInput) { input.CallerAddr = registryDeltaSystemAddress(3) },
		"a foreign leg: another shard answers shard 0's leg": func(input *vmcommon.ContractCallInput) {
			input.CallerAddr = registryDeltaSystemAddress(1)
		},
		"another leg of the effect":        func(input *vmcommon.ContractCallInput) { input.Arguments[3] = legID(1) },
		"a leg id of nothing":              func(input *vmcommon.ContractCallInput) { input.Arguments[3] = w.hash("no leg") },
		"another open effect's id":         func(input *vmcommon.ContractCallInput) { input.Arguments[2] = other },
		"an unknown effect":                func(input *vmcommon.ContractCallInput) { input.Arguments[2] = w.hash("unknown") },
		"an effect id of the wrong length": func(input *vmcommon.ContractCallInput) { input.Arguments[2] = id[:31] },
		"less gas than the answer work":    func(input *vmcommon.ContractCallInput) { input.GasProvided = sp232Price().Success - 1 },
	} {
		input := good()
		change(input)
		w.denied(label, func() error { _, e := w.effects.Answer(input); return e })
	}
	_, err = w.effects.Answer(sp238EAnswer(0, gas, []byte(AdminEffectFunctionName), w.hash("unknown"), legID(0)))
	require.ErrorIs(t, err, ErrAdminEffectNotOpen)
	_, err = w.effects.Answer(nil)
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	// A node whose deployment identity is not open has no network domain.
	w.domain = nil
	w.denied("no network domain", func() error { _, e := w.effects.Answer(good()); return e })
	w.domain = sp232Domain

	// Lane S's pre-check (M14, M15): a retained envelope that is not what Open
	// wrote - its open commitment changed, or its effect id changed - is
	// refused with nothing written. Planted in the metachain's store, then put
	// back.
	planted, err := w.effects.Leg(id, 0)
	require.NoError(t, err)
	for label, change := range map[string]func(e *adminEffectEnvelope){
		"a retained envelope with another open commitment": func(e *adminEffectEnvelope) { e.openCommitment = w.hash("another commitment") },
		"a retained envelope with another effect id":       func(e *adminEffectEnvelope) { e.effectID = w.hash("another effect") },
	} {
		e, decodeErr := w.carrier().decode(planted)
		require.NoError(t, decodeErr)
		change(&e)
		corrupted, encodeErr := w.carrier().encode(e)
		require.NoError(t, encodeErr)
		w.sp238EPlantLeg(id, 0, corrupted)
		w.denied(label, func() error { _, e := w.effects.Answer(good()); return e })
		w.sp238EPlantLeg(id, 0, planted)
	}
	_, err = w.effects.Answer(good())
	require.NoError(t, err, "the retained envelope put back")

	// The answer work exactly: accepted.
	exact := good()
	exact.GasProvided = sp232Price().Success
	used, err := w.effects.Answer(exact)
	require.NoError(t, err)
	require.Equal(t, sp232Price().Success, used)

	// A leg whose bit is set is no open leg; an effect closed with its last bit
	// is no open effect.
	_, err = w.shards[0].deliver(transfers[0])
	require.NoError(t, err)
	w.shards[0].settle()
	_, err = w.acknowledge(w.shards[0], id, 0)
	require.NoError(t, err)
	w.denied("an acknowledged leg", func() error { _, e := w.effects.Answer(good()); return e })
	for shard := uint32(1); shard < 3; shard++ {
		_, err = w.shards[shard].deliver(transfers[shard])
		require.NoError(t, err)
		w.shards[shard].settle()
		_, err = w.acknowledge(w.shards[shard], id, shard)
		require.NoError(t, err)
	}
	w.denied("a closed effect", func() error {
		_, e := w.effects.Answer(sp238EAnswer(2, gas, []byte(AdminEffectFunctionName), id, legID(2)))
		return e
	})
}

// sp238EPlantLeg replaces, in the metachain's store, the retained envelope of
// one leg of an open effect.
func (w *sp232World) sp238EPlantLeg(effectID []byte, leg uint32, envelope []byte) {
	w.t.Helper()
	account, err := w.effects.codec.state.systemAccount()
	require.NoError(w.t, err)
	require.NoError(w.t, account.SaveKeyValue(w.effects.legKey(effectID, leg), envelope))
	require.NoError(w.t, w.meta.store.SaveAccount(account))
}

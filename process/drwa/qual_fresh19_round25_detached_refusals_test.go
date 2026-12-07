package drwa

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualFresh19Round25DetachedRecipientOwnersUnavailable(t *testing.T) {
	for _, owner := range []*NativeDirectHolderOwner{nil, {}} {
		out, result, gas, err := owner.executeNativeDirectFTRecipientSettlement(nil, nil, nativeValueOriginal{}, nil, nil, positionTransferBinding{}, nil, nil, 0, nil)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Nil(t, out)
		require.Nil(t, result)
		require.Zero(t, gas)
		out, err = owner.executeNativeDirectFTRecipientCredit(nil, nil, nativeValueOriginal{}, nil, nil, positionTransferBinding{}, nil)
		require.ErrorIs(t, err, errDirectHolderRoute)
		require.Nil(t, out)
	}
}

func TestQualFresh19Round25DetachedTerminalInputsRefuse(t *testing.T) {
	c := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	limits := directFTTerminalLimits{dataBytes: 256, baselineBytes: 16}
	for _, record := range []directFTTerminalRecord{{}, {kind: directFTSettlementResult}, {kind: directFTRefundResult}} {
		fields, err := record.fields(c, limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Nil(t, fields)
		raw, err := encodeDirectFTTerminal(c, record, limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Nil(t, raw)
		require.False(t, boundDirectFTTerminalOriginal(record, nil, nil, nil, nil, SourceReceiptCoordinates{}))
	}
	raw, err := bindDirectFTTerminalResult(c, nil, "", SourceReceiptCoordinates{}, nil, limits)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, raw)
	for _, input := range []string{"", "ordinary@00", "DRWASettlementReceipt@xx", "DRWASettlementReceipt@41", "DRWARefundEnvelope@41"} {
		got, err := decodeDirectFTTerminal(c, []byte(input), limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Equal(t, directFTTerminalRecord{}, got)
	}
}

// These inputs are intentionally incomplete; no source identity, valid
// record, account root, membership, signing material or admission is created.
func TestQualFresh19Round25DetachedTerminalInvalidShape(t *testing.T) {
	c := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	dummy := make([]byte, c.hasher.Size())
	limits := directFTTerminalLimits{dataBytes: 256, baselineBytes: 16}
	// Width-only placeholders have no source or membership meaning.
	for _, record := range []directFTTerminalRecord{
		{kind: directFTSettlementResult, effect: dummy, context: dummy, baseline: []byte("inapplicable")},
		{kind: directFTRefundResult, effect: dummy, context: dummy},
		{kind: directFTRefundResult, effect: dummy, context: dummy, baseline: []byte("incomplete")},
	} {
		raw, err := encodeDirectFTTerminal(c, record, limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Nil(t, raw)
	}
}

func TestQualFresh19Round25DetachedSourceNestedRecordRefuses(t *testing.T) {
	c := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	frame := func(f ...[]byte) []byte {
		t.Helper()
		b, err := c.frameBatch(true, f...)
		require.NoError(t, err)
		return b
	}
	emptySlots := func(n int) [][]byte { return make([][]byte, n) }
	limits := directFTRecordLimits{recordBytes: 4096, amountBytes: 16}
	top := emptySlots(8)
	top[0] = []byte(directFTSourceTag)
	context := emptySlots(21)
	top[3] = []byte("incomplete context")
	refuse := func(want error) {
		t.Helper()
		got, err := decodeDirectFTSourceRecord(c, nil, frame(top...), limits)
		require.ErrorIs(t, err, want)
		require.Nil(t, got)
	}
	refuse(errInvalidRegistrationRecord)
	top[3] = frame(context...)
	refuse(errInvalidRegistrationRecord)
	context[4] = frame(emptySlots(6)...)
	top[3] = frame(context...)
	refuse(errInvalidRegistrationRecord)
	top[5] = frame(emptySlots(8)...)
	refuse(errInvalidRegistrationRecord)
	top[6] = frame(emptySlots(4)...)
	refuse(errDirectHolderRoute)
	// Once the fixed-width numeric slots are present, the remaining empty
	// role/amount fields must still refuse, before any record is returned.
	origin := emptySlots(6)
	origin[2], origin[3] = make([]byte, 8), make([]byte, 8)
	context[4] = frame(origin...)
	for _, i := range []int{12, 16, 17, 18, 19} {
		context[i] = make([]byte, 8)
	}
	top[3] = frame(context...)
	refuse(errDirectHolderRoute)

}

func TestQualFresh19Round25DetachedTerminalInvalidWidth(t *testing.T) {
	c := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	limits := directFTTerminalLimits{dataBytes: 256, baselineBytes: 32}
	for _, fields := range [][][]byte{
		{{1}, []byte("E"), []byte("C"), make([]byte, 24), []byte("NOT-SETTLED")},
		{{1}, []byte("E"), []byte("C"), make([]byte, 24), []byte("SETTLED")},
	} {
		// Effect/context labels deliberately have the wrong widths.
		raw := []byte(directFTSettlementResult)
		for _, f := range fields {
			raw = append(raw, '@')
			raw = hex.AppendEncode(raw, f)
		}
		got, err := decodeDirectFTTerminal(c, raw, limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Equal(t, directFTTerminalRecord{}, got)
		upper := bytes.ToUpper(raw)
		got, err = decodeDirectFTTerminal(c, upper, limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Equal(t, directFTTerminalRecord{}, got)
	}
}

func TestQualFresh19Round25ReadCannotSubstituteCurrentEpoch(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false, func(admission *HolderDecisionAdmission, header *HeaderTimeContext, _ *currentLocalView, want HolderAppliedPlaneBinding) {
		in := admission.inputs()
		reader, err := NewNativeDirectPositionContext(in.nativeCurrent.setup, admission)
		require.NoError(t, err)
		root, journal := qualSP224State(t, admission.args.Accounts)
		// This is an observation request for a non-current epoch, not a
		// positive operation or an assertion that the local state is OPEN.
		view := lifecycleReadView{token: want.Token, cebEpoch: want.CEBEpoch + 1,
			cebHash: want.CEBHash, activation: "Active", lifecycle: "OPEN"}
		require.ErrorIs(t, reader.VerifyLocalSetupState(header, view, nil, nil), errSetupLocalState)
		after, afterJournal := qualSP224State(t, admission.args.Accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	})
}

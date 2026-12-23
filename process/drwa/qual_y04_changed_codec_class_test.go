package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY04CEBCodecKeepsClassAtCanonicalConsumers(t *testing.T) {
	codec := sp238CEBCodec(t)
	body := sp238CEBVectors(t)[0].body(t)
	sp238SortCEB(body)
	raw, err := encodeCEB(codec, body)
	require.NoError(t, err)
	cause := errors.New("selected CEB codec unavailable")
	pending := vm.DRWAWorkPending(cause)
	t.Run("writer", func(t *testing.T) {
		faulty := *codec
		faulty.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
			return nil, pending
		}}
		_, e := encodeCEB(&faulty, body)
		require.ErrorIs(t, e, errCEBBody)
		require.ErrorIs(t, e, cause)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(e))
		require.True(t, vm.IsDRWAHookFailure(e))
	})
	t.Run("nested reader", func(t *testing.T) {
		faulty := *codec
		reads := 0
		faulty.marshaller = &marshallerMock.MarshalizerStub{
			MarshalCalled: codec.marshaller.Marshal,
			UnmarshalCalled: func(v interface{}, raw []byte) error {
				reads++
				if reads == 4 { // body, supply, manifest, authority list
					return pending
				}
				return codec.marshaller.Unmarshal(v, raw)
			},
		}
		_, e := decodeCEB(&faulty, raw)
		require.Equal(t, 4, reads)
		require.ErrorIs(t, e, errCEBBody)
		require.ErrorIs(t, e, cause)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(e))
		require.True(t, vm.IsDRWAHookFailure(e))
	})
}

func TestY04AuthorityCodecKeepsClassAtAdmissionConsumers(t *testing.T) {
	c := qualB9Codec(t, nil)
	cause := errors.New("authority decoder unavailable")
	local := vm.DRWAConfigFault("test authority decoder", cause)
	bound := *c
	codec := *c.codec
	reads := 0
	codec.marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled: c.codec.marshaller.Marshal,
		UnmarshalCalled: func(v interface{}, raw []byte) error {
			reads++
			if reads == 1 {
				return local
			}
			return c.codec.marshaller.Unmarshal(v, raw)
		},
	}
	bound.codec = &codec
	t.Run("initial appointment", func(t *testing.T) {
		reads = 0
		_, e := bound.decodeInitial(qualB9Bytes(t, "G6"), []byte("admission\x00opaque"), []byte("independent\xc3\xa9"))
		require.ErrorIs(t, e, errInvalidRegistrationRecord)
		require.ErrorIs(t, e, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
	})
	t.Run("proposed authority", func(t *testing.T) {
		reads = 0
		raw := qualB9Bytes(t, "PA_body")
		intent := bootstrapIntentBody{proposedProgramAuthoritySetBodies: [][]byte{raw}, proposedProgramAuthoritySetHashes: [][]byte{qualB9Bytes(t, "PA_hash")}}
		_, e := bound.selectIntentPA(intent, nil, nil)
		require.ErrorIs(t, e, errInvalidRegistrationRecord)
		require.ErrorIs(t, e, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
	})
}

func TestY04EmergencyCarrierCodecKeepsClassBeforeProof(t *testing.T) {
	local := f1EmergencyNew(t, 0, nil, qualSP227Rosters(t))
	cause := errors.New("emergency carrier decoder unavailable")
	pending := vm.DRWAWorkPending(cause)
	codec := *local.o.codec
	body, err := codec.frame([]byte{1}, []byte{2}, make([]byte, 8), []byte{3})
	require.NoError(t, err)
	codec.marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled:   local.o.codec.marshaller.Marshal,
		UnmarshalCalled: func(interface{}, []byte) error { return pending },
	}
	local.o.codec = &codec
	f := &EmergencyHeadFunction{owner: local.o, work: EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096, MaxEvidence: 4096}}
	input := &vmcommon.ContractCallInput{Function: emergencyHeadCarrierFunction, RecipientAddr: registryDeltaSystemAddress(0),
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallType: vmData.AsynchronousCall,
			CallValue: big.NewInt(0), Arguments: [][]byte{body, make([]byte, 8)}, OriginalTxHash: local.o.codec.hasher.Compute("Y04 carrier"), GasPrice: 1}}
	out, err := f.ProcessBuiltinFunction(nil, nil, input)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
	require.True(t, vm.IsDRWAHookFailure(err))
}

func TestY04SourceReceiptExpectedReadbackKeepsCodecCause(t *testing.T) {
	w := newClaudeDirectFTSourceWorldShaped(t, nil)
	gate := w.gate(t, &claudeDirectFTSourceOwner{})
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	cause := errors.New("source receipt readback encoder unavailable")
	local := vm.DRWAConfigFault("receipt codec", cause)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		if e := op.withWrite(boundary, w.store, gate.reserve); e != nil {
			require.NoError(t, e, "source reservation prerequisite")
			return nil, e
		}
		if e := gate.persistRecord(op, boundary); e != nil {
			require.NoError(t, e, "source record prerequisite")
			return nil, e
		}
		original := gate.accounting.funding.codec.marshaller
		writes := 0
		gate.accounting.funding.codec.marshaller = &marshallerMock.MarshalizerStub{
			MarshalCalled: func(v interface{}) ([]byte, error) {
				writes++
				if writes == 4 { // write, readback roundtrip, held, expected
					return nil, local
				}
				return original.Marshal(v)
			},
			UnmarshalCalled: original.Unmarshal,
		}
		defer func() { gate.accounting.funding.codec.marshaller = original }()
		e := gate.accounting.recordPendingSourceReceipt(op, boundary, w.ctx)
		require.Equal(t, 4, writes)
		return nil, e
	})
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.True(t, vm.IsDRWAHookFailure(err))
	afterRoot, rootErr := w.store.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, w.store.JournalLen())
}

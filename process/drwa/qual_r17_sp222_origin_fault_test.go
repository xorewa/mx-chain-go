package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// Each labelled fixture supplier returns a refusal only. They do not alter
// the original committed header, SCR, proof bytes, or the acceptance checks.
type r17OriginIntegrityFault struct {
	process.HeaderIntegrityVerifier
	shard uint32
}

func (f *r17OriginIntegrityFault) Verify(h data.HeaderHandler) error {
	if h.GetShardID() == f.shard {
		return errSP222Fault
	}
	return f.HeaderIntegrityVerifier.Verify(h)
}

type r17OriginDecodeFault struct{ marshal.Marshalizer }

func (f *r17OriginDecodeFault) Unmarshal(obj interface{}, raw []byte) error {
	if _, ok := obj.(*smartContractResult.SmartContractResult); ok {
		return errSP222Fault
	}
	return f.Marshalizer.Unmarshal(obj, raw)
}

func TestQualR17SP222RegistryOriginRefusesUnavailableNativeSuppliers(t *testing.T) {
	w, b, input := r17RegistryCoverageWorld(t)
	s := w.registry.settlement
	_, origin, err := s.sourceOrigin(input)
	require.Error(t, err)
	require.Nil(t, origin)
	w.beginRegistry(b)
	root, journal := w.root(), w.store.JournalLen()
	// Keep the real selected header, miniblock and SCR, but leave the native
	// reader one byte short of the SCR's aggregate evidence charge.
	_, headerRaw, _, err := w.imp.executingBlock()
	require.NoError(t, err)
	header, err := w.imp.reader.header(headerRaw, w.registry.shard)
	require.NoError(t, err)
	savedLimit := w.imp.args.RecipientEvidenceBytes
	remaining := savedLimit
	require.True(t, recipientCharge(&remaining, headerRaw, input.CurrentTxHash))
	_, _, _, _, err = w.imp.recipientNativeMiniBlock(header.(*block.HeaderV3), core.MetachainShardId,
		w.registry.shard, input.CurrentTxHash, block.SmartContractResultBlock, &remaining)
	require.NoError(t, err)
	member, err := w.imp.recipientNativeMemberBytes(core.MetachainShardId, w.registry.shard,
		input.CurrentTxHash, block.SmartContractResultBlock, remaining)
	require.NoError(t, err)
	require.NotEmpty(t, member)
	w.imp.args.RecipientEvidenceBytes = savedLimit - remaining + len(member) - 1
	_, origin, err = s.sourceOrigin(input)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, origin)
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
	w.imp.args.RecipientEvidenceBytes = savedLimit
	assertUnavailable := func() {
		out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
		require.Error(t, err)
		require.Nil(t, out)
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.store.JournalLen())
		w.status("TOKEN-abcdef", false, false)
	}
	integrity := w.imp.reader.integrity
	for _, shard := range []uint32{0, core.MetachainShardId} {
		w.imp.reader.integrity = &r17OriginIntegrityFault{HeaderIntegrityVerifier: integrity, shard: shard}
		assertUnavailable()
	}
	w.imp.reader.integrity = integrity
	nativeMarshaller := w.imp.args.Marshaller
	w.imp.args.Marshaller = &r17OriginDecodeFault{nativeMarshaller}
	assertUnavailable()
	w.imp.args.Marshaller = nativeMarshaller
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.status("TOKEN-abcdef", true, false)
	w.commitRegistry(b)
}

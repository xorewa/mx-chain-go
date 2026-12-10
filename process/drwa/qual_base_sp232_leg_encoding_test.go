package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A native serialization failure while constructing a leg must refuse the
// entire opening before retaining funding or publishing output.
func TestQualBaseSP232LegEncodingUnavailable(t *testing.T) {
	w := sp232New(t)
	request := w.grant(1, core.ESDTRoleLocalMint)
	id := w.effectID(request)
	original := w.effects.codec.marshaller
	fault := errors.New("test leg serialization unavailable")
	hits := 0
	w.effects.codec.marshaller = &testscommon.MarshallerStub{
		MarshalCalled: func(v interface{}) ([]byte, error) {
			if b, ok := v.(*batch.Batch); ok && len(b.Data) == 4 && string(b.Data[0]) == "DRWA/ADMIN/LEG/candidate1" {
				hits++
				return nil, fault
			}
			return original.Marshal(v)
		},
		UnmarshalCalled: original.Unmarshal,
	}
	t.Cleanup(func() { w.effects.codec.marshaller = original })
	root, journal := w.metaRoot(), w.meta.store.JournalLen()
	output := &vmcommon.VMOutput{}
	got, remaining, err := w.effects.Open(output, request, 1000)
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	require.Equal(t, ErrInvalidAdminEffect, err)
	require.Equal(t, 1, hits)
	require.Nil(t, got)
	require.Zero(t, remaining)
	require.Equal(t, &vmcommon.VMOutput{}, output)
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, journal, w.meta.store.JournalLen())
	w.effects.codec.marshaller = original
	open, err := w.effects.Read(id)
	require.NoError(t, err)
	require.Nil(t, open)
	funded, err := w.funding.Read(AdminEffectCarrierClass, id)
	require.NoError(t, err)
	require.Nil(t, funded)
	got, remaining, err = w.effects.Open(output, request, 1000)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Equal(t, uint64(1000-100-sp232LegGas), remaining)
	transfers := sp232Transfers(output)
	require.Len(t, transfers, 1)
	open, err = w.effects.Read(id)
	require.NoError(t, err)
	require.NotNil(t, open)
	require.Equal(t, id, open.EffectID)
	require.Equal(t, w.envelope(transfers[0]).openCommitment, open.Commitment)
	require.Equal(t, uint32(1), open.Legs)
	require.NotNil(t, w.fundingState(id))
}

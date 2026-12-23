package processing

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualY17SelectedMetaSavedCursorDecodeCause(t *testing.T) {
	o := newQualT4Owner(t)
	unit := testscommon.CreateMemUnit()
	o.source.selectedMeta = &selectedMetaContextHistory{
		retention: &drwaFinalityEvidenceRetention{store: unit}, maxBytes: 8192,
	}
	require.NoError(t, unit.Put([]byte(selectedMetaReplayKey), []byte("{")))
	_, err := o.source.loadReplayCursor()
	var syntax *json.SyntaxError
	require.ErrorAs(t, err, &syntax)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	o.accountsUnchanged()
}

func TestQualY17SelectedMetaCaptureEncodingCause(t *testing.T) {
	o := newQualT4Owner(t)
	o.source.selectedMeta = &selectedMetaContextHistory{
		retention: &drwaFinalityEvidenceRetention{store: testscommon.CreateMemUnit()}, maxBytes: 8192,
	}
	o.frontier.PrevHash = make([]byte, o.hasher.Size())
	encodeFault := errors.New("selected-meta current header encoding failed")
	o.source.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
		return nil, encodeFault
	}}
	err := o.source.CaptureValidatedMetaContext(o.frontier,
		o.hasher.Compute("selected meta predecessor"), o.hasher.Compute("selected meta current"), o.frontier.Nonce)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, err, encodeFault)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Nil(t, o.source.selectedMetaPending)
	o.accountsUnchanged()
}

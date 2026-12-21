package api

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
)

type qualSixCarrierTypesSource struct {
	got     process.TxTypeHandler
	wrapped process.TxTypeHandler
	err     error
}

func (s *qualSixCarrierTypesSource) DRWANativeCarrierTxTypes(inner process.TxTypeHandler) (process.TxTypeHandler, error) {
	s.got = inner
	return s.wrapped, s.err
}

// Owner entry 331, option C: the API's classifier is the one the process
// components give for a DRWA execution shard; any other components leave the
// API's own classifier unchanged.
func TestQualClaudeSixAPITxTypesFollowTheProcessComponents(t *testing.T) {
	inner := &testscommon.TxTypeHandlerMock{}

	kept, err := drwaAPITxTypes(struct{}{}, inner)
	require.NoError(t, err)
	require.True(t, kept == process.TxTypeHandler(inner), "components without the DRWA accessor keep the API classifier")

	wrapped := &testscommon.TxTypeHandlerMock{}
	source := &qualSixCarrierTypesSource{wrapped: wrapped}
	got, err := drwaAPITxTypes(source, inner)
	require.NoError(t, err)
	require.True(t, source.got == process.TxTypeHandler(inner), "the API classifier is what the components wrap")
	require.True(t, got == process.TxTypeHandler(wrapped))

	failing := &qualSixCarrierTypesSource{err: errors.New("refused")}
	_, err = drwaAPITxTypes(failing, inner)
	require.EqualError(t, err, "refused")
}

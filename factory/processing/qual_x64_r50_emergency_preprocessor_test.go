package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50EmergencyReadinessRequiresBothPreprocessorsToAcceptIt(t *testing.T) {
	ready := &x46AssemblyReadiness{}
	failure := errors.New("SCR preprocessor unavailable")
	missing := &preprocMocks.PreProcessorContainerMock{GetCalled: func(kind block.Type) (process.PreProcessor, error) {
		require.Equal(t, block.SmartContractResultBlock, kind)
		return nil, failure
	}}
	require.ErrorIs(t, bindEmergencyPreprocessors(ready, missing), failure)

	wrong := &preprocMocks.PreProcessorContainerMock{GetCalled: func(kind block.Type) (process.PreProcessor, error) {
		require.Equal(t, block.SmartContractResultBlock, kind)
		return &preprocMocks.PreProcessorMock{}, nil
	}}
	require.ErrorIs(t, bindEmergencyPreprocessors(ready, wrong), drwa.ErrEmergencyHead)
	proposal := &x46AssemblyPreprocessor{}
	proposalContainer := &preprocMocks.PreProcessorContainerMock{GetCalled: func(kind block.Type) (process.PreProcessor, error) {
		require.Equal(t, block.SmartContractResultBlock, kind)
		return proposal, nil
	}}
	require.ErrorIs(t, bindEmergencyPreprocessors(ready, proposalContainer, missing), failure)
	require.Same(t, ready, proposal.ready, "the proposal reader cannot silently stand in for missing execution readiness")
}

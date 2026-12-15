package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

type x48SelectedHolderTime struct {
	drwa.HeaderTimeSource
	context *drwa.HeaderTimeContext
}

func (s *x48SelectedHolderTime) EvaluatedHeaderTimeContext() (*drwa.HeaderTimeContext, error) {
	return s.context, nil
}

// The production finality/retention owner must itself supply holder history.
// An empty installation has no accepted native original and must stay closed.
func TestX48HolderOriginalHistorySourceMissingInputs(t *testing.T) {
	var source drwa.NativeHolderHistorySource = &drwaFinalityEvidence{}
	require.Error(t, source.VerifyFirstHolderRecord(nil, nil, nil, nil))
	_, err := source.RetainedHolderRecord(nil, nil, nil, nil)
	require.Error(t, err)
	_, err = source.HolderDecisionOriginAuthority(nil, nil, drwa.NativeHolderCanonicalHead{})
	require.Error(t, err)
	require.Error(t, source.VerifyHolderPromotion(nil, 0, nil, nil, nil, nil))
	_, err = source.(drwa.NativeHolderSuccessHistorySource).ReadHolderSuccessAssociation(nil, nil, drwa.NativeHolderCanonicalHead{})
	require.Error(t, err)
	_, err = source.(drwa.NativeHolderSuccessHistorySource).ReadHolderSuccessPromotion(nil, drwa.NativeHolderCanonicalHead{}, nil, nil)
	require.Error(t, err)
}

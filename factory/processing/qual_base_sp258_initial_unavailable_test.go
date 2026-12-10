package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// A reader with no installed history cannot produce a local origin root.
// This is an unavailable-dependency control, not an authenticated selection.
func TestQualBaseSP258InitialHistoryUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source *drwaFinalityEvidence
	}{
		{"absent reader", nil},
		{"unconfigured reader", &drwaFinalityEvidence{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				root, err := tc.source.readSelectedNativeHistory(drwa.NativeInitialPlaneBinding{}, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Nil(t, root)
				require.ErrorIs(t, tc.source.verifySelectedNativeHistory(drwa.NativeInitialPlaneBinding{}, nil), drwa.ErrFinalityImport)
			}
		})
	}
}

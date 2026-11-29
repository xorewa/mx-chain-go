package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Equality distinguishes ordinary generated display records, independent
// informational counts and different concrete message types. These are
// detached DTOs, not operations, account data or authorization decisions.
func TestQualSP218Z2OrdinaryESDTRecordTypeAndCountComparison(t *testing.T) {
	firstV1, secondV1 := &ESDTDataV1{NumWiped: 7}, &ESDTDataV1{NumWiped: 8}
	require.True(t, firstV1.Equal(ESDTDataV1{NumWiped: 7}))
	require.False(t, firstV1.Equal(secondV1))
	require.False(t, secondV1.Equal(firstV1))

	firstV2, secondV2 := &ESDTDataV2{NumWiped: 7}, &ESDTDataV2{NumWiped: 8}
	require.True(t, firstV2.Equal(ESDTDataV2{NumWiped: 7}))
	require.False(t, firstV2.Equal(secondV2))
	require.False(t, secondV2.Equal(firstV2))

	config := &ESDTConfig{}
	labels := &ESDTRoles{}
	require.False(t, config.Equal(labels))
	require.False(t, labels.Equal(config))
}

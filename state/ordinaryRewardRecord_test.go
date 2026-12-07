package state

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOrdinaryRewardRecordPreservesPreviousPeriodAndFees(t *testing.T) {
	t.Parallel()
	info := &ValidatorInfo{}
	info.SetList("waiting")
	info.SetIndex(4)
	info.SetPreviousList("new")
	info.SetListAndIndex("eligible", 7, true)
	require.Equal(t, "waiting", info.PreviousList)
	require.EqualValues(t, 4, info.PreviousIndex)
	require.Equal(t, "eligible", info.List)
	require.EqualValues(t, 7, info.Index)
	info.SetListAndIndex("eligible", 8, false)
	require.Equal(t, "waiting", info.PreviousList)
	require.EqualValues(t, 4, info.PreviousIndex)
	require.EqualValues(t, 8, info.Index)
	fees := big.NewInt(730)
	info.SetAccumulatedFees(fees)
	fees.SetInt64(9)
	require.Equal(t, big.NewInt(730), info.AccumulatedFees)
	info.SetRewardAddress([]byte("payee"))
	info.SetLeaderSuccess(3)
	info.SetLeaderFailure(2)
	info.SetValidatorSuccess(11)
	info.SetValidatorFailure(1)
	info.SetValidatorIgnoredSignatures(4)
	info.SetNumSelectedInSuccessBlocks(12)
	info.SetTotalLeaderSuccess(31)
	info.SetTotalLeaderFailure(5)
	info.SetTotalValidatorSuccess(42)
	info.SetTotalValidatorFailure(7)
	info.SetTotalValidatorIgnoredSignatures(8)
	require.Equal(t, []byte("payee"), info.RewardAddress)
	require.Equal(t, []uint32{3, 2, 11, 1, 4, 12}, []uint32{info.LeaderSuccess, info.LeaderFailure, info.ValidatorSuccess, info.ValidatorFailure, info.ValidatorIgnoredSignatures, info.NumSelectedInSuccessBlocks})
	require.Equal(t, []uint32{31, 5, 42, 7, 8}, []uint32{info.TotalLeaderSuccess, info.TotalLeaderFailure, info.TotalValidatorSuccess, info.TotalValidatorFailure, info.TotalValidatorIgnoredSignatures})
	clone, ok := info.ShallowClone().(*ValidatorInfo)
	require.True(t, ok)
	require.Equal(t, info, clone)
	clone.SetLeaderSuccess(0)
	clone.SetAccumulatedFees(big.NewInt(0))
	require.EqualValues(t, 3, info.LeaderSuccess)
	require.Equal(t, big.NewInt(730), info.AccumulatedFees)
}

package state

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// These are detached shared-network DTOs, not a validator or staking operation.
func TestQualSP218SharedValidatorMetadataWire(t *testing.T) {
	full := &ValidatorInfo{PublicKey: []byte("example metadata"), ShardId: 2, List: "sample", Index: 9,
		TempRating: 10, Rating: 11, RatingModifier: 1.5, RewardAddress: []byte("example address"),
		LeaderSuccess: 12, LeaderFailure: 13, ValidatorSuccess: 14, ValidatorFailure: 15,
		ValidatorIgnoredSignatures: 16, NumSelectedInSuccessBlocks: 17, AccumulatedFees: big.NewInt(18),
		TotalLeaderSuccess: 19, TotalLeaderFailure: 20, TotalValidatorSuccess: 21, TotalValidatorFailure: 22,
		TotalValidatorIgnoredSignatures: 23, PreviousList: "previous", PreviousIndex: 24}
	for _, value := range []*ValidatorInfo{full, {AccumulatedFees: big.NewInt(0)}} {
		wire, err := value.Marshal()
		require.NoError(t, err)
		require.Equal(t, value.Size(), len(wire))
		buf := make([]byte, value.Size())
		n, err := value.MarshalTo(buf)
		require.NoError(t, err)
		require.Equal(t, wire, buf[:n])
		out := &ValidatorInfo{}
		require.NoError(t, out.Unmarshal(wire))
		require.Equal(t, value, out)
		// Valid future protobuf fields are ignored by the older shared DTO.
		withExtension := append(append([]byte{}, wire...), 0xa0, 0x06, 0x01, 0xa9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8, 0xb2, 0x06, 0x01, 0x61, 0xbd, 0x06, 1, 2, 3, 4)
		fromExtension := &ValidatorInfo{}
		require.NoError(t, fromExtension.Unmarshal(withExtension))
		require.True(t, value.Equal(fromExtension))
		require.True(t, value.Equal(out))
		require.True(t, value.Equal(*out))
		require.NotEmpty(t, out.String())
		require.NotEmpty(t, out.GoString())
		viaXXX := &ValidatorInfo{}
		x, err := value.XXX_Marshal(make([]byte, 0, value.Size()), false)
		require.NoError(t, err)
		require.Equal(t, wire, x)
		require.NoError(t, viaXXX.XXX_Unmarshal(x))
		require.True(t, value.Equal(viaXXX))
		require.Equal(t, value.Size(), value.XXX_Size())
		viaXXX.Reset()
		require.Equal(t, ValidatorInfo{}, *viaXXX)
		desc, index := value.Descriptor()
		require.NotEmpty(t, desc)
		require.Equal(t, []int{0}, index)
	}
	// The all-fields sample also proves that each independently changed
	// metadata field is distinguished by generated equality.
	for i := 0; i < reflect.TypeOf(*full).NumField(); i++ {
		copyValue := *full
		field := reflect.ValueOf(&copyValue).Elem().Field(i)
		if field.Type() == reflect.TypeOf((*big.Int)(nil)) {
			field.Set(reflect.ValueOf(big.NewInt(0)))
		} else {
			field.Set(reflect.Zero(field.Type()))
		}
		require.False(t, full.Equal(&copyValue), reflect.TypeOf(*full).Field(i).Name)
	}
	var absent *ValidatorInfo
	require.True(t, absent.Equal(nil))
	require.False(t, full.Equal(absent))
	require.False(t, absent.Equal(full))
	require.False(t, full.Equal("not metadata"))
	require.Equal(t, 0, absent.Size())
	zero := ValidatorInfo{}
	require.Equal(t, full.PublicKey, full.GetPublicKey())
	require.Equal(t, zero.PublicKey, absent.GetPublicKey())
	require.Equal(t, full.ShardId, full.GetShardId())
	require.Equal(t, zero.ShardId, absent.GetShardId())
	require.Equal(t, full.List, full.GetList())
	require.Equal(t, zero.List, absent.GetList())
	require.Equal(t, full.Index, full.GetIndex())
	require.Equal(t, zero.Index, absent.GetIndex())
	require.Equal(t, full.TempRating, full.GetTempRating())
	require.Equal(t, zero.TempRating, absent.GetTempRating())
	require.Equal(t, full.Rating, full.GetRating())
	require.Equal(t, zero.Rating, absent.GetRating())
	require.Equal(t, full.RatingModifier, full.GetRatingModifier())
	require.Equal(t, zero.RatingModifier, absent.GetRatingModifier())
	require.Equal(t, full.RewardAddress, full.GetRewardAddress())
	require.Equal(t, zero.RewardAddress, absent.GetRewardAddress())
	require.Equal(t, full.LeaderSuccess, full.GetLeaderSuccess())
	require.Equal(t, zero.LeaderSuccess, absent.GetLeaderSuccess())
	require.Equal(t, full.LeaderFailure, full.GetLeaderFailure())
	require.Equal(t, zero.LeaderFailure, absent.GetLeaderFailure())
	require.Equal(t, full.ValidatorSuccess, full.GetValidatorSuccess())
	require.Equal(t, zero.ValidatorSuccess, absent.GetValidatorSuccess())
	require.Equal(t, full.ValidatorFailure, full.GetValidatorFailure())
	require.Equal(t, zero.ValidatorFailure, absent.GetValidatorFailure())
	require.Equal(t, full.ValidatorIgnoredSignatures, full.GetValidatorIgnoredSignatures())
	require.Equal(t, zero.ValidatorIgnoredSignatures, absent.GetValidatorIgnoredSignatures())
	require.Equal(t, full.NumSelectedInSuccessBlocks, full.GetNumSelectedInSuccessBlocks())
	require.Equal(t, zero.NumSelectedInSuccessBlocks, absent.GetNumSelectedInSuccessBlocks())
	require.Equal(t, full.AccumulatedFees, full.GetAccumulatedFees())
	require.Equal(t, zero.AccumulatedFees, absent.GetAccumulatedFees())
	require.Equal(t, full.TotalLeaderSuccess, full.GetTotalLeaderSuccess())
	require.Equal(t, zero.TotalLeaderSuccess, absent.GetTotalLeaderSuccess())
	require.Equal(t, full.TotalLeaderFailure, full.GetTotalLeaderFailure())
	require.Equal(t, zero.TotalLeaderFailure, absent.GetTotalLeaderFailure())
	require.Equal(t, full.TotalValidatorSuccess, full.GetTotalValidatorSuccess())
	require.Equal(t, zero.TotalValidatorSuccess, absent.GetTotalValidatorSuccess())
	require.Equal(t, full.TotalValidatorFailure, full.GetTotalValidatorFailure())
	require.Equal(t, zero.TotalValidatorFailure, absent.GetTotalValidatorFailure())
	require.Equal(t, full.TotalValidatorIgnoredSignatures, full.GetTotalValidatorIgnoredSignatures())
	require.Equal(t, zero.TotalValidatorIgnoredSignatures, absent.GetTotalValidatorIgnoredSignatures())
	require.Equal(t, full.PreviousList, full.GetPreviousList())
	require.Equal(t, zero.PreviousList, absent.GetPreviousList())
	require.Equal(t, full.PreviousIndex, full.GetPreviousIndex())
	require.Equal(t, zero.PreviousIndex, absent.GetPreviousIndex())
}

func TestQualSP218SharedShardValidatorMetadataWire(t *testing.T) {
	full := &ShardValidatorInfo{PublicKey: []byte("sample"), ShardId: 2, List: "current", Index: 3,
		TempRating: 4, PreviousList: "previous", PreviousIndex: 5}
	canonical, err := (&ShardValidatorInfo{PublicKey: []byte("a"), ShardId: 2}).Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x0a, 0x01, 0x61, 0x10, 0x02}, canonical)
	for _, value := range []*ShardValidatorInfo{full, {}} {
		wire, err := value.Marshal()
		require.NoError(t, err)
		buf := make([]byte, value.Size())
		n, err := value.MarshalTo(buf)
		require.NoError(t, err)
		require.Equal(t, wire, buf[:n])
		out := &ShardValidatorInfo{}
		require.NoError(t, out.Unmarshal(wire))
		require.Equal(t, value, out)
		// Valid future protobuf fields are ignored by the older shared DTO.
		withExtension := append(append([]byte{}, wire...), 0xa0, 0x06, 0x01, 0xa9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8, 0xb2, 0x06, 0x01, 0x61, 0xbd, 0x06, 1, 2, 3, 4)
		fromExtension := &ShardValidatorInfo{}
		require.NoError(t, fromExtension.Unmarshal(withExtension))
		require.True(t, value.Equal(fromExtension))
		require.True(t, value.Equal(out))
		require.True(t, value.Equal(*out))
		require.NotEmpty(t, value.String())
		require.NotEmpty(t, value.GoString())
		x, err := value.XXX_Marshal(make([]byte, 0, value.Size()), false)
		require.NoError(t, err)
		require.Equal(t, wire, x)
		require.NoError(t, out.XXX_Unmarshal(x))
		require.Equal(t, value.Size(), out.XXX_Size())
		out.Reset()
		require.Equal(t, ShardValidatorInfo{}, *out)
		desc, index := value.Descriptor()
		require.NotEmpty(t, desc)
		require.Equal(t, []int{1}, index)
	}
	for i := 0; i < reflect.TypeOf(*full).NumField(); i++ {
		copyValue := *full
		field := reflect.ValueOf(&copyValue).Elem().Field(i)
		field.Set(reflect.Zero(field.Type()))
		require.False(t, full.Equal(&copyValue), reflect.TypeOf(*full).Field(i).Name)
	}
	var absent *ShardValidatorInfo
	require.True(t, absent.Equal(nil))
	require.False(t, full.Equal(absent))
	require.False(t, absent.Equal(full))
	require.False(t, full.Equal("not metadata"))
	require.Equal(t, 0, absent.Size())
	zero := ShardValidatorInfo{}
	require.Equal(t, full.PublicKey, full.GetPublicKey())
	require.Equal(t, zero.PublicKey, absent.GetPublicKey())
	require.Equal(t, full.ShardId, full.GetShardId())
	require.Equal(t, zero.ShardId, absent.GetShardId())
	require.Equal(t, full.List, full.GetList())
	require.Equal(t, zero.List, absent.GetList())
	require.Equal(t, full.Index, full.GetIndex())
	require.Equal(t, zero.Index, absent.GetIndex())
	require.Equal(t, full.TempRating, full.GetTempRating())
	require.Equal(t, zero.TempRating, absent.GetTempRating())
	require.Equal(t, full.PreviousList, full.GetPreviousList())
	require.Equal(t, zero.PreviousList, absent.GetPreviousList())
	require.Equal(t, full.PreviousIndex, full.GetPreviousIndex())
	require.Equal(t, zero.PreviousIndex, absent.GetPreviousIndex())
}

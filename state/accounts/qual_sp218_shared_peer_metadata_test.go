package accounts

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached shared-network metadata; no peer-account state is installed.
func TestQualSP218SharedPeerMetadataWire(t *testing.T) {
	full := &PeerAccountData{BLSPublicKey: []byte("metadata sample"), RewardAddress: []byte("sample address"),
		ShardId: 2, ValidatorSuccessRate: SignRate{NumSuccess: 3, NumFailure: 4},
		LeaderSuccessRate: SignRate{NumSuccess: 5, NumFailure: 6}, ValidatorIgnoredSignaturesRate: 7,
		Rating: 8, TempRating: 9, AccumulatedFees: big.NewInt(10), NumSelectedInSuccessBlocks: 11,
		IndexInList: 12, List: "sample", ConsecutiveProposerMisses: 13,
		TotalValidatorSuccessRate: SignRate{NumSuccess: 14, NumFailure: 15},
		TotalLeaderSuccessRate:    SignRate{NumSuccess: 16, NumFailure: 17}, TotalValidatorIgnoredSignaturesRate: 18,
		Nonce: 19, UnStakedEpoch: 20, PreviousList: "previous", PreviousIndexInList: 21}
	for _, value := range []*PeerAccountData{full, {AccumulatedFees: big.NewInt(0)}} {
		wire, err := value.Marshal()
		require.NoError(t, err)
		require.Equal(t, value.Size(), len(wire))
		buf := make([]byte, value.Size())
		n, err := value.MarshalTo(buf)
		require.NoError(t, err)
		require.Equal(t, wire, buf[:n])
		out := &PeerAccountData{}
		require.NoError(t, out.Unmarshal(wire))
		require.Equal(t, value, out)
		// Valid future protobuf fields are ignored by the older shared DTO.
		withExtension := append(append([]byte{}, wire...), 0xa0, 0x06, 0x01, 0xa9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8, 0xb2, 0x06, 0x01, 0x61, 0xbd, 0x06, 1, 2, 3, 4)
		fromExtension := &PeerAccountData{}
		require.NoError(t, fromExtension.Unmarshal(withExtension))
		require.True(t, value.Equal(fromExtension))
		require.True(t, value.Equal(out))
		require.True(t, value.Equal(*out))
		require.NotEmpty(t, out.String())
		require.NotEmpty(t, out.GoString())
		x, err := value.XXX_Marshal(make([]byte, 0, value.Size()), false)
		require.NoError(t, err)
		require.Equal(t, wire, x)
		require.NoError(t, out.XXX_Unmarshal(x))
		require.Equal(t, value.Size(), out.XXX_Size())
		out.Reset()
		require.Equal(t, PeerAccountData{}, *out)
		desc, index := value.Descriptor()
		require.NotEmpty(t, desc)
		require.Equal(t, []int{1}, index)
	}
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
	var absent *PeerAccountData
	require.True(t, absent.Equal(nil))
	require.False(t, full.Equal(absent))
	require.False(t, absent.Equal(full))
	require.False(t, full.Equal("not metadata"))
	require.Equal(t, 0, absent.Size())
	zero := PeerAccountData{}
	require.Equal(t, full.BLSPublicKey, full.GetBLSPublicKey())
	require.Equal(t, zero.BLSPublicKey, absent.GetBLSPublicKey())
	require.Equal(t, full.RewardAddress, full.GetRewardAddress())
	require.Equal(t, zero.RewardAddress, absent.GetRewardAddress())
	require.Equal(t, full.ShardId, full.GetShardId())
	require.Equal(t, zero.ShardId, absent.GetShardId())
	require.Equal(t, full.ValidatorSuccessRate, full.GetValidatorSuccessRate())
	require.Equal(t, zero.ValidatorSuccessRate, absent.GetValidatorSuccessRate())
	require.Equal(t, full.LeaderSuccessRate, full.GetLeaderSuccessRate())
	require.Equal(t, zero.LeaderSuccessRate, absent.GetLeaderSuccessRate())
	require.Equal(t, full.ValidatorIgnoredSignaturesRate, full.GetValidatorIgnoredSignaturesRate())
	require.Equal(t, zero.ValidatorIgnoredSignaturesRate, absent.GetValidatorIgnoredSignaturesRate())
	require.Equal(t, full.Rating, full.GetRating())
	require.Equal(t, zero.Rating, absent.GetRating())
	require.Equal(t, full.TempRating, full.GetTempRating())
	require.Equal(t, zero.TempRating, absent.GetTempRating())
	require.Equal(t, full.AccumulatedFees, full.GetAccumulatedFees())
	require.Equal(t, zero.AccumulatedFees, absent.GetAccumulatedFees())
	require.Equal(t, full.NumSelectedInSuccessBlocks, full.GetNumSelectedInSuccessBlocks())
	require.Equal(t, zero.NumSelectedInSuccessBlocks, absent.GetNumSelectedInSuccessBlocks())
	require.Equal(t, full.IndexInList, full.GetIndexInList())
	require.Equal(t, zero.IndexInList, absent.GetIndexInList())
	require.Equal(t, full.List, full.GetList())
	require.Equal(t, zero.List, absent.GetList())
	require.Equal(t, full.ConsecutiveProposerMisses, full.GetConsecutiveProposerMisses())
	require.Equal(t, zero.ConsecutiveProposerMisses, absent.GetConsecutiveProposerMisses())
	require.Equal(t, full.TotalValidatorSuccessRate, full.GetTotalValidatorSuccessRate())
	require.Equal(t, zero.TotalValidatorSuccessRate, absent.GetTotalValidatorSuccessRate())
	require.Equal(t, full.TotalLeaderSuccessRate, full.GetTotalLeaderSuccessRate())
	require.Equal(t, zero.TotalLeaderSuccessRate, absent.GetTotalLeaderSuccessRate())
	require.Equal(t, full.TotalValidatorIgnoredSignaturesRate, full.GetTotalValidatorIgnoredSignaturesRate())
	require.Equal(t, zero.TotalValidatorIgnoredSignaturesRate, absent.GetTotalValidatorIgnoredSignaturesRate())
	require.Equal(t, full.Nonce, full.GetNonce())
	require.Equal(t, zero.Nonce, absent.GetNonce())
	require.Equal(t, full.UnStakedEpoch, full.GetUnStakedEpoch())
	require.Equal(t, zero.UnStakedEpoch, absent.GetUnStakedEpoch())
	require.Equal(t, full.PreviousList, full.GetPreviousList())
	require.Equal(t, zero.PreviousList, absent.GetPreviousList())
	require.Equal(t, full.PreviousIndexInList, full.GetPreviousIndexInList())
	require.Equal(t, zero.PreviousIndexInList, absent.GetPreviousIndexInList())
}

func TestQualSP218SharedPeerSignRateWire(t *testing.T) {
	for _, value := range []*SignRate{{NumSuccess: 7, NumFailure: 9}, {}} {
		wire, err := value.Marshal()
		require.NoError(t, err)
		buf := make([]byte, value.Size())
		n, err := value.MarshalTo(buf)
		require.NoError(t, err)
		require.Equal(t, wire, buf[:n])
		out := &SignRate{}
		require.NoError(t, out.Unmarshal(wire))
		require.Equal(t, value, out)
		// Valid future protobuf fields are ignored by the older shared DTO.
		withExtension := append(append([]byte{}, wire...), 0xa0, 0x06, 0x01, 0xa9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8, 0xb2, 0x06, 0x01, 0x61, 0xbd, 0x06, 1, 2, 3, 4)
		fromExtension := &SignRate{}
		require.NoError(t, fromExtension.Unmarshal(withExtension))
		require.True(t, value.Equal(fromExtension))
		require.True(t, value.Equal(out))
		require.True(t, value.Equal(*out))
		require.Equal(t, value.NumSuccess, out.GetNumSuccess())
		require.Equal(t, value.NumFailure, out.GetNumFailure())
		require.NotEmpty(t, out.String())
		require.NotEmpty(t, out.GoString())
		x, err := value.XXX_Marshal(make([]byte, 0, value.Size()), false)
		require.NoError(t, err)
		require.Equal(t, wire, x)
		require.NoError(t, out.XXX_Unmarshal(x))
		require.Equal(t, value.Size(), out.XXX_Size())
		out.Reset()
		require.Equal(t, SignRate{}, *out)
		desc, index := value.Descriptor()
		require.NotEmpty(t, desc)
		require.Equal(t, []int{0}, index)
	}
	a := &SignRate{NumSuccess: 7, NumFailure: 9}
	canonical, err := a.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x08, 0x07, 0x10, 0x09}, canonical)
	require.False(t, a.Equal(&SignRate{NumSuccess: 8, NumFailure: 9}))
	require.False(t, a.Equal(&SignRate{NumSuccess: 7, NumFailure: 8}))
	var absent *SignRate
	require.True(t, absent.Equal(nil))
	require.False(t, a.Equal(absent))
	require.False(t, absent.Equal(a))
	require.False(t, a.Equal("not metadata"))
	require.Equal(t, 0, absent.Size())
}

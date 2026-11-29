package dblookupext

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached history-report metadata only. Numeric and byte labels are not
// observations of a real block, notarization, receipt or chain state.
func TestQualSP218Z2OrdinaryMiniblockCompleteWire(t *testing.T) {
	input := &MiniblockMetadata{
		SourceShardID: 1, DestinationShardID: 2, Round: 300, HeaderNonce: 11,
		HeaderHash: []byte("h"), MiniblockHash: []byte("m"), DeprecatedStatus: []byte("old"),
		Epoch: 3, NotarizedAtSourceInMetaNonce: 5, NotarizedAtDestinationInMetaNonce: 6,
		NotarizedAtSourceInMetaHash: []byte("s"), NotarizedAtDestinationInMetaHash: []byte("d"), Type: 1,
	}
	want := []byte{
		0x08, 1, 0x10, 2, 0x18, 0xac, 2, 0x20, 11,
		0x2a, 1, 'h', 0x32, 1, 'm', 0x3a, 3, 'o', 'l', 'd',
		0x40, 3, 0x48, 5, 0x50, 6, 0x5a, 1, 's', 0x62, 1, 'd', 0x68, 1,
	}

	require.Equal(t, len(want), input.Size())
	wire, err := input.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, wire)
	var decoded MiniblockMetadata
	require.NoError(t, decoded.Unmarshal(wire))
	require.True(t, input.Equal(&decoded))
	require.True(t, input.Equal(decoded))
	require.Equal(t, uint32(1), decoded.GetSourceShardID())
	require.Equal(t, uint32(2), decoded.GetDestinationShardID())
	require.Equal(t, uint64(300), decoded.GetRound())
	require.Equal(t, uint64(11), decoded.GetHeaderNonce())
	require.Equal(t, []byte("h"), decoded.GetHeaderHash())
	require.Equal(t, []byte("m"), decoded.GetMiniblockHash())
	require.Equal(t, []byte("old"), decoded.GetDeprecatedStatus())
	require.Equal(t, uint32(3), decoded.GetEpoch())
	require.Equal(t, uint64(5), decoded.GetNotarizedAtSourceInMetaNonce())
	require.Equal(t, uint64(6), decoded.GetNotarizedAtDestinationInMetaNonce())
	require.Equal(t, []byte("s"), decoded.GetNotarizedAtSourceInMetaHash())
	require.Equal(t, []byte("d"), decoded.GetNotarizedAtDestinationInMetaHash())
	require.Equal(t, int32(1), decoded.GetType())

	// Each independently changed DTO field distinguishes its representation.
	for _, name := range []string{
		"SourceShardID", "DestinationShardID", "Round", "HeaderNonce", "HeaderHash",
		"MiniblockHash", "DeprecatedStatus", "Epoch", "NotarizedAtSourceInMetaNonce",
		"NotarizedAtDestinationInMetaNonce", "NotarizedAtSourceInMetaHash",
		"NotarizedAtDestinationInMetaHash", "Type",
	} {
		t.Run(name, func(t *testing.T) {
			other := *input
			f := reflect.ValueOf(&other).Elem().FieldByName(name)
			switch f.Kind() {
			case reflect.Slice:
				f.SetBytes([]byte("other"))
			case reflect.Int32:
				f.SetInt(f.Int() + 1)
			default:
				f.SetUint(f.Uint() + 1)
			}
			require.False(t, input.Equal(&other))
			require.False(t, other.Equal(input))
		})
	}

	var absent *MiniblockMetadata
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*MiniblockMetadata)(nil)))
	require.False(t, absent.Equal(input))
	require.False(t, input.Equal(absent))
	require.False(t, input.Equal("not a metadata record"))
	require.Nil(t, absent.GetDeprecatedStatus())
	require.Zero(t, absent.GetNotarizedAtSourceInMetaNonce())
	require.Zero(t, absent.GetNotarizedAtDestinationInMetaNonce())
	require.Nil(t, absent.GetNotarizedAtSourceInMetaHash())
	require.Nil(t, absent.GetNotarizedAtDestinationInMetaHash())
}

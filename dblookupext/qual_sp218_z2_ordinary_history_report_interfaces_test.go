package dblookupext

import (
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/require"
)

// Generated message contracts of detached history-report DTOs. Labels are
// independent literal byte strings, never used as actual chain references.
func TestQualSP218Z2OrdinaryHistoryReportMessageInterfaces(t *testing.T) {
	type message interface {
		proto.Message
		Descriptor() ([]byte, []int)
		XXX_Unmarshal([]byte) error
		XXX_Marshal([]byte, bool) ([]byte, error)
		XXX_Size() int
		XXX_Merge(proto.Message)
		XXX_DiscardUnknown()
		MarshalTo([]byte) (int, error)
		Marshal() ([]byte, error)
		Equal(interface{}) bool
	}
	for _, tc := range []struct {
		name                   string
		value, decoded, merged message
		wire                   []byte
		index                  int
	}{
		{"miniblock", &MiniblockMetadata{Round: 17}, &MiniblockMetadata{}, &MiniblockMetadata{}, []byte{0x18, 17}, 0},
		{"epoch", &EpochByHash{Epoch: 7}, &EpochByHash{}, &EpochByHash{}, []byte{0x08, 7}, 0},
		{"nested", &ScResultsHashesAndEpoch{Epoch: 2, ScResultsHashes: [][]byte{[]byte("a"), []byte("b")}}, &ScResultsHashesAndEpoch{}, &ScResultsHashesAndEpoch{}, []byte{0x08, 2, 0x12, 1, 'a', 0x12, 1, 'b'}, 0},
		{"results", &ResultsHashesByTxHash{ReceiptsHash: []byte("q"), ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{{Epoch: 2}, {Epoch: 3}}}, &ResultsHashesByTxHash{}, &ResultsHashesByTxHash{}, []byte{0x0a, 1, 'q', 0x12, 2, 0x08, 2, 0x12, 2, 0x08, 3}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			descriptor, index := tc.value.Descriptor()
			require.NotEmpty(t, descriptor)
			require.Equal(t, []int{tc.index}, index)
			require.Equal(t, len(tc.wire), tc.value.XXX_Size())
			buf := make([]byte, len(tc.wire))
			n, err := tc.value.MarshalTo(buf)
			require.NoError(t, err)
			require.Equal(t, len(tc.wire), n)
			require.Equal(t, tc.wire, buf)
			require.NoError(t, tc.decoded.XXX_Unmarshal(buf))
			require.True(t, tc.value.Equal(tc.decoded))
			for _, deterministic := range []bool{false, true} {
				got, err := tc.decoded.XXX_Marshal(make([]byte, len(tc.wire)), deterministic)
				require.NoError(t, err)
				require.Equal(t, tc.wire, got)
			}
			tc.merged.XXX_Merge(tc.decoded)
			tc.merged.XXX_DiscardUnknown()
			require.True(t, tc.value.Equal(tc.merged))
			tc.decoded.Reset()
			empty, err := tc.decoded.Marshal()
			require.NoError(t, err)
			require.Empty(t, empty)
		})
	}
}

func TestQualSP218Z2OrdinaryReceiptReportOptionalAndDistinct(t *testing.T) {
	nested := &ScResultsHashesAndEpoch{Epoch: 2, ScResultsHashes: [][]byte{[]byte("a")}}
	require.False(t, nested.Equal(&ScResultsHashesAndEpoch{Epoch: 3, ScResultsHashes: nested.ScResultsHashes}))
	require.False(t, nested.Equal(&ScResultsHashesAndEpoch{Epoch: 2}))
	require.False(t, nested.Equal(&ScResultsHashesAndEpoch{Epoch: 2, ScResultsHashes: [][]byte{[]byte("b")}}))
	var absentNested *ScResultsHashesAndEpoch
	require.True(t, absentNested.Equal(nil))
	require.True(t, absentNested.Equal((*ScResultsHashesAndEpoch)(nil)))
	require.False(t, absentNested.Equal(nested))
	require.False(t, nested.Equal(absentNested))
	require.False(t, nested.Equal("not a record"))

	result := &ResultsHashesByTxHash{ReceiptsHash: []byte("q"), ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{nested}}
	require.False(t, result.Equal(&ResultsHashesByTxHash{ReceiptsHash: []byte("r"), ScResultsHashesAndEpoch: result.ScResultsHashesAndEpoch}))
	require.False(t, result.Equal(&ResultsHashesByTxHash{ReceiptsHash: []byte("q")}))
	require.False(t, result.Equal(&ResultsHashesByTxHash{ReceiptsHash: []byte("q"), ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{{Epoch: 3, ScResultsHashes: nested.ScResultsHashes}}}))
	var absentResult *ResultsHashesByTxHash
	require.True(t, absentResult.Equal(nil))
	require.True(t, absentResult.Equal((*ResultsHashesByTxHash)(nil)))
	require.False(t, absentResult.Equal(result))
	require.False(t, result.Equal(absentResult))
	require.False(t, result.Equal("not a record"))
}

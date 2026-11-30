package accounts

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

type sharedMetadataWireRecord interface {
	Marshal() ([]byte, error)
	Unmarshal([]byte) error
}

// Model a short read of a valid report, not fabricated wire values. For each
// field independently derive its end from standard protobuf framing. Reading
// only the field tag or an incomplete payload must fail as an incomplete read.
func TestQualSP218SharedPeerMetadataShortReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  sharedMetadataWireRecord
		output func() sharedMetadataWireRecord
	}{
		{"peer", &PeerAccountData{BLSPublicKey: bytes.Repeat([]byte("a"), 140), RewardAddress: []byte("sample address"), ShardId: 258, ValidatorSuccessRate: SignRate{NumSuccess: 259, NumFailure: 260}, LeaderSuccessRate: SignRate{NumSuccess: 261, NumFailure: 262}, ValidatorIgnoredSignaturesRate: 263, Rating: 264, TempRating: 265, AccumulatedFees: big.NewInt(266), NumSelectedInSuccessBlocks: 267, IndexInList: 268, List: "sample", ConsecutiveProposerMisses: 270, TotalValidatorSuccessRate: SignRate{NumSuccess: 271, NumFailure: 272}, TotalLeaderSuccessRate: SignRate{NumSuccess: 273, NumFailure: 274}, TotalValidatorIgnoredSignaturesRate: 275, Nonce: 276, UnStakedEpoch: 277, PreviousList: "previous", PreviousIndexInList: 279}, func() sharedMetadataWireRecord { return &PeerAccountData{} }},
		{"rate", &SignRate{NumSuccess: 258, NumFailure: 259}, func() sharedMetadataWireRecord { return &SignRate{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := tc.input.Marshal()
			require.NoError(t, err)
			require.NotEmpty(t, wire)
			full := tc.output()
			require.NoError(t, full.Unmarshal(wire))
			encoded, err := full.Marshal()
			require.NoError(t, err)
			require.Equal(t, wire, encoded)

			// An ordinary future producer can add fields to a protobuf record.
			// Older readers must preserve all known fields when reading it.
			future := append([]byte(nil), wire...)
			future = binary.AppendUvarint(future, 100<<3|0)
			future = binary.AppendUvarint(future, 300)
			future = binary.AppendUvarint(future, 101<<3|2)
			future = append(future, 4, 'n', 'e', 'x', 't')
			future = binary.AppendUvarint(future, 102<<3|1)
			future = binary.LittleEndian.AppendUint64(future, 42)
			future = binary.AppendUvarint(future, 103<<3|5)
			future = binary.LittleEndian.AppendUint32(future, 17)
			// Older protobuf producers can also use the deprecated but valid
			// group representation for a future field. It must be skipped as
			// one complete unit without changing any known fields.
			future = binary.AppendUvarint(future, 104<<3|3)
			future = binary.AppendUvarint(future, 1<<3|0)
			future = binary.AppendUvarint(future, 7)
			future = binary.AppendUvarint(future, 104<<3|4)
			extended := tc.output()
			require.NoError(t, extended.Unmarshal(future))
			known, err := extended.Marshal()
			require.NoError(t, err)
			require.Equal(t, wire, known)
			for start := 0; start < len(wire); {
				tag, n := binary.Uvarint(wire[start:])
				require.Positive(t, n)
				at := start + n
				end := at
				switch tag & 7 {
				case 0:
					_, size := binary.Uvarint(wire[at:])
					require.Positive(t, size)
					end = at + size
				case 5:
					end = at + 4
				case 2:
					size, lenBytes := binary.Uvarint(wire[at:])
					require.Positive(t, lenBytes)
					end = at + lenBytes + int(size)
				default:
					t.Fatalf("unexpected serializer wire kind %d", tag&7)
				}
				require.LessOrEqual(t, end, len(wire))
				require.Greater(t, end, at)

				// A producer using a different schema might encode this field
				// as a scalar rather than a string, or vice versa. That is
				// valid protobuf framing but not the schema of this DTO.
				// Check the decoder's explicit incompatibility result.
				field := tag >> 3
				var different []byte
				if tag&7 == 0 {
					different = binary.AppendUvarint(nil, field<<3|2)
					different = append(different, 1, 'x')
				} else {
					different = binary.AppendUvarint(nil, field<<3)
					different = binary.AppendUvarint(different, 1)
				}
				t.Run(fmt.Sprintf("incompatible-schema-field-%d", field), func(t *testing.T) {
					require.ErrorContains(t, tc.output().Unmarshal(different), "wrong wireType")
				})
				for _, cut := range []int{at, end - 1} {
					t.Run(fmt.Sprintf("field-%d-cut-%d", tag>>3, cut), func(t *testing.T) {
						require.ErrorIs(t, tc.output().Unmarshal(wire[:cut]), io.ErrUnexpectedEOF)
					})
					if at == end-1 {
						break
					}
				}
				start = end
			}
		})
	}
}

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The all-zero fixture identities and coordinates are inert codec data,
// not source, result, resource, membership, or execution observations.
func TestQualFresh19Round25InertTerminalCodecRoundTrip(t *testing.T) {
	c := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	limits := directFTTerminalLimits{dataBytes: 1024, baselineBytes: 16}
	dummy := make([]byte, c.hasher.Size())
	for _, record := range []directFTTerminalRecord{
		{kind: directFTSettlementResult, effect: dummy, context: dummy},
		{kind: directFTRefundResult, effect: dummy, context: dummy, baseline: []byte("inert"), refundTo: make([]byte, len(core.SystemAccountAddress))},
	} {
		t.Run(record.kind, func(t *testing.T) {
			fields, err := record.fields(c, limits)
			require.NoError(t, err)
			require.Equal(t, []byte{1}, fields[0])
			require.Equal(t, dummy, fields[1])
			require.Equal(t, dummy, fields[2])
			require.Equal(t, make([]byte, 24), fields[3])
			if record.kind == directFTSettlementResult {
				require.Len(t, fields, 5)
				require.Equal(t, []byte("SETTLED"), fields[4])
			} else {
				require.Len(t, fields, 6)
				require.Equal(t, record.baseline, fields[4])
				require.Equal(t, record.refundTo, fields[5])
			}
			raw, err := encodeDirectFTTerminal(c, record, limits)
			require.NoError(t, err)
			got, err := decodeDirectFTTerminal(c, raw, limits)
			require.NoError(t, err)
			require.Equal(t, record, got)
			// Structural bytes cannot establish even an original association.
			require.False(t, boundDirectFTTerminalOriginal(got, nil, nil, nil, nil, SourceReceiptCoordinates{}))
		})
	}
}

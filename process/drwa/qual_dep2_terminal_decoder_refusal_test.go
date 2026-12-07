package drwa

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Inert malformed field specimens: these are neither source identities nor
// native output bytes. The codec is detached from all execution owners.
func TestDep2TerminalCodecMalformedData(t *testing.T) {
	codec := sp238SCodec(t, qualRegistrationStore(t, 0))
	limits := directFTTerminalLimits{dataBytes: 256, baselineBytes: 16}
	for _, raw := range []string{
		"",
		"unrelated@56",
		directFTSettlementResult + "@56",
		directFTSettlementResult + "@56@45@43@44@",
		directFTSettlementResult + "@56@45@43@44@534554544c4544@56",
		directFTSettlementResult + "@5X@45@43@44@534554544c4544",
		directFTSettlementResult + "@5A@45@43@44@534554544c4544",
		directFTSettlementResult + "@02@45@43@" + strings.Repeat("44", 24) + "@534554544c4544",
		directFTSettlementResult + "@01@45@43@" + strings.Repeat("44", 24) + "@56",
		directFTRefundResult + "@01@45@43@" + strings.Repeat("44", 24) + "@42@53",
		strings.Repeat("X", limits.dataBytes+1),
	} {
		record, err := decodeDirectFTTerminal(codec, []byte(raw), limits)
		require.ErrorIs(t, err, errValueEffectCompletion)
		require.Equal(t, directFTTerminalRecord{}, record)
	}

	encoded, err := encodeDirectFTTerminal(codec, directFTTerminalRecord{}, limits)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, encoded)
}

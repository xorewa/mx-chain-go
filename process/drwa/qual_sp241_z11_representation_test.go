package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Positive representation interoperability for the existing experimental F07
// record key. This checks the retained format with the native Batch reader;
// it does not establish a normative format or exercise a holder writer.
func TestQualSP241Z11ExperimentalRecordKeyRoundTrip(t *testing.T) {
	t.Parallel()

	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			t.Parallel()

			token := []byte("TOKEN-abcdef")
			holder := bytes.Repeat([]byte{0x42}, len(core.SystemAccountAddress))
			key, err := HolderDecisionKey(class, token, holder)
			require.NoError(t, err)

			prefix := []byte(HolderDecisionKeyPrefix)
			require.True(t, bytes.HasPrefix(key, prefix))
			var fields batch.Batch
			codec := &marshal.GogoProtoMarshalizer{}
			require.NoError(t, codec.Unmarshal(&fields, key[len(prefix):]))
			require.Equal(t, [][]byte{[]byte(class), token, holder}, fields.Data)

			encoded, err := codec.Marshal(&fields)
			require.NoError(t, err)
			require.Equal(t, key[len(prefix):], encoded)
		})
	}
}

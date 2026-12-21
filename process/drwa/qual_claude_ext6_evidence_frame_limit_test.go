package drwa

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// EXT-6 open functional limit (coordinator ruling: transaction-evidence
// frames stay): a transaction-carried canonical witness is bounded by its
// evidence frame (MetaLinkEvidenceBytes / EvidenceBytes = AggregateBytes,
// 8192). A witness naming the valid 11783-byte native metablock of run d
// (testdata/ext6) is refused as an invalid witness - a deterministic
// operation refusal on every node (same bytes, same frame), never a
// vm.ErrDRWAExecution fault that would stop block processing. A later change
// needs its own basis (upstream transaction data-size ceiling and the gas
// schedule, owner rule R2).
func TestQualClaudeExt6TransactionEvidenceFrameRefusesLargeNativeBlock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	w := canonicalResultWitness{Consumer: []byte{1}, Account: AccountItemWitness{Header: []byte{2}, ExecutedHeader: []byte{3}},
		HeaderProof: []byte{4}, MetaHeaders: [][]byte{raw, {5}, {6}}, MetaProofs: [][]byte{{7}, {8}, {9}}}
	for i := 0; i < 2; i++ {
		_, err = canonicalWitnessRemaining(w, 8192)
		require.ErrorIs(t, err, ErrInvalidAccountWitness)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), "an operation refusal, not an execution fault")
	}
	w.MetaHeaders[0] = raw[:100]
	remaining, err := canonicalWitnessRemaining(w, 8192)
	require.NoError(t, err, "control: the same witness shape within the frame is admitted")
	require.Positive(t, remaining)
}

package drwa

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

type qualExt6RetainedMeta struct{ raw []byte }

func (r *qualExt6RetainedMeta) RetainedMetaHeader([]byte) ([]byte, error) { return r.raw, nil }
func (r *qualExt6RetainedMeta) IsInterfaceNil() bool                      { return r == nil }

// F-1 (independent review of ae5fdd50): the initial shard meta reader runs on
// the transaction path, so its bound must be identical on every node. Two
// nodes whose per-role native-history selection differs (16384 and 8388608,
// both admissible) reach the same outcome for the same native metablock: the
// reader keeps RecipientEvidenceBytes (the startup record's AggregateBytes),
// and the valid 11783-byte metablock (run d) is refused alike on both - a
// deterministic functional limit, not a node-local divergence.
func TestQualClaudeF1InitialShardMetaReaderUniformBudget(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	hasher := blake2b.NewBlake2b()
	hash := hasher.Compute(string(raw))
	outcome := func(nativeBytes int) error {
		f := &FinalityImport{args: ArgsFinalityImport{Hasher: hasher, RecipientEvidenceBytes: 8192, NativeRecordBytes: nativeBytes}}
		r := &nativeInitialShardMetaReader{owner: f, source: &qualExt6RetainedMeta{raw: raw}, remaining: f.args.RecipientEvidenceBytes}
		_, err := r.read(hash)
		return err
	}
	small, large, legacy := outcome(16384), outcome(8388608), outcome(0)
	require.ErrorIs(t, small, ErrFinalityImport)
	require.Equal(t, small, large, "identical outcome whatever the per-role selection")
	require.Equal(t, small, legacy)
}

func TestQualClaudeExt6NativeRecordBytesSelection(t *testing.T) {
	require.Equal(t, 8192, (&FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 8192}}).nativeRecordBytes())
	require.Equal(t, 8388608, (&FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 8192, NativeRecordBytes: 8388608}}).nativeRecordBytes())
	require.Equal(t, 8192, (&FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 8192, NativeRecordBytes: 10}}).nativeRecordBytes())
}

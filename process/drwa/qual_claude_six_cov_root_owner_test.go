package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// covSixRootFailingSource refuses the selected root after the writer is built.
type covSixRootFailingSource struct {
	*x54TestOnlyRootSource
	fail bool
}

func (s *covSixRootFailingSource) ReadSelectedRoot() (RootSelectedRecord, error) {
	if s.fail {
		return RootSelectedRecord{}, errors.New("selected root unavailable")
	}
	return s.x54TestOnlyRootSource.ReadSelectedRoot()
}

// covSixStartedRootWriter writes the Q03 synthetic selection's initial
// records and starts its transition, so the native progress is the first
// phase (ROOT_FENCE_ACK) of that selection.
func covSixStartedRootWriter(t *testing.T) (*RootNativeWriter, *covSixRootFailingSource) {
	t.Helper()
	node := newSP222Node(t, core.MetachainShardId, true)
	base, _ := x54TestOnlyRootSelection(t)
	source := &covSixRootFailingSource{x54TestOnlyRootSource: base}
	writer, boundary := x54RootWriter(t, node.store, source)
	// Each selected phase binding is a framed root-family convergence binding
	// over the selection's complete shard set, as decodeConvergenceBinding reads it.
	ids := make([][]byte, len(base.selected.Shards))
	for i, shard := range base.selected.Shards {
		ids[i] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set, err := writer.codec.frame(ids...)
	require.NoError(t, err)
	required := writer.codec.hasher.Compute(string(set))
	for i, phase := range []string{"ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK"} {
		digest := func(label string) []byte { return writer.codec.hasher.Compute(label + phase) }
		base.selected.PhaseBindings[i], err = writer.codec.frame([]byte(ConvergenceFamilyRoot), digest("action"), digest("digest"),
			[]byte(phase), []byte("ROOT-abcdef"), binary.BigEndian.AppendUint64(nil, 2), digest("target"), digest("dependencies"),
			required, set, digest("lineage"), digest("predecessor"))
		require.NoError(t, err)
	}
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, node.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, _ = x54RootWriter(t, node.store, source)
	progress, err := writer.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceDisseminating, progress.Phase)
	return writer, source
}

// verifyRoot accepts only the selected binding of the phase the native
// progress is in, for the configured shard count; every other binding, an
// unavailable selection and a different shard count are refused.
func TestQualClaudeSixRootOwnerVerifiesSelectedPhaseAgainstNativeProgress(t *testing.T) {
	writer, source := covSixStartedRootWriter(t)
	owner := &NativeConvergenceRecordOwner{family: ConvergenceFamilyRoot, gate: &LocalDependencyGate{codec: writer.codec},
		shards: 3, root: writer}
	bindings := [4]ConvergenceBinding{}
	for i := range bindings {
		decoded, err := decodeConvergenceBinding(writer.codec, source.selected.PhaseBindings[i])
		require.NoError(t, err, "phase %d", i)
		bindings[i] = *decoded
	}
	require.Equal(t, "ROOT_FENCE_ACK", string(bindings[0].Phase))

	require.NoError(t, owner.verifyRoot(bindings[0]), "the started transition is in its first phase")

	for i, name := range []string{"ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK"} {
		require.Equal(t, name, string(bindings[i+1].Phase))
		require.ErrorIs(t, owner.verifyRoot(bindings[i+1]), ErrNativeConvergenceFamilyUnavailable,
			"%s is a later phase than the native progress", name)
	}

	unknown := bindings[0]
	unknown.Phase = []byte("CURRENT_ACK")
	require.ErrorIs(t, owner.verifyRoot(unknown), ErrNativeConvergenceFamilyUnavailable)

	for name, edit := range map[string]func(*ConvergenceBinding){
		"version":      func(b *ConvergenceBinding) { b.Version++ },
		"action":       func(b *ConvergenceBinding) { b.Action = append([]byte{0x01}, b.Action[1:]...) },
		"shards":       func(b *ConvergenceBinding) { b.Shards = []uint32{0, 1} },
		"predecessor":  func(b *ConvergenceBinding) { b.Predecessor = nil },
		"required set": func(b *ConvergenceBinding) { b.RequiredSet = append([]byte(nil), b.Digest...) },
	} {
		changed := bindings[0]
		changed.Shards = append([]uint32(nil), bindings[0].Shards...)
		edit(&changed)
		require.ErrorIs(t, owner.verifyRoot(changed), ErrNativeConvergenceFamilyUnavailable, name)
	}

	wider := *owner
	wider.shards = 4
	require.ErrorIs(t, wider.verifyRoot(bindings[0]), ErrNativeConvergenceFamilyUnavailable,
		"the selection's shard set must equal the configured shard count")

	source.fail = true
	require.ErrorIs(t, owner.verifyRoot(bindings[0]), ErrNativeConvergenceFamilyUnavailable)
	source.fail = false
	require.NoError(t, owner.verifyRoot(bindings[0]))

	closed := *owner
	closed.root = nil
	require.ErrorIs(t, closed.verifyRoot(bindings[0]), ErrNativeConvergenceFamilyUnavailable)
}

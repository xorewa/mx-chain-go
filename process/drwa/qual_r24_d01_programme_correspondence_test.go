package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The existing independently built synthetic programme fixtures exercise
// native selected-parent/CEB correspondence. No selected P2 private keys,
// genuine appointment, canonical transition or product class are supplied.
func TestQualR24D01ProgrammeCorrespondenceSYNTHETIC(t *testing.T) {
	first, reference, referenceRequest := qualFresh19D01NativeForProgramme(t, "synthetic-sp2-03-programme-1", 0, false)
	reference.owner.current = first
	first.canonical = reference.current // existing test-only interface recorder
	referenceRoot, referenceJournal := qualSP224State(t, reference.store)
	require.NoError(t, reference.owner.VerifyD01CurrentEffectivity(reference.ctx, referenceRequest.Binding, referenceRequest.Statement, referenceRequest.Evidence))
	require.Equal(t, 1, reference.current.calls)
	for _, programme := range []string{
		"synthetic-sp2-03-programme-3",
		"synthetic-sp2-03-programme-4",
		"synthetic-sp2-03-programme-5",
		"synthetic-sp2-03-programme-6",
	} {
		t.Run(programme, func(t *testing.T) {
			source, world, request := qualFresh19D01NativeForProgramme(t, programme, 0, false)
			world.owner.current = source
			source.canonical = world.current // labelled fixture, not genuine evidence
			root, journal := qualSP224State(t, world.store)
			unchanged := func() {
				t.Helper()
				got, entries := qualSP224State(t, world.store)
				require.Equal(t, root, got)
				require.Equal(t, journal, entries)
				got, entries = qualSP224State(t, reference.store)
				require.Equal(t, referenceRoot, got)
				require.Equal(t, referenceJournal, entries)
			}

			// Both statements are independently valid in their own local
			// dependency context, for the same token, epoch and shard.
			require.Equal(t, referenceRequest.Binding.Token, request.Binding.Token)
			require.Equal(t, referenceRequest.Binding.CEBEpoch, request.Binding.CEBEpoch)
			require.Equal(t, referenceRequest.Binding.Shard, request.Binding.Shard)
			require.NotEqual(t, referenceRequest.Scope, request.Scope)
			require.NotEqual(t, referenceRequest.EnrollmentHash, request.EnrollmentHash)

			require.NoError(t, world.owner.VerifyD01CurrentEffectivity(world.ctx, request.Binding, request.Statement, request.Evidence))
			require.Equal(t, 1, world.current.calls)
			require.Equal(t, request, world.current.request)
			unchanged()

			// The other programme's genuine local statement is not evidence
			// of currentity for this local owner. No independent callback
			// is reached. Repeat the intact read before withdrawing it.
			require.ErrorIs(t, world.owner.VerifyD01CurrentEffectivity(world.ctx, request.Binding, referenceRequest.Statement, request.Evidence), errD01Enrollment)
			require.Equal(t, 1, world.current.calls)
			unchanged()
			require.ErrorIs(t, reference.owner.VerifyD01CurrentEffectivity(reference.ctx, referenceRequest.Binding, request.Statement, referenceRequest.Evidence), errD01Enrollment)
			require.Equal(t, 1, reference.current.calls)
			unchanged()
			require.NoError(t, world.owner.VerifyD01CurrentEffectivity(world.ctx, request.Binding, request.Statement, request.Evidence))
			require.Equal(t, 2, world.current.calls)
			unchanged()

			source.canonical = nil
			require.ErrorIs(t, world.owner.VerifyD01CurrentEffectivity(world.ctx, request.Binding, request.Statement, request.Evidence), errD01Enrollment)
			require.Equal(t, 2, world.current.calls)
			unchanged()
		})
	}
}

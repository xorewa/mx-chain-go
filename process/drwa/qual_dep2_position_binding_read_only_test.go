package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-58 and the later resource owner supply test-scoped DATA only. No
// holder writer, native original, or transaction admission is installed.
type dep2ReadOnlyPositionBounds struct {
	t       *testing.T
	header  *HeaderTimeContext
	want    HolderAppliedPlaneBinding
	version core.TrieNodeVersion
	err     error
	calls   int
}

func (b *dep2ReadOnlyPositionBounds) IsInterfaceNil() bool { return b == nil }

func (b *dep2ReadOnlyPositionBounds) DirectPositionBounds(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) (int, int, *core.TrieNodeVersion, error) {
	b.calls++
	require.Same(b.t, b.header, header)
	require.Equal(b.t, b.want, binding)
	if b.err != nil {
		return 0, 0, nil, b.err
	}
	return 3, 7, &b.version, nil
}

// Availability-only test supplier delegates no new authority.
type dep2UnavailableCurrentReader struct {
	currentLocalHost
	calls int
}

func (r *dep2UnavailableCurrentReader) VerifyCurrent(_, _, _ []byte) error {
	r.calls++
	return errCurrentLocalDependency
}

func TestDep2CurrentPositionBindingReadOnlySuccess(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false,
		func(a *HolderDecisionAdmission, header *HeaderTimeContext, _ *currentLocalView, want HolderAppliedPlaneBinding) {
			in := a.inputs()
			require.Nil(t, in.plane)
			plane := &dep2PlaneReadbackSupplier{t: t, header: header, want: want.clone()}
			// Detached read-only consumer: notably no account, authority,
			// fence, policy or writer is connected to this specimen.
			reader := &HolderDecisionAdmission{
				args: a.args, codec: a.codec, source: in.source, finality: in.finality,
				nativeCurrent: in.nativeCurrent, plane: plane,
			}
			context, err := NewNativeDirectPositionContext(in.nativeCurrent.setup, reader)
			require.NoError(t, err)
			root, journal := qualSP224State(t, a.args.Accounts)

			missing, err := context.CurrentDirectPositionBinding(header, want.Token)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, positionTransferBinding{}, missing)
			bounds := &dep2ReadOnlyPositionBounds{t: t, header: header, want: want.clone(), version: core.NotSpecified}
			context.bounds = bounds
			got, err := context.CurrentDirectPositionBinding(header, want.Token)
			require.NoError(t, err)
			require.Equal(t, want.Token, got.token)
			require.Equal(t, want.CEBEpoch, got.epoch)
			require.Equal(t, want.CEBHash, got.cebHash)
			require.Equal(t, 3, got.maxLegs)
			require.Equal(t, 7, got.maxKeys)
			require.NotNil(t, got.leafVersion)
			require.Equal(t, bounds.version, *got.leafVersion)
			require.NotSame(t, &bounds.version, got.leafVersion)
			require.Equal(t, 1, bounds.calls)
			require.Equal(t, 2, plane.calls)

			// Ordinary read availability and resource configuration outcomes.
			none, err := context.CurrentDirectPositionBinding(nil, want.Token)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, positionTransferBinding{}, none)
			none, err = context.CurrentDirectPositionBinding(header, []byte("ABSENT-abcdef"))
			require.Error(t, err)
			require.Equal(t, positionTransferBinding{}, none)
			require.Equal(t, 2, plane.calls)

			reader.plane = nil
			none, err = context.CurrentDirectPositionBinding(header, want.Token)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, positionTransferBinding{}, none)
			reader.plane = plane
			bounds.err = errCurrentLocalDependency
			none, err = context.CurrentDirectPositionBinding(header, want.Token)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, positionTransferBinding{}, none)
			require.Equal(t, 2, bounds.calls)
			require.Equal(t, 3, plane.calls)

			// A detached dependency reader opens the same genuine current
			// pointer but its downstream provider is unavailable.
			g := in.nativeCurrent.setup.args.Dependencies
			unavailable := &dep2UnavailableCurrentReader{currentLocalHost: g.current.host}
			readOnlyCurrent := &currentLocalDependencies{
				codec: g.current.codec, host: unavailable, maxReferences: g.current.maxReferences,
			}
			readOnlyGate := &LocalDependencyGate{codec: g.codec, current: readOnlyCurrent}
			setupArgs := in.nativeCurrent.setup.args
			setupArgs.Dependencies = readOnlyGate
			unavailableSetup := &SetupShard{args: setupArgs}
			other := &nativeDirectPositionContext{setup: unavailableSetup, holder: reader, bounds: bounds}
			none, err = other.CurrentDirectPositionBinding(header, want.Token)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, positionTransferBinding{}, none)
			require.Equal(t, 1, unavailable.calls)
			require.Equal(t, 3, plane.calls)

			require.Nil(t, a.inputs().plane)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

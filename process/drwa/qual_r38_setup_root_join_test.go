package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/stretchr/testify/require"
)

// Component-only root source: this is not a selected native root profile.
type r38RootReadingHost struct {
	*qualRequalificationHost
	*qualF3RootReader
}

func (r *r38RootReadingHost) IsInterfaceNil() bool { return r == nil }

func TestQualR38SetupRootJoinConstruction(t *testing.T) {
	native := &requalificationRecords{host: &qualRequalificationHost{}}
	verifier, err := NewSetupCurrentFenceVerifier(native, 3, 64)
	require.NoError(t, err)
	require.Nil(t, verifier.rootCheck, "no typed root capability")
	host := &r38RootReadingHost{qualRequalificationHost: &qualRequalificationHost{}, qualF3RootReader: &qualF3RootReader{}}
	native.host = host
	verifier, err = NewSetupCurrentFenceVerifier(native, 3, 64)
	require.NoError(t, err)
	require.NotNil(t, verifier.rootCheck)
	require.Same(t, host, verifier.rootCheck.reader, "same constructing host")
}

func TestQualR38SetupRootJoinReadOnly(t *testing.T) {
	snapshot := qualF3RootSnapshot()
	snapshot.Token = []byte("TOKEN-abcdef")
	snapshot.Required = snapshot.Required[:1]
	snapshot.Reads = snapshot.Reads[:1]
	// This label is only a component fixture, not an allocated lineage ID.
	lineage := []byte("DrwaAuthAdmin")
	roots := &qualF3RootReader{snapshot: snapshot}
	condition := &f1FenceReader{
		binding: &SetupCurrentFenceBinding{Token: snapshot.Token, CEBEpoch: snapshot.Epoch, CEBHash: snapshot.CEBHash,
			PreparedOwnerAbsent: true, RecoveryFenceInactive: true, RootLineages: [][]byte{lineage}},
		root: &SetupCurrentRootFence{Lineage: lineage, Inactive: true},
	}
	verifier, err := NewSetupCurrentFenceVerifier(condition, 3, 64)
	require.NoError(t, err)
	// Exercise composition of detached observations only. This deliberately
	// does not install the test supplier on a native or classified owner.
	verifier.rootCheck, err = NewRootOpenFenceCheck(roots)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNoProhibitedOwnerOrFence(snapshot.Token, snapshot.Epoch, snapshot.CEBHash))
	require.Equal(t, 1, roots.reads)
	roots.err = ErrRootEffectivity
	require.ErrorIs(t, verifier.VerifyNoProhibitedOwnerOrFence(snapshot.Token, snapshot.Epoch, snapshot.CEBHash), ErrSetupOpenFence)
	require.Equal(t, 2, roots.reads)
}

// Check the construction graph only; no state is admitted and no setup
// operation or authority check is executed. The codec is on a real journal.
func TestQualR38SetupRootJoinOwnerGraph(t *testing.T) {
	store := qualContainmentStore(t)
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)

	host := &r38RootReadingHost{qualRequalificationHost: &qualRequalificationHost{}, qualF3RootReader: &qualF3RootReader{}}
	r := &requalificationRecords{gate: gate, host: host}
	v, err := NewSetupCurrentFenceVerifier(r, 3, 64)
	require.NoError(t, err)
	o := &SetupOperations{}
	require.ErrorIs(t, o.verifyNativeOpenFenceOwner(nil), ErrSetupOpenFence)
	require.ErrorIs(t, o.verifyNativeOpenFenceOwner(v), ErrSetupOpenFence, "incomplete construction graph")
	r.current = &currentLifecycleReader{current: gate.current, boundary: boundary}
	r.gas = &governedActionRecords{codec: gate.codec, boundary: boundary, requalification: r}
	r.recovery = &programmeRecoveryRecords{requal: r, host: &qualRecoveryHost{}}
	r.gas.recovery = r.recovery
	require.ErrorIs(t, o.verifyNativeOpenFenceOwner(v), ErrSetupOpenFence, "missing setup origin")
	o.args.Origin = &SetupOrigin{codec: gate.codec, args: ArgsSetupOrigin{Seal: &LifecycleSealOrigin{args: ArgsLifecycleSealOrigin{Dependencies: gate}}}}
	require.NoError(t, o.verifyNativeOpenFenceOwner(v), "construction only, not authority or OPEN clearance")
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Entry 253/264: reuse the existing component fixtures and initialized
// P07/P11/GAS records on their native journal. The independent premises
// in those fixtures do not establish classified current-root authority.
// No recovery or requalification transition is executed here.
func TestR17C7NativeIdleFenceReadback(t *testing.T) {
	f := newQualRecovery(t, "SETUP", scopedPA)
	token, hash := f.genesis.body.token, f.genesis.hash
	roots := &qualR41RequalificationRoots{qualRequalificationHost: f.host}
	host, err := newNativeRequalificationHost(f.owner.current, f.host, f.host, f.host, roots)
	require.NoError(t, err)
	f.owner.host = host
	v, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Same(t, f.owner.current, host.current)
	require.Same(t, f.owner, f.g.requalification)
	require.Same(t, f.p, f.owner.recovery)
	require.Same(t, f.p, f.g.recovery)
	require.Same(t, f.owner, f.p.requal)

	unchanged := func(t *testing.T, read func()) {
		t.Helper()
		root, journal := bytes.Clone(f.node.root()), f.node.store.JournalLen()
		read()
		require.Equal(t, root, f.node.root())
		require.Equal(t, journal, f.node.store.JournalLen())
	}
	unchanged(t, func() {
		prepared, preparedRaw, e := f.owner.read(token)
		require.NoError(t, e)
		require.NotEmpty(t, preparedRaw)
		require.Equal(t, "IDLE", prepared.phase)
		require.Equal(t, uint64(1), prepared.sourceEpoch)
		require.Equal(t, hash, prepared.sourceHash)
	})
	unchanged(t, func() {
		recovery, recoveryRaw, e := f.p.read(token)
		require.NoError(t, e)
		require.NotEmpty(t, recoveryRaw)
		require.Equal(t, "IDLE", recovery.phase)
		require.Equal(t, uint64(1), recovery.sourceEpoch)
		require.Equal(t, hash, recovery.sourceHash)
	})
	unchanged(t, func() {
		occupancy, e := f.g.liveTokenActions(token)
		require.NoError(t, e)
		require.NotEmpty(t, occupancy.raw, "explicit governed aggregate, not missing history")
		require.Zero(t, occupancy.total)
		require.Zero(t, occupancy.ordinary)
		require.Zero(t, occupancy.protected)
		require.Empty(t, occupancy.members)
	})
	unchanged(t, func() {
		binding, e := f.owner.CurrentSetupFenceBinding(token)
		require.NoError(t, e)
		require.Equal(t, token, binding.Token)
		require.Equal(t, uint64(1), binding.CEBEpoch)
		require.Equal(t, hash, binding.CEBHash)
		require.True(t, binding.PreparedOwnerAbsent)
		require.True(t, binding.RecoveryFenceInactive)
		require.Equal(t, [][]byte{[]byte("root-lineage")}, binding.RootLineages)
	})
	unchanged(t, func() {
		require.NoError(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	})
	unchanged(t, func() {
		// The actual native host cannot fabricate the additional typed
		// current-root effectivity source. Component success is not OPEN.
		require.Nil(t, v.rootCheck)
		require.ErrorIs(t, (&SetupOperations{}).verifyNativeOpenFenceOwner(v), ErrSetupOpenFence)
	})
	for _, tc := range []struct {
		name        string
		token, hash []byte
		epoch       uint64
	}{
		{"foreign-token", []byte("OTHER-abcdef"), hash, 1},
		{"future-epoch", token, hash, 2},
		{"foreign-current-hash", token, sp226Hash([]byte("other test CEB")), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unchanged(t, func() {
				err := v.VerifyNoProhibitedOwnerOrFence(tc.token, tc.epoch, tc.hash)
				require.ErrorIs(t, err, ErrSetupOpenFence)
				require.Equal(t, ErrSetupOpenFence, err)
			})
		})
	}
	unchanged(t, func() {
		_, err := f.g.liveTokenActions([]byte("OTHER-abcdef"))
		require.ErrorIs(t, err, errGovernedActionRecord, "missing aggregate is not explicit idle")
	})
	for _, tc := range []struct {
		name string
		flag *bool
	}{
		{"unavailable-root-roster", &f.host.missingRoots},
		{"unavailable-current-fence", &f.host.badFence},
		{"unavailable-root", &f.host.nilRoot},
		{"foreign-root", &roots.wrongRoot},
		{"non-idle-root", &f.host.rootActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*tc.flag = true
			defer func() { *tc.flag = false }()
			unchanged(t, func() {
				require.ErrorIs(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), ErrSetupOpenFence)
			})
		})
	}

	// Independent fixture with the P07 record initialized by its owner,
	// but with no P11 record at all. Unknown must not be considered IDLE.
	missing := qualRequalNew(t, 0, "SETUP")
	missingRoot, missingJournal := bytes.Clone(missing.node.root()), missing.node.store.JournalLen()
	missingHost, err := newNativeRequalificationHost(missing.owner.current, missing.host, missing.host, missing.host,
		&qualR41RequalificationRoots{qualRequalificationHost: missing.host})
	require.NoError(t, err)
	missing.owner.host = missingHost
	noHistory, err := NewSetupCurrentFenceVerifier(missing.owner, 4, 64)
	require.NoError(t, err)
	require.ErrorIs(t, noHistory.VerifyNoProhibitedOwnerOrFence(missing.genesis.body.token, 1, missing.genesis.hash), ErrSetupOpenFence)
	require.Equal(t, missingRoot, missing.node.root())
	require.Equal(t, missingJournal, missing.node.store.JournalLen())
}

// The existing component-only root reader can exercise graph identity,
// but is not the authoritative C8 input. Verify the real linked P07/GAS/P11
// construction and detached readback without installing an OPEN consumer.
func TestR17C7LinkedFenceIdentityReadback(t *testing.T) {
	f := newQualRecovery(t, "SETUP", scopedPA)
	other := newQualRecovery(t, "SETUP", scopedPA)
	token, hash := f.genesis.body.token, f.genesis.hash
	snapshot := qualF3RootSnapshot()
	snapshot.Token, snapshot.Epoch, snapshot.CEBHash = bytes.Clone(token), 1, bytes.Clone(hash)
	snapshot.Required, snapshot.Reads = snapshot.Required[:1], snapshot.Reads[:1]
	f.host.customRoots = true
	f.host.roots = [][]byte{[]byte("DrwaAuthAdmin")}
	source := &r38RootReadingHost{qualRequalificationHost: f.host, qualF3RootReader: &qualF3RootReader{snapshot: snapshot}}
	f.owner.host = source
	v, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Same(t, f.owner, v.reader)
	require.Same(t, source, v.rootCheck.reader)
	o := &SetupOperations{args: ArgsSetupOperations{Origin: &SetupOrigin{
		codec: f.owner.gate.codec, args: ArgsSetupOrigin{Seal: &LifecycleSealOrigin{args: ArgsLifecycleSealOrigin{Dependencies: f.owner.gate}}},
	}}}
	readOnly := func(t *testing.T, read func()) {
		t.Helper()
		root, journal := bytes.Clone(f.node.root()), f.node.store.JournalLen()
		foreignRoot, foreignJournal := bytes.Clone(other.node.root()), other.node.store.JournalLen()
		read()
		require.Equal(t, root, f.node.root())
		require.Equal(t, journal, f.node.store.JournalLen())
		require.Equal(t, foreignRoot, other.node.root())
		require.Equal(t, foreignJournal, other.node.store.JournalLen())
	}
	readOnly(t, func() {
		require.NoError(t, o.verifyNativeOpenFenceOwner(v))
		require.NoError(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
		require.Equal(t, token, source.token)
		require.Equal(t, uint64(1), source.epoch)
		require.Equal(t, hash, source.ceb)
		// The observation is current under the exact graph, but the typed
		// source is still test-only; no classified installation is performed.
	})
	// Independent, separately initialized owners are not interchangeable,
	// even when their synthetic current CEB bytes happen to match.
	for _, tc := range []struct {
		name string
		swap func() func()
	}{
		{"foreign-current-owner", func() func() {
			prior := f.owner.current
			f.owner.current = other.owner.current
			return func() { f.owner.current = prior }
		}},
		{"foreign-governed-owner", func() func() {
			prior := f.owner.gas
			f.owner.gas = other.g
			return func() { f.owner.gas = prior }
		}},
		{"foreign-recovery-owner", func() func() {
			prior := f.owner.recovery
			f.owner.recovery = other.p
			return func() { f.owner.recovery = prior }
		}},
		{"foreign-prepared-owner", func() func() {
			prior := f.g.requalification
			f.g.requalification = other.owner
			return func() { f.g.requalification = prior }
		}},
		{"foreign-recovery-backlink", func() func() {
			prior := f.g.recovery
			f.g.recovery = other.p
			return func() { f.g.recovery = prior }
		}},
		{"foreign-origin", func() func() {
			prior := o.args.Origin.args.Seal.args.Dependencies
			o.args.Origin.args.Seal.args.Dependencies = other.owner.gate
			return func() { o.args.Origin.args.Seal.args.Dependencies = prior }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := tc.swap()
			defer restore()
			readOnly(t, func() {
				err := o.verifyNativeOpenFenceOwner(v)
				require.ErrorIs(t, err, ErrSetupOpenFence)
				require.Equal(t, ErrSetupOpenFence, err)
			})
		})
	}
	// Future snapshot is a non-current input, not historical CEB evidence.
	source.snapshot.Epoch++
	readOnly(t, func() {
		require.ErrorIs(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), ErrSetupOpenFence)
	})
	source.snapshot.Epoch--
	source.err = ErrRootEffectivity
	readOnly(t, func() {
		require.ErrorIs(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), ErrSetupOpenFence)
	})
	source.err = nil
	readOnly(t, func() {
		require.NoError(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	})
}

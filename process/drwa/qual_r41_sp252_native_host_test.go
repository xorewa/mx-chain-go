package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Test-scoped requalificationRootReader. Only the root/profile owner can
// establish the actual applicable roster and current root observations.
type qualR41RequalificationRoots struct {
	*qualRequalificationHost
	wrongRoot bool
	rootFault error
}

func (r *qualR41RequalificationRoots) CurrentRootLineages(token []byte, epoch uint64, hash []byte) ([][]byte, error) {
	if r.rootFault != nil {
		return nil, r.rootFault
	}
	_, roots, err := r.qualRequalificationHost.CurrentFences(token, epoch, hash)
	return roots, err
}

func (r *qualR41RequalificationRoots) CurrentRoot(lineage []byte) (*SetupCurrentRootFence, error) {
	if r.wrongRoot {
		return &SetupCurrentRootFence{Lineage: []byte("other-lineage"), Inactive: true}, nil
	}
	return r.qualRequalificationHost.CurrentRoot(lineage)
}

func TestQualR41SP252NativeHost(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	reader := f.owner.current
	// Test-scoped requalificationTransitionVerifier, requalificationReservationOwner
	// and requalificationPlaneReader; the recovery head itself is produced by
	// the actual P11 owner, not by any of these test suppliers.
	facts := f.host
	roots := &qualR41RequalificationRoots{qualRequalificationHost: facts}
	for _, row := range []struct {
		current *currentLifecycleReader
		verify  requalificationTransitionVerifier
		reserve requalificationReservationOwner
		plane   requalificationPlaneReader
		roots   requalificationRootReader
	}{
		{nil, facts, facts, facts, roots},
		{reader, nil, facts, facts, roots},
		{reader, facts, nil, facts, roots},
		{reader, facts, facts, nil, roots},
		{reader, facts, facts, facts, nil},
	} {
		_, err := newNativeRequalificationHost(row.current, row.verify, row.reserve, row.plane, row.roots)
		require.Error(t, err)
	}
	host, err := newNativeRequalificationHost(reader, facts, facts, facts, roots)
	require.NoError(t, err)
	require.False(t, host.IsInterfaceNil())
	var missing *nativeRequalificationHost
	require.True(t, missing.IsInterfaceNil())
	f.owner.host = host
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	token, hash := f.genesis.body.token, f.genesis.hash
	check := func() {
		require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
		active, roster, err := host.CurrentFences(token, 1, hash)
		require.NoError(t, err)
		require.True(t, active)
		require.Equal(t, [][]byte{[]byte("root-lineage")}, roster)
		root, err := host.CurrentRoot(roster[0])
		require.NoError(t, err)
		require.True(t, root.Inactive)
		require.True(t, bytes.Equal(root.Lineage, roster[0]))
	}
	before, journal := f.node.root(), f.node.store.JournalLen()
	check()
	t.Run("native root roster read retains local cause", func(t *testing.T) {
		cause := errors.New("test-only root roster unavailable")
		roots.rootFault = vm.DRWALocalRecordFault("test-only root roster", cause)
		defer func() { roots.rootFault = nil }()
		_, _, err := host.CurrentFences(token, 1, hash)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Equal(t, before, f.node.root())
		require.Equal(t, journal, f.node.store.JournalLen())
	})
	_, _, err = host.CurrentFences(token, 2, hash)
	require.Error(t, err)
	_, _, err = host.CurrentFences(token, 1, sp226Hash([]byte("another CEB")))
	require.Error(t, err)
	for _, flag := range []*bool{&facts.missingRoots, &facts.badFence, &facts.badRoot, &facts.nilRoot, &facts.rootActive, &roots.wrongRoot} {
		*flag = true
		require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
		*flag = false
	}
	facts.customRoots = true
	for _, roster := range [][][]byte{{nil}, {[]byte("b"), []byte("a")}, {[]byte("a"), []byte("a")}, {make([]byte, 4097)}} {
		facts.roots = roster
		_, _, err = host.CurrentFences(token, 1, hash)
		require.Error(t, err)
	}
	facts.roots = [][]byte{}
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	facts.customRoots = false
	_, err = host.CurrentRoot(nil)
	require.Error(t, err)
	require.Equal(t, before, f.node.root())
	require.Equal(t, journal, f.node.store.JournalLen())
	// The native P11 owner, not a supplied recovery boolean, determines
	// whether a live recovery is clear for the independent OPEN consumer.
	f.startRecovery()
	before, journal = f.node.root(), f.node.store.JournalLen()
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	require.Equal(t, before, f.node.root())
	require.Equal(t, journal, f.node.store.JournalLen())
	qualR41ReopenRecovery(t, f)
	host, err = newNativeRequalificationHost(f.owner.current, facts, facts, facts, roots)
	require.NoError(t, err)
	f.owner.host = host
	q, err = NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
}

func TestQualR41SP252NativeHostConstructionOnShard(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	n := sp238SShard(t, 0, f.genesis, sp238SActivation(f.node))
	facts := &qualRequalificationHost{plane: "NORMAL"}
	roots := &qualR41RequalificationRoots{qualRequalificationHost: facts}
	_, err := newNativeRequalificationRecords(n.reader, nil, f.owner.class, nil, nil, facts, facts, roots)
	require.Error(t, err)
	r, err := newNativeRequalificationRecords(n.reader, nil, f.owner.class, nil, facts, facts, facts, roots)
	require.NoError(t, err)
	token, hash := f.genesis.body.token, f.genesis.hash
	require.NoError(t, r.initialize(n.context, token, hash, qualRequalEvidence()))
	q, err := NewSetupCurrentFenceVerifier(r, 4, 64)
	require.NoError(t, err)
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash), "absent P11 head cannot attest inactivity")
	p, err := newProgrammeRecoveryRecords(r, &qualRecoveryHost{}, qualRecoveryClasses, qualRecoveryPurposes)
	require.NoError(t, err)
	require.NoError(t, p.initialize(n.context, token, hash, qualRequalEvidence()))
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
}

// Test-scoped canonical genesis head supplier for the P07 meta fixture. The
// actual P11 writer's genesis is exercised separately on both meta and shard
// above. The P07 GAS fixture has its independent synthetic action host.
func TestQualR41SP252NativeHostClosedContinuation(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	token, hash := f.genesis.body.token, f.genesis.hash
	key, err := recoveryRecordKey(f.node.codec, token)
	require.NoError(t, err)
	genesis := recoveryHead{token: token, sourceEpoch: 1, sourceHash: hash, sourceLRC: "SETUP", phase: "IDLE"}
	raw, err := genesis.encode(f.node.codec)
	require.NoError(t, err)
	f.node.put(key, raw)
	facts := f.host
	roots := &qualR41RequalificationRoots{qualRequalificationHost: facts}
	host, err := newNativeRequalificationHost(f.owner.current, facts, facts, facts, roots)
	require.NoError(t, err)
	f.owner.host = host
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	f.start()
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	f.leg("READY", ConvergenceFamilyCEB, "PREPARED_ACK")
	f.local("CURRENT")
	f.leg("EXECUTED", ConvergenceFamilyCEB, "CURRENT_ACK")
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash))
	f.local("RESUMED")
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash))
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	require.Equal(t, sp238SLifecycle(sp238SToken, 2, "SETUP"), f.node.value(sp238SLifecycleKey(sp238SToken)))
}

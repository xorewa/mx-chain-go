package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Reuse the setup seal fixture's committed CEB and the emergency owner's
// original finality importer. The policy is synthetic, as in the existing
// emergency component tests; the head itself is staged and canonically
// finalized by the native owner, not inserted as a readiness observation.
func TestQualR24CoverageSetupEmergencyRead(t *testing.T) {
	unbound, err := NewSetupTokenEmergencyVerifier(&setupNativeEmergencyReader{})
	require.NoError(t, err)
	require.Error(t, unbound.VerifyTokenRestrictionInactive([]byte(sp238SToken)))
	setup, _, _ := sp238SSealedOps(t)
	token := setup.i.token
	proof := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	w := f1EmergencyNewOnStore(t, core.MetachainShardId, proof, qualSP227Rosters(t), setup.m.meta.store)
	proof.meta = w.o
	w.p.context.CEBHash = setup.m.ceb.hash
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	history := &emergencyReplication{owner: w.o, funding: w.funding, reader: proof}
	reader := &setupNativeEmergencyReader{origin: setup.m.origin, history: history}
	verify, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.Error(t, verify.VerifyTokenRestrictionInactive(token), "history owner not yet bound")

	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	require.NoError(t, w.stage(w.proposal(subject, EmergencyInitialize, 0)))
	w.finalize(block)
	require.NoError(t, history.bindHistory())
	// A value producer is not installed by the emergency reader. An
	// incomplete binding must return an error, even with the other owners.
	adminFixture := sp238DriversNew(t)
	ops := &SetupOperations{
		args:                     ArgsSetupOperations{Origin: setup.m.origin, NativeAdminHistory: adminFixture.effects},
		nativeOpenOwnersRequired: true, nativeEmergencyHistory: history, preOpenInventoryRequired: true,
	}
	require.Error(t, ops.BindNativePreOpenValueInventory(nil))
	require.Nil(t, ops.preOpenOwners)
	w.p.context.Lifecycle = "SETUP_SEALED"
	accepted := func() {
		t.Helper()
		dep2C9StateUnchanged(t, w.n.store, func() {
			got, err := reader.CurrentTokenEmergencyHead(token)
			require.NoError(t, err)
			require.Equal(t, &CurrentEmergencyHead{Token: token, Subject: token,
				Scope: EmergencyTokenScope, Active: false, MaskEmpty: true}, got)
		})
		dep2C9StateUnchanged(t, w.n.store, func() {
			require.NoError(t, verify.VerifyTokenRestrictionInactive(token))
		})
	}
	refused := func() {
		t.Helper()
		dep2C9StateUnchanged(t, w.n.store, func() {
			got, err := reader.CurrentTokenEmergencyHead(token)
			require.ErrorIs(t, err, ErrEmergencyHead)
			require.Nil(t, got)
		})
		dep2C9StateUnchanged(t, w.n.store, func() {
			require.ErrorIs(t, verify.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
		})
	}
	accepted()
	w.p.contextErr = errSP232
	refused()
	w.p.contextErr = nil
	accepted()
	w.p.profile.ID = []byte("unavailable-profile")
	refused()
	w.p.profile.ID = w.p.context.Profile
	accepted()
	f1ReadFaults(t, w.n.store, func() error { return verify.VerifyTokenRestrictionInactive(token) })
}

// E10 reads native history as well as the current family after every shard
// has acknowledged the actual native effect. Failures of either read are
// observable denials; successful readiness remains read-only.
func TestQualR24CoverageBurnNativeReadiness(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	open := sp238Open(t, w)
	require.NoError(t, w.effects.SetOpenEffects(open))
	require.NoError(t, open.Initialize(token))
	args := w.args()
	args.Families = w.families
	var err error
	w.readiness, err = NewBurnForAllReadiness(args)
	require.NoError(t, err)
	typeLegs, unsetLegs := w.open(core.SemiFungibleESDT)
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, typeLegs[shard])
		w.apply(shard, unsetLegs[shard])
		w.acknowledge(shard)
	}
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	require.NoError(t, w.readiness.Verify(token))
	root, journal := w.metaRoot(), w.meta.store.JournalLen()
	w.families.err = errSP232
	require.ErrorIs(t, w.readiness.Verify(token), errSP232)
	w.families.err = nil
	w.families.family = core.MetaESDT
	require.ErrorIs(t, w.readiness.Verify(token), ErrBurnForAllNotReady)
	w.families.family = core.SemiFungibleESDT
	require.NoError(t, w.readiness.Verify(token))
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, journal, w.meta.store.JournalLen())
	f1ReadFaults(t, w.meta.store, func() error { return w.readiness.Verify(token) })

	// The pure projection checker also handles absent observations before
	// the storage reader can form a complete inventory. These are not
	// records injected into a node or a substitute for applied-leg proof.
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	funding, err := w.funding.Read(AdminEffectCarrierClass, ids[0])
	require.NoError(t, err)
	require.NotNil(t, funding)
	account, err := w.effects.codec.state.systemAccount()
	require.NoError(t, err)
	fields, err := w.effects.historyEntry(account, token, ids[0])
	require.NoError(t, err)
	width := w.meta.hasher.Size()
	require.NoError(t, verifyReadinessHistoryLegs(fields[4], fields[5], width, 3, funding))
	require.ErrorIs(t, verifyReadinessHistoryLegs(nil, nil, width, 3, funding), ErrBurnForAllNotReady)
	// An unavailable leg result is not an ACK, even when the funding
	// reader returned a terminal carrier. Exercise the pure predicate.
	missing := make([]byte, 3*width)
	require.ErrorIs(t, verifyReadinessHistoryLegs(fields[4], missing, width, 3, funding), ErrBurnForAllNotReady)
	require.Equal(t, uint32(0), binary.BigEndian.Uint32(fields[4]))
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, journal, w.meta.store.JournalLen())
}

func TestQualR24CoverageSetupControlMissingOwner(t *testing.T) {
	_, err := NewNativeSetupControlCompletion(nil, nil, nil, nil)
	require.ErrorIs(t, err, errSetupControlCompletion)

	// The public inventory reader rechecks the original family owner even
	// after a control object has been constructed. A configuration snapshot
	// referring to an independent setup owner must refuse, not rely on the
	// earlier successful installation. Neither world is changed.
	setup := sp238SOpsNew(t)
	control := f1ControlFixture(t, setup, nil)
	bootstrap, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{
		Phase: control.bootstrap, Members: control.registration, Funding: setup.m.funding, Readiness: &sp238Readiness{},
	})
	require.NoError(t, err)
	require.NoError(t, setup.m.host.SetFamilyOwner(ConvergenceFamilyBootstrap, control.bootstrap))
	native, err := NewNativeSetupControlCompletion(control.registration, bootstrap, control.activation, setup.m.origin)
	require.NoError(t, err)
	other := sp238SOpsNew(t)
	disconnected := *native
	disconnected.setup = other.m.origin
	_, err = disconnected.PreOpenControlInventory(setup.i.token, 1, setup.m.ceb.hash)
	require.ErrorIs(t, err, errSetupControlCompletion)
}

func TestQualR24CoverageEnrolmentReadFaults(t *testing.T) {
	f, original, args, proofs, bodies, approval := qualInitialPair(t)
	_, err := f.store.Commit()
	require.NoError(t, err)
	f1ReadFaults(t, f.store, func() error {
		return sp238CheckInitialPair(f, original, args, proofs, bodies, approval)
	})
}

// The setup binding must share the recovery fixture's actual current CEB
// owner. Constructing a second legitimate setup world supplies an independent
// owner and proves it cannot be substituted. These are binding checks only.
func TestQualR24CoverageSetupFenceBinding(t *testing.T) {
	recovery := newQualRecovery(t, "SETUP", scopedPA)
	_, err := recovery.node.store.Commit()
	require.NoError(t, err)
	w := sp238SSetupMetaNew(t, "preserve-and-close")
	w.build(recovery.owner.gate, recovery.node.store)
	ops := &SetupOperations{args: ArgsSetupOperations{Origin: w.origin}, nativeOpenOwnersRequired: true}
	withoutRoots, err := NewSetupCurrentFenceVerifier(recovery.owner, 4, 32)
	require.NoError(t, err)
	require.ErrorIs(t, ops.SetOpenFenceVerifier(withoutRoots), ErrSetupOpenFence, "host without a classified root reader")
	require.Nil(t, ops.fences)

	// TEST ONLY: reuse the existing component root snapshot and reader,
	// bound to the recovery fixture's committed CEB. This supplies the
	// construction interface only; it is not a native root profile or
	// evidence of admission, and no OPEN operation is executed here.
	snapshot := qualF3RootSnapshot()
	snapshot.Token = recovery.genesis.body.token
	snapshot.Epoch = recovery.genesis.body.epoch
	snapshot.CEBHash = recovery.genesis.hash
	recovery.owner.host = &r38RootReadingHost{
		qualRequalificationHost: recovery.host,
		qualF3RootReader:        &qualF3RootReader{snapshot: snapshot},
	}
	fence, err := NewSetupCurrentFenceVerifier(recovery.owner, 4, 32)
	require.NoError(t, err)
	require.NoError(t, ops.SetOpenFenceVerifier(fence))
	other := sp238SSetupMetaNew(t, "preserve-and-close")
	unrelated := &SetupOperations{args: ArgsSetupOperations{Origin: other.origin}, nativeOpenOwnersRequired: true}
	require.ErrorIs(t, unrelated.SetOpenFenceVerifier(fence), ErrSetupOpenFence)
	require.Nil(t, unrelated.fences)
}

func TestQualR24CoverageSetupBoundaryOwnership(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	setup := shards[0].withSetup()
	foreign, err := NewRollbackContainment(shards[1].store)
	require.NoError(t, err)
	_, err = setup.currentLifecycleInBoundary(foreign)
	require.ErrorIs(t, err, errSetupLocalState)
}

// The initialized-marker check takes its CEB from the same dependency gate
// as the readiness operation. At the pure decoding boundary, absent inputs
// must be errors, never a successful marker observation.
func TestQualR24CoverageSetupMarkerReads(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	token := ceb.body.token
	_, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, string(token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	current, _, err := setup.args.Dependencies.verifiedCurrentEpoch(token, 1)
	require.NoError(t, err)
	item := n.value(sp238SOuterKeyPlain(setupInitializedPrefix, string(token)))
	require.NoError(t, setup.verifyGenesisSetupMarker(current, item))
	root, journal := n.root(), n.store.JournalLen()
	require.Error(t, setup.verifyGenesisSetupMarker(current, nil))
	require.Error(t, setup.verifyGenesisSetupMarker(&currentLocalView{}, item))
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// The existing synthetic emergency component fixture produces the current
// metachain head and shard replica through their owning operations. The
// subject then has a read-only observed current record; neither this
// fixture nor the read installs a supply action or a production authority.
func TestQualR57CoverageEmergencyReadCurrent(t *testing.T) {
	rosters := qualSP227Rosters(t)
	proof := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	meta := f1EmergencyNew(t, core.MetachainShardId, proof, rosters)
	proof.meta = meta.o
	local := f1EmergencyNew(t, 0, proof, rosters)
	proof.shards[0] = local.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	b := meta.n.next(false)
	require.NoError(t, meta.n.begin(b))
	require.NoError(t, meta.stage(meta.proposal(subject, EmergencyInitialize, 0)))
	meta.finalize(b)
	candidate, _, err := meta.o.currentCandidate(subject)
	require.NoError(t, err)
	require.NotNil(t, candidate)
	lb := local.n.next(false)
	require.NoError(t, local.n.begin(lb))
	require.NoError(t, local.o.StageReplica(candidate.head, candidate.operation, candidate.previousVersion,
		candidate.previousID, candidate.head.RestrictionID, func(uint64) error { return nil }))
	local.finalize(lb)
	key, err := local.o.key(subject)
	require.NoError(t, err)
	pending, err := local.o.heads.key("pending", key)
	require.NoError(t, err)
	held, _, err := local.o.heads.final(key)
	require.NoError(t, err)
	require.NotEmpty(t, held)
	view := lifecycleReadView{
		token: token, cebEpoch: local.p.context.CEBEpoch, cebHash: local.p.context.CEBHash, lifecycle: local.p.context.Lifecycle,
	}
	root, journal := qualSP224State(t, local.n.store)
	require.NoError(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view))
	// An unavailable retained observation does not substitute for the
	// genuine current item, and a normal provider outage remains refused.
	require.ErrorIs(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, nil, view), ErrEmergencyHead)
	local.p.contextErr = ErrEmergencyHead
	require.ErrorIs(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view), ErrEmergencyHead)
	local.p.contextErr = nil
	profile := local.p.profile
	local.p.profile = EmergencyHeadProfile{}
	require.ErrorIs(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view), ErrEmergencyHead)
	local.p.profile = profile
	require.NoError(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view))
	// A native read outage must also deny the retained-current observation.
	faults := local.n.faults
	faults.kind, faults.at, faults.count = "read", 0, 0
	require.NoError(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view))
	reads := faults.count
	require.Positive(t, reads)
	for at := 1; at <= reads; at++ {
		faults.at, faults.count = at, 0
		require.Error(t, local.o.verifySupplyEmergencyCurrent(subject, key, pending, held, view))
	}
	faults.kind = ""
	after, afterJournal := qualSP224State(t, local.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)

	store, readOwner, admission, ctx, binding := r57ReopenEmergencyObservation(t, local, view, root)
	require.NoError(t, readOwner.verifyRetainedSupplyEmergency(ctx, view, binding))
	local.p.contextErr = ErrEmergencyHead
	require.ErrorIs(t, readOwner.verifyRetainedSupplyEmergency(ctx, view, binding), ErrEmergencyHead)
	local.p.contextErr = nil
	missing := view
	missing.token = nil
	require.Error(t, readOwner.verifyRetainedSupplyEmergency(ctx, missing, binding))
	// During an independently supplied normal OPEN phase, the same retained
	// canonical head remains a separate data observation. No transaction
	// or balance operation is attempted.
	local.p.context.Lifecycle = "OPEN"
	require.NoError(t, readOwner.verifyRetainedRecipientTokenForward(ctx, binding))
	require.NoError(t, admission.verifyNativeRecipientTokenForward(ctx, admission.inputs(), binding))
	require.ErrorIs(t, (*HolderDecisionAdmission)(nil).verifyNativeRecipientTokenForward(ctx, admission.inputs(), binding), ErrEmergencyHead)
	absentBinding := binding
	absentBinding.Token = nil
	require.Error(t, readOwner.verifyRetainedRecipientTokenForward(ctx, absentBinding))
	local.p.profile = EmergencyHeadProfile{}
	require.ErrorIs(t, readOwner.verifyRetainedRecipientTokenForward(ctx, binding), ErrEmergencyHead)
	local.p.profile = profile
	local.p.contextErr = ErrEmergencyHead
	require.ErrorIs(t, readOwner.verifyRetainedRecipientTokenForward(ctx, binding), ErrEmergencyHead)
	local.p.contextErr = nil
	closedRoot, closedJournal := qualSP224State(t, store)
	require.Equal(t, root, closedRoot)
	require.Zero(t, closedJournal)
}

// Both observations use the original committed predecessor of the native
// importer. Neither creates or replaces a protected record.
func r57ReopenEmergencyObservation(t *testing.T, local *f1EmergencyNode, view lifecycleReadView, root []byte) (*qualNativeStore, *EmergencyHeadOwner, *HolderDecisionAdmission, *HeaderTimeContext, HolderAppliedPlaneBinding) {
	t.Helper()
	// Reopen the same native committed store under the real importer and
	// original selected-parent reader; only the already-labelled emergency
	// policy and component replica evidence are synthetic.
	store := qualSP224Reopen(t, local.n.store)
	gate := sp238Gate(t, store)
	args := local.n.imp.args
	args.Accounts = store
	args.MaxRecordBytes = holderSyntheticRecordBytes
	args.Activation = func(uint32, uint64) error { return nil }
	ea := local.o.args
	ea.Accounts, ea.RecordBytes = store, holderSyntheticRecordBytes
	ea.Marshaller, ea.Hasher = args.Marshaller, args.Hasher
	readOwner, err := NewEmergencyHeadOwner(ea)
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{
		Accounts: store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: ea.Coordinator, RecordBytes: holderSyntheticRecordBytes, AmountBytes: 32,
		Dependencies: gate, Effects: sp238SEffects2(t, store),
	})
	require.NoError(t, err)
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: ea.Coordinator, RecordBytes: holderSyntheticRecordBytes, Dependencies: gate, Setup: setup,
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	args.Classes = writer.FinalityClasses()
	args.Classes[EmergencyHeadKeyPrefix] = readOwner
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(local.n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: local.n.tipHash, HeaderNonce: local.n.tip.GetNonce(), HeaderRound: local.n.tip.GetRound(),
		HeaderEpoch: local.n.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.HolderPriorChain, args.HolderPriorFlags, args.RecipientProofTrieDepth = chain, flags, 5
	importer, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, readOwner.BindFinalityImport(importer))
	require.NoError(t, admission.BindLocalFinalityAndNativeHolderPolicy(importer, writer, 0, 0))
	h := local.n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, importer.BeginBlock(h, local.n.hash(h)))
	t.Cleanup(func() { importer.EndBlock(false) })
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx) })
	binding := HolderAppliedPlaneBinding{Token: view.token, CEBEpoch: view.cebEpoch, CEBHash: view.cebHash,
		Predecessor: local.n.tipHash, PredecessorRoot: root, Shard: 0, NetworkDomain: ea.Domain}
	return store, readOwner, admission, ctx, binding
}

// A current applied replica and a separately staged successor are produced
// by the actual owners. Before local finality, the native predecessor holds
// both records, which cannot be used for the retained first-supply check.
func TestQualR57CoverageEmergencyPendingSuccessor(t *testing.T) {
	rosters := qualSP227Rosters(t)
	proof := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	meta := f1EmergencyNew(t, core.MetachainShardId, proof, rosters)
	proof.meta = meta.o
	local := f1EmergencyNew(t, 0, proof, rosters)
	proof.shards[0] = local.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	produce := func(operation string, mask uint64, finalize bool) {
		t.Helper()
		b := meta.n.next(false)
		require.NoError(t, meta.n.begin(b))
		require.NoError(t, meta.stage(meta.proposal(subject, operation, mask)))
		meta.finalize(b)
		candidate, _, err := meta.o.currentCandidate(subject)
		require.NoError(t, err)
		require.NotNil(t, candidate)
		lb := local.n.next(false)
		require.NoError(t, local.n.begin(lb))
		require.NoError(t, local.o.StageReplica(candidate.head, candidate.operation, candidate.previousVersion,
			candidate.previousID, candidate.head.RestrictionID, func(uint64) error { return nil }))
		if finalize {
			local.finalize(lb)
		} else {
			local.n.commit(lb)
		}
	}
	produce(EmergencyInitialize, 0, true)
	first, err := local.o.CurrentHead(subject)
	require.NoError(t, err)
	require.NotNil(t, first)
	produce(EmergencyAdd, localnetSupplyIncreaseMask, false)
	stillFinal, err := local.o.CurrentHead(subject)
	require.NoError(t, err)
	require.Equal(t, first, stillFinal)
	key, err := local.o.key(subject)
	require.NoError(t, err)
	pendingKey, err := local.o.heads.key("pending", key)
	require.NoError(t, err)
	pending, err := local.o.heads.read(pendingKey)
	require.NoError(t, err)
	require.NotEmpty(t, pending)
	view := lifecycleReadView{
		token: token, cebEpoch: local.p.context.CEBEpoch, cebHash: local.p.context.CEBHash, lifecycle: local.p.context.Lifecycle,
	}
	root, journal := qualSP224State(t, local.n.store)
	require.Zero(t, journal)
	store, owner, _, ctx, binding := r57ReopenEmergencyObservation(t, local, view, root)
	// Import may journal deferred finality bookkeeping when opening B.
	// Measure the read itself against that actual active state.
	beforeRead, beforeJournal := qualSP224State(t, store)
	require.ErrorIs(t, owner.verifyRetainedSupplyEmergency(ctx, view, binding), ErrEmergencyHead)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, beforeRead, after)
	require.Equal(t, beforeJournal, afterJournal)

	// Carry the already committed successor through the original importer's
	// finality sequence, then observe its actual applied restrictive mask.
	n := local.n
	staged := n.tip
	carrier := n.run(n.next(true))
	metachain := n.meta([]data.HeaderHandler{carrier}, []data.HeaderHandler{staged})
	n.run(n.next(false, metachain))
	for i := 0; i < 2; i++ {
		n.run(n.next(false, n.meta(nil, nil)))
	}
	final, err := local.o.CurrentHead(subject)
	require.NoError(t, err)
	require.NotNil(t, final)
	require.Equal(t, first.Version+1, final.Version)
	require.Equal(t, localnetSupplyIncreaseMask, final.Mask)
	raw, _, err := local.o.heads.final(key)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	pending, err = local.o.heads.read(pendingKey)
	require.NoError(t, err)
	require.Empty(t, pending)
	beforeRead, beforeJournal = qualSP224State(t, n.store)
	require.ErrorIs(t, local.o.verifySupplyEmergencyCurrent(subject, key, pendingKey, raw, view), ErrEmergencyHead)
	after, afterJournal = qualSP224State(t, n.store)
	require.Equal(t, beforeRead, after)
	require.Equal(t, beforeJournal, afterJournal)
}

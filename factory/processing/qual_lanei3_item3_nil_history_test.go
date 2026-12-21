package processing

import (
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// laneI3NilHistorySource is a source built by the production factory
// (newDRWAFinalityImport) on a fresh (non-persisted) metachain whose genesis
// is the upstream rootless later-epoch bootstrap header (genesis/process
// createEmptyGenesisBlocks): the fresh constructor refuses it and no history
// is installed. (A persisted metachain start never builds such a source: it
// installs the persisted history owner or aborts startup, lane I item 3
// Round 57; the second reason below stands for any other recorded reason.)
func laneI3NilHistorySource(t *testing.T) *drwaFinalityEvidence {
	t.Helper()
	pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, core.MetachainShardId)
	chain := pcf.data.Blockchain()
	placeholder := &block.MetaBlock{Nonce: pcf.genesisNonce, Round: pcf.genesisRound, Epoch: pcf.config.EpochStartConfig.GenesisEpoch}
	require.NoError(t, chain.SetGenesisHeader(placeholder))
	digest, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), placeholder)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(digest)
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
	require.NoError(t, err)
	source := owner.(*drwaMetaFinalityImport).FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
	require.Nil(t, source.history, "the rootless bootstrap genesis anchors no history")
	return source
}

func laneI3RequireHistoryUnbound(t *testing.T, err error, reason error, site string) {
	t.Helper()
	require.ErrorIs(t, err, vm.ErrDRWAExecution, site)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "%s: the old refusal is kept as the cause", site)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), site)
	require.ErrorContains(t, err, "DRWA node configuration: native accepted history not installed: "+site)
	if reason != nil {
		require.ErrorIs(t, err, reason, "%s: the construction's reason is kept", site)
	}
}

// Lane I item 3 (Y02 High 1): the native accepted history is installed
// only by this node's construction. Its absence at use is this node's
// wiring (vm.DRWAConfigFault, node-local), never a public refusal, and the
// construction's reason is kept.
func TestQualLaneI3Item3NilHistoryConstructionReason(t *testing.T) {
	persisted := laneI3NilHistorySource(t)
	require.Equal(t, errNativeHistoryInputsRefused, persisted.historyAbsence, "construction records its reason")
	laneI3RequireHistoryUnbound(t, persisted.BeginNativeInitialComposite(drwa.NativeInitialPlaneBinding{}),
		errNativeHistoryInputsRefused, "INITIAL composite")
	otherReason := errors.New("lane I item 3: another recorded construction reason")
	persisted.historyAbsence = otherReason
	// The metachain INITIAL plane entries the importer calls
	// (nativeInitialPlane.go verifyNativeInitialPlane and its re-observation:
	// BeginNativeInitialComposite, VerifyNativeInitialCanonicalHistory,
	// VerifyNativeInitialPlaneHistory, VerifyNativeInitialExecutedRelease).
	binding := drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId}
	laneI3RequireHistoryUnbound(t, persisted.BeginNativeInitialComposite(binding), otherReason, "INITIAL composite")
	laneI3RequireHistoryUnbound(t, persisted.VerifyNativeInitialCanonicalHistory(binding), otherReason, "INITIAL cursor")
	laneI3RequireHistoryUnbound(t, persisted.VerifyNativeInitialPlaneHistory(binding), otherReason, "INITIAL metachain plane history")
	laneI3RequireHistoryUnbound(t, persisted.VerifyNativeInitialExecutedRelease(binding), otherReason, "INITIAL executed release")
	// Inside an active composite (a repeat of the begin check) and after a
	// completed walk, the same class.
	persisted.initialCompositeMu.Lock()
	persisted.initialCompositeActive = true
	persisted.initialCompositeMu.Unlock()
	laneI3RequireHistoryUnbound(t, persisted.VerifyNativeInitialCanonicalHistory(binding), otherReason, "INITIAL composite walk")
	persisted.initialCompositeMu.Lock()
	persisted.initialCompositeDone = map[uint8]bool{initialNativeCanonical: true}
	persisted.initialCompositeMu.Unlock()
	// complete implies active (meteredInitialNativeHistory), so the active
	// branch's guard answers first; the completed branch's guard repeats it.
	laneI3RequireHistoryUnbound(t, persisted.VerifyNativeInitialCanonicalHistory(binding), otherReason, "INITIAL composite walk")
	persisted.EndNativeInitialComposite(false)
	_, err := persisted.readSelectedNativeHistoryWalk(binding, nil, nil, nil, nil, selectedHistoryRefusal)
	laneI3RequireHistoryUnbound(t, err, otherReason, "selected native history walk")
}

// The shard entries of the same family, on a production-constructed shard
// source whose history is then absent.
func TestQualLaneI3Item3NilHistoryShardUseIsNodeLocal(t *testing.T) {
	const shard = uint32(1)
	pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, shard)
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
	require.NoError(t, err)
	source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
	require.NotNil(t, source.history)
	header := &block.HeaderV3{ShardID: shard, Nonce: 2, Round: 2, Epoch: 1}
	history := source.history
	source.history, source.historyAbsence = nil, errNativeHistoryInputsRefused
	t.Cleanup(func() { source.history, source.historyAbsence = history, nil })

	// The selected-meta context gate (FinalityImport.selectedMetaSource and
	// process/block drwaSelectedMetaContext.go) never reaches capture or
	// prepare without a history; the guards themselves are node-local.
	require.False(t, source.SelectedMetaContextActive(header))
	hash := make([]byte, source.hasher.Size())
	laneI3RequireHistoryUnbound(t, source.CaptureValidatedMetaContext(header, hash, hash, 1), errNativeHistoryInputsRefused, "selected-meta capture")
	laneI3RequireHistoryUnbound(t, source.PrepareSelectedMetaContext(header, hash, hash, 1, hash, 1), errNativeHistoryInputsRefused, "selected-meta prepare")
	_, err = source.selectedMetaBinding(hash)
	laneI3RequireHistoryUnbound(t, err, errNativeHistoryInputsRefused, "selected-meta binding")

	binding := drwa.NativeInitialPlaneBinding{Shard: shard}
	laneI3RequireHistoryUnbound(t, source.BeginNativeInitialComposite(binding), errNativeHistoryInputsRefused, "INITIAL composite")
	laneI3RequireHistoryUnbound(t, source.VerifyNativeInitialExecutedRelease(binding), errNativeHistoryInputsRefused, "INITIAL executed release")
	laneI3RequireHistoryUnbound(t, source.VerifyNativeInitialOwnShardApplicability(&drwa.HeaderTimeContext{}, binding,
		func([]byte, bool) error { return nil }), errNativeHistoryInputsRefused, "INITIAL own-shard applicability")
	_, err = source.ReadNativeRetainedHolderAssociationData(&drwa.HeaderTimeContext{}, []byte("key"), drwa.NativeHolderCanonicalHead{}, nil, nil)
	laneI3RequireHistoryUnbound(t, err, errNativeHistoryInputsRefused, "holder association data")
	_, _, err = source.ReadFinalizedRegistrationResult(context.Background(), drwa.RegistrationAckReferenceSnapshot{Shard: shard, Leg: shard})
	laneI3RequireHistoryUnbound(t, err, errNativeHistoryInputsRefused, "registration ACK history")
	_, err = source.selectD01History(&drwa.HeaderTimeContext{}, drwa.HolderAppliedPlaneBinding{Shard: shard})
	laneI3RequireHistoryUnbound(t, err, errNativeHistoryInputsRefused, "D01 selected history")

	// Beside an installed history, the other conditions keep their class.
	source.history = history
	_, _, err = source.ReadFinalizedRegistrationResult(nil, drwa.RegistrationAckReferenceSnapshot{Shard: shard, Leg: shard})
	require.Equal(t, drwa.ErrFinalityImport, err, "a cancelled run stays the refusal its consumer discards")
	err = source.VerifyNativeInitialOwnShardApplicability(&drwa.HeaderTimeContext{}, drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId},
		func([]byte, bool) error { return nil })
	require.Equal(t, drwa.ErrFinalityImport, err, "a metachain binding is the role's refusal")
	activation := history.localActivation
	history.localActivation = nil
	err = source.VerifyNativeInitialOwnShardApplicability(&drwa.HeaderTimeContext{}, binding, func([]byte, bool) error { return nil })
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a shard history without its local activation is wiring")
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = source.selectD01History(&drwa.HeaderTimeContext{}, drwa.HolderAppliedPlaneBinding{Shard: shard})
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "D01: a shard history without its local activation is wiring")
	history.localActivation = activation
	holder := source.holderSuccessData
	source.holderSuccessData = nil
	_, err = source.ReadNativeRetainedHolderAssociationData(&drwa.HeaderTimeContext{}, []byte("key"), drwa.NativeHolderCanonicalHead{}, nil, nil)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "an installed history without its holder reader is wiring")
	source.holderSuccessData = holder
	retention := source.retention
	source.retention = nil
	err = source.VerifyNativeInitialPlaneHistory(binding)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "an installed history without its retention owner is wiring")
	require.ErrorContains(t, err, "INITIAL metachain plane retention owner")
	source.retention = retention
	selected := source.selectedMeta
	source.selectedMeta = nil
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(source.CaptureValidatedMetaContext(header, hash, hash, 1)))
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(source.PrepareSelectedMetaContext(header, hash, hash, 1, hash, 1)))
	source.selectedMeta = selected
}

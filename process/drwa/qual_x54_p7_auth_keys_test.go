package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type x54P7TestOnlyRootHistory struct {
	context    RootNativeSelectedContext
	selected   RootSelectedRecord
	allocation RootNativeCreditAllocation
	reads      int
	stages     int
	gates      int
}

func (h *x54P7TestOnlyRootHistory) IsInterfaceNil() bool { return h == nil }
func (h *x54P7TestOnlyRootHistory) ReadRootSelectedAt(c RootNativeSelectedContext) (RootSelectedRecord, error) {
	if !c.equal(h.context) {
		return RootSelectedRecord{}, ErrRootEffectivity
	}
	h.reads++
	return rootSelectedCopy(h.selected), nil
}
func (h *x54P7TestOnlyRootHistory) ReadRootCreditAllocationAt(c RootNativeSelectedContext, r RootSelectedRecord) (RootNativeCreditAllocation, error) {
	if !c.equal(h.context) || !bytes.Equal(r.TransitionID, h.selected.TransitionID) {
		return RootNativeCreditAllocation{}, ErrRootEffectivity
	}
	return h.allocation, nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootAuthenticityAt(RootNativeSelectedContext, RootSelectedRecord) error {
	h.gates++
	return ErrRootAuthenticSourcePending // No authentic record is supplied by this fixture.
}
func (h *x54P7TestOnlyRootHistory) VerifyRootInitialAt(RootNativeSelectedContext, RootSelectedRecord) error {
	h.stages++
	return nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootStartAt(RootNativeSelectedContext, RootSelectedRecord) error {
	h.stages++
	return nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootTerminalAt(RootNativeSelectedContext, RootSelectedRecord) error {
	h.stages++
	return nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootReplicaAt(RootNativeSelectedContext, RootSelectedRecord, RootFencePhase, uint32) error {
	h.stages++
	return nil
}
func (h *x54P7TestOnlyRootHistory) ReadRootRequiredLineagesAt(c RootNativeSelectedContext, _ []byte, _ uint64, _ []byte) ([]RootLineage, error) {
	if !c.equal(h.context) {
		return nil, ErrRootEffectivity
	}
	return []RootLineage{h.selected.Old.lineage}, nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootRequiredLineagesAuthenticityAt(RootNativeSelectedContext, []byte, uint64, []byte, []RootLineage) error {
	h.gates++
	return ErrRootAuthenticSourcePending
}
func (h *x54P7TestOnlyRootHistory) ReadRootEffectivityAt(c RootNativeSelectedContext, lineage RootLineage) (nativeRootSelection, error) {
	if !c.equal(h.context) || lineage != h.selected.Old.lineage {
		return nativeRootSelection{}, ErrRootEffectivity
	}
	return nativeRootSelection{version: h.selected.Old}, nil
}
func (h *x54P7TestOnlyRootHistory) VerifyRootEffectivityAuthenticityAt(RootNativeSelectedContext, RootLineage, nativeRootSelection) error {
	h.gates++
	return ErrRootAuthenticSourcePending
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The original selected-history and allocation providers are not installed on P7.
func TestC2JRootP7SelectedSourceRequiresAuthenticHistory(t *testing.T) {
	_, err := NewRootNativeAuthenticatedSource(nil, nil, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	reader, _, _, done := r57NativeRootFixture(t, RootFenceDisseminating, false, RootDrwaAuthAdmin, 0)
	defer done()
	_, err = NewRootNativeAuthenticatedSource(&holderPriorReader{codec: &registrationRecords{}}, reader.header, &x54P7TestOnlyRootHistory{})
	require.ErrorIs(t, err, ErrRootEffectivity, "malformed native prior cannot reach source callbacks")
	var missing *x54P7TestOnlyRootHistory
	_, err = NewRootNativeAuthenticatedSource(reader.prior, reader.header, missing)
	require.ErrorIs(t, err, ErrRootEffectivity)
	context, err := reader.context()
	require.NoError(t, err)
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	// Reuse X56-reviewed TEST-ONLY keys solely to exercise the loader. They
	// are not a selected R1 allocation and cannot discharge the gate below.
	withKeys := rootSelectedCopy(selected)
	x54TestOnlyAssignCreditKeys(&withKeys)
	allocation := RootNativeCreditAllocation{Lineage: selected.Old.lineage, TransitionID: bytes.Clone(selected.TransitionID),
		Shards: append([]uint32(nil), selected.Shards...), Keys: withKeys.CreditKeys}
	for i, binding := range selected.PhaseBindings {
		allocation.PhaseBindings[i] = bytes.Clone(binding)
	}
	history := &x54P7TestOnlyRootHistory{context: RootNativeSelectedContext{context.shard, context.executing, context.predecessor, context.root},
		selected: selected, allocation: allocation}
	adapter, err := NewRootNativeAuthenticatedSource(reader.prior, reader.header, history)
	require.NoError(t, err)
	_, loaded, err := adapter.load()
	require.NoError(t, err)
	require.Equal(t, withKeys.CreditKeys, loaded.CreditKeys, "all four protected keys are loaded from the allocation")
	require.Positive(t, history.reads)
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootAuthenticSourcePending, "test-only history cannot grant authentic-source credit")
	require.ErrorIs(t, adapter.VerifyInitial(loaded), ErrRootAuthenticSourcePending)
	require.ErrorIs(t, adapter.VerifyStart(loaded), ErrRootAuthenticSourcePending)
	require.ErrorIs(t, adapter.VerifyTerminal(loaded), ErrRootAuthenticSourcePending)
	require.ErrorIs(t, adapter.VerifyReplica(loaded, RootFenceDisseminating, 0), ErrRootAuthenticSourcePending)
	require.ErrorIs(t, adapter.VerifyReplica(loaded, RootFenceDisseminating, 1), ErrRootEffectivity, "a foreign shard cannot borrow selection")
	_, err = adapter.ReadCompletedPhase(loaded, RootFenceDisseminating)
	require.ErrorIs(t, err, ErrRootEffectivity, "a selected source cannot invent an all-shard completion")
	require.Zero(t, history.stages, "no governed action is reached without authentic history")
	readerWithGate, err := newNativeRootFenceReader(reader.prior, reader.header, adapter)
	require.NoError(t, err)
	_, err = readerWithGate.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootAuthenticSourcePending, "root reader cannot accept synthetic effectivity")
	gates := history.gates
	_, err = readerWithGate.ReadVerifiedRootEffectivity([]byte("TEST-ONLY token"), 1, r04TestDigest("TEST-ONLY ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity, "root reader cannot accept a synthetic required-lineage list")
	require.Greater(t, history.gates, gates, "the required-lineage authenticity gate must be reached")
	foreign := context.clone()
	foreign.shard = 1
	_, err = adapter.selectVerifiedRoot(foreign, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity, "a foreign evaluated shard cannot select this root")

	for _, bad := range []struct {
		name   string
		change func(*RootNativeCreditAllocation)
	}{
		{"missing key", func(a *RootNativeCreditAllocation) { a.Keys[0] = nil }},
		{"unprotected key", func(a *RootNativeCreditAllocation) { a.Keys[0] = []byte("foreign") }},
		{"duplicate key", func(a *RootNativeCreditAllocation) { a.Keys[1] = bytes.Clone(a.Keys[0]) }},
		{"root-coordinate collision", func(a *RootNativeCreditAllocation) { a.Keys[0] = bytes.Clone(selected.Keys.History) }},
		{"foreign transition", func(a *RootNativeCreditAllocation) { a.TransitionID[0] ^= 1 }},
		{"foreign lineage", func(a *RootNativeCreditAllocation) { a.Lineage = RootNetworkGovernance }},
		{"foreign phase", func(a *RootNativeCreditAllocation) { a.PhaseBindings[0][0] ^= 1 }},
		{"partial shard set", func(a *RootNativeCreditAllocation) { a.Shards = a.Shards[:2] }},
		{"overlong key", func(a *RootNativeCreditAllocation) {
			a.Keys[0] = bytes.Repeat([]byte(core.ProtectedKeyPrefix+"X"), 256)
		}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			copyAllocation := allocation
			copyAllocation.TransitionID = bytes.Clone(allocation.TransitionID)
			copyAllocation.Shards = append([]uint32(nil), allocation.Shards...)
			for i := range allocation.Keys {
				copyAllocation.Keys[i] = bytes.Clone(allocation.Keys[i])
				copyAllocation.PhaseBindings[i] = bytes.Clone(allocation.PhaseBindings[i])
			}
			bad.change(&copyAllocation)
			history.allocation = copyAllocation
			_, _, err := adapter.load()
			require.ErrorIs(t, err, ErrRootEffectivity)
		})
	}
	history.allocation = allocation
	history.selected = withKeys
	_, _, err = adapter.load()
	require.ErrorIs(t, err, ErrRootEffectivity, "embedded test keys cannot substitute for a separately selected allocation")
	require.Zero(t, history.stages)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootP7SelectedSourceRefusalDetectsNativeMutation(t *testing.T) {
	node := newSP222Node(t, 0, true)
	adapter := &RootNativeAuthenticatedSource{prior: &holderPriorReader{codec: &registrationRecords{
		state: &protectedState{accounts: node.store},
	}}}
	err := adapter.sourceRead(func() error {
		qualRecordPut(t, node.store, []byte(core.ProtectedKeyPrefix+"TEST-ONLY/root-source-mutation"), []byte("changed"))
		return ErrRootAuthenticSourcePending
	})
	require.ErrorIs(t, err, ErrRootEffectivity, "a refusing source must not hide a native write")
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootP7EffectivityCopyDetachesSelectedHistory(t *testing.T) {
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	progress := &RootTransitionProgress{TransitionID: []byte("TEST-ONLY transition"),
		Old: RootAuthorityVersion{Hash: []byte("old")}, Target: RootAuthorityVersion{Hash: []byte("target")},
		Current: RootAuthorityVersion{Hash: []byte("current")}, FenceACK: []uint32{0},
		TargetReadyACK: []uint32{1}, CurrentACK: []uint32{2}, ClearACK: []uint32{0}}
	transition := &r04TransitionFields{transition: []byte("TEST-ONLY transition"),
		old:    r04Reference{setID: []byte("old set"), version: RootAuthorityVersion{Hash: []byte("old hash")}},
		target: r04Reference{setID: []byte("target set"), version: RootAuthorityVersion{Hash: []byte("target hash")}}}
	original := nativeRootSelection{version: selected.Old, versionKey: []byte("version"), identityKey: []byte("identity"),
		currentKey: []byte("current"), fenceKey: []byte("fence"), progress: progress, transition: transition}
	detached := rootNativeSelectionCopy(original)
	original.version.members[0].identity[0] ^= 1
	original.versionKey[0] ^= 1
	original.identityKey[0] ^= 1
	original.currentKey[0] ^= 1
	original.fenceKey[0] ^= 1
	progress.TransitionID[0] ^= 1
	progress.Old.Hash[0] ^= 1
	progress.Target.Hash[0] ^= 1
	progress.Current.Hash[0] ^= 1
	progress.FenceACK[0] = 2
	progress.TargetReadyACK[0] = 2
	progress.CurrentACK[0] = 0
	progress.ClearACK[0] = 2
	transition.transition[0] ^= 1
	transition.old.setID[0] ^= 1
	transition.old.version.Hash[0] ^= 1
	transition.target.setID[0] ^= 1
	transition.target.version.Hash[0] ^= 1
	require.NotEqual(t, original.version.members[0].identity, detached.version.members[0].identity)
	require.Equal(t, []byte("version"), detached.versionKey)
	require.Equal(t, []byte("identity"), detached.identityKey)
	require.Equal(t, []byte("current"), detached.currentKey)
	require.Equal(t, []byte("fence"), detached.fenceKey)
	require.Equal(t, []byte("TEST-ONLY transition"), detached.progress.TransitionID)
	require.Equal(t, []byte("old"), detached.progress.Old.Hash)
	require.Equal(t, []byte("target"), detached.progress.Target.Hash)
	require.Equal(t, []byte("current"), detached.progress.Current.Hash)
	require.Equal(t, []uint32{0}, detached.progress.FenceACK)
	require.Equal(t, []uint32{1}, detached.progress.TargetReadyACK)
	require.Equal(t, []uint32{2}, detached.progress.CurrentACK)
	require.Equal(t, []uint32{0}, detached.progress.ClearACK)
	require.Equal(t, []byte("TEST-ONLY transition"), detached.transition.transition)
	require.Equal(t, []byte("old set"), detached.transition.old.setID)
	require.Equal(t, []byte("old hash"), detached.transition.old.version.Hash)
	require.Equal(t, []byte("target set"), detached.transition.target.setID)
	require.Equal(t, []byte("target hash"), detached.transition.target.version.Hash)
}

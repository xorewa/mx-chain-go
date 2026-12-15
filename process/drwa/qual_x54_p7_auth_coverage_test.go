package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// This contract stub exists only in this test binary. A nil result here
// exercises the adapter after an independently authenticated source would
// have passed; it does not install that source or satisfy the P7 gate.
// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
type x54RootHistoryContractStub struct {
	*x54P7TestOnlyRootHistory
	selectedHook func()
	stageHook    func()
	stageErr     error
	lineages     []RootLineage
	useLineages  bool
	root         nativeRootSelection
	useRoot      bool
}

func (h *x54RootHistoryContractStub) ReadRootSelectedAt(c RootNativeSelectedContext) (RootSelectedRecord, error) {
	if h.selectedHook != nil {
		hook := h.selectedHook
		h.selectedHook = nil
		hook()
	}
	return h.x54P7TestOnlyRootHistory.ReadRootSelectedAt(c)
}
func (h *x54RootHistoryContractStub) VerifyRootAuthenticityAt(c RootNativeSelectedContext, r RootSelectedRecord) error {
	if !c.equal(h.context) || !bytes.Equal(r.TransitionID, h.selected.TransitionID) {
		return ErrRootEffectivity
	}
	h.gates++
	return nil
}
func (h *x54RootHistoryContractStub) stage(c RootNativeSelectedContext, r RootSelectedRecord) error {
	if !c.equal(h.context) || !bytes.Equal(r.TransitionID, h.selected.TransitionID) {
		return ErrRootEffectivity
	}
	h.stages++
	if h.stageHook != nil {
		hook := h.stageHook
		h.stageHook = nil
		hook()
	}
	return h.stageErr
}
func (h *x54RootHistoryContractStub) VerifyRootInitialAt(c RootNativeSelectedContext, r RootSelectedRecord) error {
	return h.stage(c, r)
}
func (h *x54RootHistoryContractStub) VerifyRootStartAt(c RootNativeSelectedContext, r RootSelectedRecord) error {
	return h.stage(c, r)
}
func (h *x54RootHistoryContractStub) VerifyRootTerminalAt(c RootNativeSelectedContext, r RootSelectedRecord) error {
	return h.stage(c, r)
}
func (h *x54RootHistoryContractStub) VerifyRootReplicaAt(c RootNativeSelectedContext, r RootSelectedRecord, _ RootFencePhase, shard uint32) error {
	if c.Shard != shard {
		return ErrRootEffectivity
	}
	return h.stage(c, r)
}
func (h *x54RootHistoryContractStub) ReadRootRequiredLineagesAt(c RootNativeSelectedContext, token []byte, epoch uint64, ceb []byte) ([]RootLineage, error) {
	if !h.useLineages {
		return h.x54P7TestOnlyRootHistory.ReadRootRequiredLineagesAt(c, token, epoch, ceb)
	}
	if !c.equal(h.context) {
		return nil, ErrRootEffectivity
	}
	return append([]RootLineage(nil), h.lineages...), nil
}
func (h *x54RootHistoryContractStub) VerifyRootRequiredLineagesAuthenticityAt(c RootNativeSelectedContext, token []byte, epoch uint64, ceb []byte, lineages []RootLineage) error {
	if !c.equal(h.context) || len(token) == 0 || epoch == 0 || len(ceb) == 0 ||
		len(lineages) != 1 || lineages[0] != h.selected.Old.lineage {
		return ErrRootEffectivity
	}
	h.gates++
	return nil
}
func (h *x54RootHistoryContractStub) ReadRootEffectivityAt(c RootNativeSelectedContext, lineage RootLineage) (nativeRootSelection, error) {
	if h.useRoot {
		if !c.equal(h.context) {
			return nativeRootSelection{}, ErrRootEffectivity
		}
		return h.root, nil
	}
	return h.x54P7TestOnlyRootHistory.ReadRootEffectivityAt(c, lineage)
}
func (h *x54RootHistoryContractStub) VerifyRootEffectivityAuthenticityAt(c RootNativeSelectedContext, lineage RootLineage, root nativeRootSelection) error {
	if !c.equal(h.context) || root.version.lineage != lineage {
		return ErrRootEffectivity
	}
	h.gates++
	return nil
}

func x54RootContractFixture(t *testing.T, lineage RootLineage) (*RootNativeAuthenticatedSource, *x54RootHistoryContractStub, RootSelectedRecord, nativeRootReadContext, func()) {
	t.Helper()
	reader, _, _, done := r57NativeRootFixture(t, RootFenceDisseminating, false, lineage, 0)
	context, err := reader.context()
	require.NoError(t, err)
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), lineage)
	require.NoError(t, err)
	withKeys := rootSelectedCopy(selected)
	// X65 R1 ADMIT, x65-r1-x54-c8-keys-20261214/ADMIT.txt:3-7,
	// selects these exact synthetic bytes for Q03 engineering only.
	for i, binding := range selected.PhaseBindings {
		withKeys.CreditKeys[i] = []byte("ELRONDdrwa/root-credit/v1/" + hex.EncodeToString(binding))
		require.Len(t, withKeys.CreditKeys[i], 90)
	}
	allocation := RootNativeCreditAllocation{Lineage: selected.Old.lineage, TransitionID: bytes.Clone(selected.TransitionID),
		Shards: append([]uint32(nil), selected.Shards...), Keys: withKeys.CreditKeys}
	for i, binding := range selected.PhaseBindings {
		allocation.PhaseBindings[i] = bytes.Clone(binding)
	}
	base := &x54P7TestOnlyRootHistory{context: RootNativeSelectedContext{context.shard, context.executing, context.predecessor, context.root},
		selected: selected, allocation: allocation}
	history := &x54RootHistoryContractStub{x54P7TestOnlyRootHistory: base}
	adapter, err := NewRootNativeAuthenticatedSource(reader.prior, reader.header, history)
	require.NoError(t, err)
	return adapter, history, withKeys, context, done
}

func TestC2JRootP7AdmittedR1CreditAllocationLoadsForThreeLineages(t *testing.T) {
	seen := make(map[string]bool)
	var ordered [][]byte
	for _, entry := range []struct {
		name    string
		lineage RootLineage
	}{{"admin", RootDrwaAuthAdmin}, {"recovery", RootRecoveryAuthority}, {"network", RootNetworkGovernance}} {
		t.Run(entry.name, func(t *testing.T) {
			adapter, _, expected, _, done := x54RootContractFixture(t, entry.lineage)
			defer done()
			_, selected, err := adapter.load()
			require.NoError(t, err, "the production loader must accept the exact admitted R1 allocation")
			for i, binding := range expected.PhaseBindings {
				key := []byte("ELRONDdrwa/root-credit/v1/" + hex.EncodeToString(binding))
				require.Equal(t, key, selected.CreditKeys[i])
				require.False(t, seen[string(key)], "the twelve admitted keys have distinct phase coordinates")
				seen[string(key)] = true
				ordered = append(ordered, bytes.Clone(selected.CreditKeys[i]))
			}
		})
	}
	require.Len(t, seen, 12)
	// SHA-256 of newline-joined proposed_key_utf8 values in the X65 ADMITted
	// JSON packet's lineage/phase order, independent of the derivation above.
	digest := sha256.Sum256(bytes.Join(ordered, []byte("\n")))
	require.Equal(t, "103efc56900a62da4ae19003a1ab49d29966479a50b1b5a2d10979d1207d7085", hex.EncodeToString(digest[:]))
}

// These are adapter contract tests only. The separately installed P7 assertion
// still rejects the absent authentic source and uninstalled selected allocation.
func TestC2JRootP7SelectedSourceContractPositiveAndHostile(t *testing.T) {
	adapter, history, selected, context, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	actual, err := adapter.ReadSelectedRoot()
	require.NoError(t, err)
	require.Equal(t, selected, actual, "the selected allocation supplies all four keys")
	key := history.allocation.Keys[0]
	history.allocation.Keys[0] = nil
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootEffectivity, "an incomplete allocation refuses before authenticity credit")
	history.allocation.Keys[0] = key
	for _, verify := range []func(RootSelectedRecord) error{adapter.VerifyInitial, adapter.VerifyStart, adapter.VerifyTerminal} {
		require.NoError(t, verify(actual), "the matching selected parent reaches its governed action")
	}
	require.NoError(t, adapter.VerifyReplica(actual, RootFenceDisseminating, context.shard))
	require.Equal(t, 4, history.stages)
	require.Greater(t, history.gates, 4)
	foreign := rootSelectedCopy(actual)
	foreign.TransitionID[0] ^= 1
	require.ErrorIs(t, adapter.VerifyInitial(foreign), ErrRootEffectivity, "a stale caller selection cannot reach the action")
	require.Equal(t, 4, history.stages)
	history.stageErr = ErrRootEffectivity
	require.ErrorIs(t, adapter.VerifyStart(actual), ErrRootEffectivity, "the governed action may refuse")
	history.stageErr = nil
	history.stageHook = func() { history.selected.TransitionID[0] ^= 1 }
	require.ErrorIs(t, adapter.VerifyTerminal(actual), ErrRootEffectivity, "a changed selection after the action cannot pass reread")
	history.selected.TransitionID[0] ^= 1
	require.NoError(t, adapter.recheck(history.context), "the selected original parent remains unchanged")
	foreignContext := history.context.clone()
	foreignContext.Root[0] ^= 1
	require.ErrorIs(t, adapter.recheck(foreignContext), ErrRootEffectivity)
	require.ErrorIs(t, (*RootNativeAuthenticatedSource)(nil).VerifyInitial(actual), ErrRootEffectivity)
	require.ErrorIs(t, (*RootNativeAuthenticatedSource)(nil).VerifyStart(actual), ErrRootEffectivity)
	require.ErrorIs(t, (*RootNativeAuthenticatedSource)(nil).VerifyTerminal(actual), ErrRootEffectivity)
	require.ErrorIs(t, (*RootNativeAuthenticatedSource)(nil).VerifyReplica(actual, RootFenceDisseminating, 0), ErrRootEffectivity)
	_, err = (*RootNativeAuthenticatedSource)(nil).context()
	require.ErrorIs(t, err, ErrRootEffectivity)
}

func TestC2JRootP7SelectedSourceContractReaderLists(t *testing.T) {
	adapter, history, _, context, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	lineage := history.selected.Old.lineage
	token, ceb := []byte("TEST-ONLY token"), []byte("TEST-ONLY ceb")
	got, err := adapter.selectVerifiedRootLineages(context, token, 1, ceb)
	require.NoError(t, err)
	require.Equal(t, []RootLineage{lineage}, got)
	root, err := adapter.selectVerifiedRoot(context, lineage)
	require.NoError(t, err)
	require.Equal(t, lineage, root.version.lineage)
	_, err = adapter.selectVerifiedRootLineages(context, nil, 1, ceb)
	require.ErrorIs(t, err, ErrRootEffectivity)
	foreign := context.clone()
	foreign.root[0] ^= 1
	_, err = adapter.selectVerifiedRootLineages(foreign, token, 1, ceb)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = adapter.selectVerifiedRoot(context, RootLineage(255))
	require.ErrorIs(t, err, ErrRootEffectivity)
	history.useLineages = true
	for _, bad := range [][]RootLineage{nil, {lineage, lineage}, {RootLineage(255)}} {
		history.lineages = bad
		_, err = adapter.selectVerifiedRootLineages(context, token, 1, ceb)
		require.ErrorIs(t, err, ErrRootEffectivity)
	}
	history.useLineages = false
	history.useRoot = true
	history.root = nativeRootSelection{version: history.selected.Old}
	history.root.version.lineage = RootLineage(255)
	_, err = adapter.selectVerifiedRoot(context, lineage)
	require.ErrorIs(t, err, ErrRootEffectivity, "foreign lineage cannot supply effectivity")
}

func TestC2JRootP7SelectedSourceContractContextAndReplicaRace(t *testing.T) {
	adapter, history, selected, _, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	_, err := selectedNativeRootContext(nil, adapter.header)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.ErrorIs(t, adapter.recheck(RootNativeSelectedContext{}), ErrRootEffectivity)
	bad := &RootNativeAuthenticatedSource{prior: adapter.prior, header: adapter.header}
	_, err = bad.context()
	require.ErrorIs(t, err, ErrRootEffectivity)
	bad.history = history
	bad.prior = &holderPriorReader{codec: &registrationRecords{}}
	_, err = bad.context()
	require.ErrorIs(t, err, ErrRootEffectivity)
	// The caller's slice is changed after the outer shard check, while the
	// source's selected record and allocation change to those same bytes.
	// The inner check must still refuse the now-foreign selected shard.
	selected.Shards = history.selected.Shards
	history.selectedHook = func() {
		history.selected.Shards[0] = 1
		history.allocation.Shards[0] = 1
	}
	require.ErrorIs(t, adapter.VerifyReplica(selected, RootFenceDisseminating, 0), ErrRootEffectivity)
	require.Zero(t, history.stages, "a changed shard cannot reach the governed replica action")
}

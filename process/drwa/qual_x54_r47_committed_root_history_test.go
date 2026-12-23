package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y14R59RootHistoryFaultMarshaller struct {
	marshal.Marshalizer
	selected  []byte
	at, calls int
	fault     error
	hit       bool
}

func (m *y14R59RootHistoryFaultMarshaller) Unmarshal(target interface{}, raw []byte) error {
	if err := m.Marshalizer.Unmarshal(target, raw); err != nil {
		return err
	}
	if _, ok := target.(*batch.Batch); ok && bytes.Equal(raw, m.selected) {
		m.calls++
		if m.calls == m.at {
			m.hit = true
			return m.fault
		}
	}
	return nil
}

type y14R59RootHistoryEncodeFault struct {
	marshal.Marshalizer
	tag       []byte
	fields    int
	at, calls int
	fault     error
	hit       bool
}

func (m *y14R59RootHistoryEncodeFault) Marshal(value interface{}) ([]byte, error) {
	encoded, err := m.Marshalizer.Marshal(value)
	if err != nil {
		return nil, err
	}
	if b, ok := value.(*batch.Batch); ok && len(b.Data) > 0 &&
		(m.fields == 0 || len(b.Data) == m.fields) && bytes.Equal(b.Data[0], m.tag) {
		m.calls++
		if m.calls == m.at {
			m.hit = true
			return nil, m.fault
		}
	}
	return encoded, nil
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The original native initial writer must leave enough immutable selected
// history to reconstruct its exact root record after a restart.
func TestC2JRootCommittedInitialHistoryCarriesSelection(t *testing.T) {
	node := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, boundary := x54RootWriter(t, node.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	account, err := node.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user, ok := account.(state.UserAccountHandler)
	require.True(t, ok)
	raw, _, err := user.RetrieveValue(source.selected.Keys.History)
	require.NoError(t, err)
	fields, err := writer.codec.unframeBatch(true, raw, 2)
	require.NoError(t, err)
	require.Equal(t, []byte("DRWA/ROOT_SELECTED_INITIAL/v1"), fields[0])
	require.NotEmpty(t, fields[1])
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootNativeHistoryReadsCommittedSelectedParentAndRefusesForeign(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	for i := range source.selected.CreditKeys {
		source.selected.CreditKeys[i] = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/credit/" + string(rune('0'+i)))
	}
	writer, boundary := x54RootWriter(t, n.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	tip, tipHash := n.tip, n.tipHash
	if n.self == core.MetachainShardId {
		tip, tipHash = n.metaTip, n.metaHsh
	}
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: tipHash, HeaderNonce: tip.GetNonce(), HeaderRound: tip.GetRound(), HeaderEpoch: tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	header := n.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	captured, err := prior.capture(header, n.hash(header))
	require.NoError(t, err)
	prior.active = captured
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	defer clock.End(ctx)
	finality := &FinalityImport{metaControlPrior: prior, args: ArgsFinalityImport{Accounts: n.store, SelfShardID: core.MetachainShardId}}
	time := &x54R47RootTime{header: ctx}
	history, err := NewNativeRootCommittedHistoryForFinality(finality, time, source.selected.Keys.History)
	require.NoError(t, err)
	require.True(t, history.HasNativeSelectedParent())
	require.True(t, history.HasSelectedHistoryKey())
	unbound, err := NewNativeRootCommittedHistoryForFinality(finality, time, nil)
	require.NoError(t, err)
	require.False(t, unbound.HasSelectedHistoryKey())
	require.False(t, (*NativeRootCommittedHistory)(nil).HasNativeSelectedParent())
	require.False(t, (*NativeRootCommittedHistory)(nil).HasSelectedHistoryKey())
	boundHistory, err := NewNativeRootCommittedHistoryForFinality(finality, time, source.selected.Keys.History, source.selected.Old.lineage)
	require.NoError(t, err)
	foreignLineage, err := NewNativeRootCommittedHistoryForFinality(finality, time, source.selected.Keys.History, RootRecoveryAuthority)
	require.NoError(t, err)
	_, err = NewNativeRootCommittedHistoryForFinality(finality, time, source.selected.Keys.History, 0)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewNativeRootCommittedHistoryForFinality(finality, time, source.selected.Keys.History,
		RootDrwaAuthAdmin, RootRecoveryAuthority)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewNativeRootCommittedHistoryForFinality(finality, time, nil, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewNativeRootCommittedHistoryForFinality(nil, time, source.selected.Keys.History)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewNativeRootCommittedHistoryForFinality(finality, nil, source.selected.Keys.History)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewNativeRootCommittedHistoryForFinality(finality, time, []byte("unprotected"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	foreignFinality := &FinalityImport{metaControlPrior: prior, args: ArgsFinalityImport{
		Accounts: newSP222Node(t, core.MetachainShardId, true).store, SelfShardID: core.MetachainShardId}}
	_, err = NewNativeRootCommittedHistoryForFinality(foreignFinality, time, source.selected.Keys.History)
	require.ErrorIs(t, err, ErrRootEffectivity)
	c := RootNativeSelectedContext{Shard: core.MetachainShardId, Executing: n.hash(header), Predecessor: tipHash, Root: root}
	selectedAccount, err := n.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	selectedRaw, _, err := selectedAccount.(state.UserAccountHandler).RetrieveValue(source.selected.Keys.History)
	require.NoError(t, err)
	codec := history.prior.codec
	historyFields, err := codec.unframeBatch(true, selectedRaw, 2)
	require.NoError(t, err)
	selectionFields, err := rootNativeFrame(codec, historyFields[1], 26, 25+maxCarrierLegs)
	require.NoError(t, err)
	oldFields, err := codec.unframeBatch(true, selectionFields[0], 11)
	require.NoError(t, err)
	memberCount, _, _, err := r04Geometry(RootLineage(oldFields[1][0]))
	require.NoError(t, err)
	roster, err := codec.unframeBatch(true, oldFields[6], memberCount)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		raw  []byte
		at   int
	}{
		{"history envelope decoder", selectedRaw, 1},
		{"history frame decoder", selectedRaw, 2},
		{"version draft decoder", selectionFields[0], 1},
		{"version roster decoder", oldFields[6], 1},
		{"version member decoder", roster[0], 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test-only selected history decoder unavailable")
			marsh := codec.marshaller
			faulting := &y14R59RootHistoryFaultMarshaller{Marshalizer: marsh, selected: tc.raw, at: tc.at,
				fault: vm.DRWALocalRecordFault("test-only selected history decoder", cause)}
			codec.marshaller = faulting
			defer func() { codec.marshaller = marsh }()
			_, err := history.ReadRootSelectedAt(c)
			require.True(t, faulting.hit, "selected native bytes reached the nominated decoder")
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
	for _, tc := range []struct {
		name string
		tag  string
		at   int
	}{
		{"old draft canonical version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 2},
		{"target draft canonical version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 4},
		{"selection old version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 5},
		{"selection target version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 6},
		{"verified old version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 7},
		{"verified target version", "DRWA/TECHNICAL_ROOT_VERSION/v1", 8},
		{"verified initial frame", "DRWA/TECHNICAL_ROOT_INITIAL/v1", 1},
		{"verified active fence", "DRWA/TECHNICAL_ROOT_FENCE/v1", 1},
		{"verified clear fence", "DRWA/TECHNICAL_ROOT_FENCE/v1", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test-only native version encoder unavailable")
			marsh := codec.marshaller
			faulting := &y14R59RootHistoryEncodeFault{Marshalizer: marsh,
				tag: []byte(tc.tag), at: tc.at,
				fault: vm.DRWALocalRecordFault("test-only native version encoder", cause)}
			codec.marshaller = faulting
			defer func() { codec.marshaller = marsh }()
			_, err := history.ReadRootSelectedAt(c)
			require.True(t, faulting.hit, "valid selected history reached the nominated version encoding")
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
	time.err = ErrRootEffectivity
	_, err = history.selectedParent(c)
	require.ErrorIs(t, err, ErrRootEffectivity)
	time.err = nil
	cause := errors.New("test-only evaluated header source unavailable")
	time.err = vm.DRWALocalRecordFault("test-only evaluated header", cause)
	_, err = history.selectedParent(c)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	time.err = nil
	time.header = nil
	_, err = history.selectedParent(c)
	require.ErrorIs(t, err, ErrRootEffectivity)
	time.header = ctx
	selected, err := history.ReadRootSelectedAt(c)
	require.NoError(t, err)
	observed, err := history.read(c)
	require.NoError(t, err)
	observed.selected.PriorFence = []byte("wrong retained predecessor fence")
	beforeMalformed, journalMalformed := qualSP224State(t, n.store)
	require.ErrorIs(t, history.verifyNativeRecords(ctx, observed), ErrRootEffectivity,
		"the retained initial fence must match the selected native root version")
	afterMalformed, atMalformed := qualSP224State(t, n.store)
	require.Equal(t, beforeMalformed, afterMalformed)
	require.Equal(t, journalMalformed, atMalformed)
	boundSelected, err := boundHistory.ReadRootSelectedAt(c)
	require.NoError(t, err)
	require.Equal(t, selected, boundSelected)
	_, err = foreignLineage.ReadRootSelectedAt(c)
	require.ErrorIs(t, err, ErrRootEffectivity, "a selected physical key cannot authenticate another root lineage")
	require.Equal(t, source.selected.TransitionID, selected.TransitionID)
	allocation, err := history.ReadRootCreditAllocationAt(c, selected)
	require.NoError(t, err)
	require.Equal(t, source.selected.PhaseBindings, allocation.PhaseBindings)
	_, err = history.ReadRootCreditAllocationAt(c, RootSelectedRecord{})
	require.ErrorIs(t, err, ErrRootEffectivity, "a caller cannot substitute a different selected record for the committed allocation")
	selected.CreditKeys = allocation.Keys
	require.NoError(t, history.VerifyRootAuthenticityAt(c, selected))
	require.ErrorIs(t, history.VerifyRootAuthenticityAt(c, RootSelectedRecord{}), ErrRootEffectivity)
	require.NoError(t, history.VerifyRootInitialAt(c, selected))
	require.ErrorIs(t, history.VerifyRootInitialAt(c, RootSelectedRecord{}), ErrRootEffectivity)
	require.NoError(t, history.VerifyRootStartAt(c, selected))
	require.ErrorIs(t, history.VerifyRootTerminalAt(c, selected), ErrRootEffectivity,
		"an initial root is not a completed transition")
	effective, err := history.ReadRootEffectivityAt(c, source.selected.Old.lineage)
	require.NoError(t, err)
	require.Nil(t, effective.progress)
	_, err = history.ReadRootEffectivityAt(c, RootNetworkGovernance)
	require.ErrorIs(t, err, ErrRootEffectivity, "a root lineage cannot borrow another lineage history")
	require.NoError(t, history.VerifyRootEffectivityAuthenticityAt(c, source.selected.Old.lineage, effective))
	require.ErrorIs(t, history.VerifyRootEffectivityAuthenticityAt(c, source.selected.Old.lineage,
		nativeRootSelection{}), ErrRootEffectivity)
	authenticated, err := NewRootNativeAuthenticatedSourceForFinality(finality, time, history)
	require.NoError(t, err)
	bound, err := authenticated.ReadSelectedRoot()
	require.NoError(t, err)
	require.Equal(t, selected, bound)
	require.NoError(t, authenticated.VerifyInitial(bound))
	require.ErrorIs(t, history.VerifyRootReplicaAt(c, selected, RootFenceDisseminating, 0), ErrRootAuthenticSourcePending)
	_, err = history.ReadRootRequiredLineagesAt(c, []byte("TEST-ONLY token"), 1, []byte("TEST-ONLY ceb"))
	require.ErrorIs(t, err, ErrRootAuthenticSourcePending)
	require.ErrorIs(t, history.VerifyRootRequiredLineagesAuthenticityAt(c, []byte("TEST-ONLY token"), 1,
		[]byte("TEST-ONLY ceb"), []RootLineage{RootDrwaAuthAdmin}), ErrRootAuthenticSourcePending)
	foreign := c.clone()
	foreign.Root[0] ^= 1
	_, err = history.ReadRootSelectedAt(foreign)
	require.ErrorIs(t, err, ErrRootEffectivity)
	foreign = c.clone()
	foreign.Predecessor[0] ^= 1
	_, err = history.ReadRootSelectedAt(foreign)
	require.ErrorIs(t, err, ErrRootEffectivity)
	missing, err := NewNativeRootCommittedHistoryForFinality(finality, time, []byte(core.ProtectedKeyPrefix+"TEST-ONLY/missing"))
	require.NoError(t, err)
	_, err = missing.ReadRootSelectedAt(c)
	require.ErrorIs(t, err, ErrRootEffectivity)
	unbound, err = NewNativeRootCommittedHistoryForFinality(finality, time, nil)
	require.NoError(t, err)
	_, err = unbound.ReadRootSelectedAt(c)
	require.ErrorIs(t, err, ErrRootAuthenticSourcePending)
	_, err = unbound.ReadRootCreditAllocationAt(c, selected)
	require.ErrorIs(t, err, ErrRootAuthenticSourcePending)
	require.ErrorIs(t, unbound.VerifyRootAuthenticityAt(c, selected), ErrRootAuthenticSourcePending)
	before, journal := qualSP224State(t, n.store)
	require.True(t, bytes.Equal(before, root))
	require.Zero(t, journal)
	foreignKey := []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/foreign-history")
	qualRecordPut(t, n.store, foreignKey, qualRegistryValue(t, n.store, string(source.selected.Keys.History)))
	_, err = n.store.Commit()
	require.NoError(t, err)
	foreignHistory, foreignContext := x54CommittedRootAtTip(t, n, foreignKey)
	_, err = foreignHistory.ReadRootSelectedAt(foreignContext)
	require.ErrorIs(t, err, ErrRootEffectivity, "copied history at a different protected key is not the selected record")
	qualRecordPut(t, n.store, source.selected.Keys.Current, []byte("foreign pointer"))
	_, err = n.store.Commit()
	require.NoError(t, err)
	corruptHistory, corruptContext := x54CommittedRootAtTip(t, n, source.selected.Keys.History)
	_, err = corruptHistory.ReadRootSelectedAt(corruptContext)
	require.ErrorIs(t, err, ErrRootEffectivity, "the exact selected history cannot override conflicting committed pointer state")
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A committed byte sequence must still reproduce the selected native root
// records; well-framed but conflicting coordinates are not a second root.
func TestC2JRootCommittedSelectionRejectsConflictingCoordinates(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, _ := x54RootWriter(t, n.store, source)
	b, err := writer.selected()
	require.NoError(t, err)
	_, err = rootNativeFrame(writer.codec, nil, 1, 2)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = rootNativeFrame(writer.codec, []byte("not a canonical frame"), 1, 2)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = rootNativeFrame(writer.codec, b.selection, 1, 2)
	require.ErrorIs(t, err, ErrRootEffectivity, "the frame field count is part of the selected record")
	_, err = rootNativeFrame(writer.codec, append(bytes.Clone(b.selection), 0x18, 0x00), 28, 28)
	require.ErrorIs(t, err, ErrRootEffectivity, "an outer protobuf field is not part of the canonical frame")
	selected, err := rootNativeDecodeSelection(writer.codec, b.selection)
	require.NoError(t, err)
	require.Equal(t, source.selected.TransitionID, selected.TransitionID)
	fields, err := writer.codec.unframeBatch(true, b.selection, 28)
	require.NoError(t, err)
	draftFields, err := writer.codec.unframeBatch(true, fields[0], 11)
	require.NoError(t, err)
	for name, change := range map[string]func([][]byte){
		"foreign draft tag": func(f [][]byte) { f[0] = []byte("DRWA/FOREIGN") },
		"invalid lineage":   func(f [][]byte) { f[1] = []byte{255} },
		"malformed roster":  func(f [][]byte) { f[6] = []byte("invalid roster") },
		"malformed member": func(f [][]byte) {
			members, e := writer.codec.unframeBatch(true, f[6], len(source.selected.Old.members))
			require.NoError(t, e)
			members[0] = []byte("invalid member")
			f[6], e = writer.codec.frameBatch(true, members...)
			require.NoError(t, e)
		},
		"malformed purposes":  func(f [][]byte) { f[7] = []byte("invalid purposes") },
		"partial predecessor": func(f [][]byte) { f[8] = make([]byte, 8) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := make([][]byte, len(draftFields))
			for i, f := range draftFields {
				changed[i] = bytes.Clone(f)
			}
			change(changed)
			raw, e := writer.codec.frameBatch(true, changed...)
			require.NoError(t, e)
			_, e = rootNativeDraft(writer.codec, raw)
			require.ErrorIs(t, e, ErrRootEffectivity)
		})
	}
	for name, change := range map[string]func([][]byte){
		"duplicate physical key":  func(f [][]byte) { f[5] = bytes.Clone(f[4]) },
		"short transition":        func(f [][]byte) { f[2] = []byte{1} },
		"duplicate phase binding": func(f [][]byte) { f[11] = bytes.Clone(f[4]) },
		"unprotected credit key":  func(f [][]byte) { f[15] = []byte("foreign credit") },
		"short shard coordinate":  func(f [][]byte) { f[19] = []byte{1, 2, 3} },
		"foreign shard set":       func(f [][]byte) { f[19][0] ^= 1 },
		"zero record bound":       func(f [][]byte) { f[len(f)-6] = make([]byte, 8) },
		"malformed old body":      func(f [][]byte) { f[0] = []byte("malformed") },
		"wrong target threshold": func(f [][]byte) {
			draft, e := writer.codec.unframeBatch(true, f[1], 11)
			require.NoError(t, e)
			draft[5] = make([]byte, 8)
			f[1], e = writer.codec.frameBatch(true, draft...)
			require.NoError(t, e)
		},
		"short policy reference": func(f [][]byte) {
			draft, e := writer.codec.unframeBatch(true, f[0], 11)
			require.NoError(t, e)
			draft[10] = []byte{1}
			f[0], e = writer.codec.frameBatch(true, draft...)
			require.NoError(t, e)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := make([][]byte, len(fields))
			for i, f := range fields {
				changed[i] = bytes.Clone(f)
			}
			change(changed)
			raw, err := writer.codec.frameBatch(true, changed...)
			require.NoError(t, err)
			_, err = rootNativeDecodeSelection(writer.codec, raw)
			require.ErrorIs(t, err, ErrRootEffectivity)
		})
	}
}

func x54CommittedRootAtTip(t *testing.T, n *sp222Node, key []byte) (*NativeRootCommittedHistory, RootNativeSelectedContext) {
	t.Helper()
	root, err := n.store.RootHash()
	require.NoError(t, err)
	tip, tipHash := n.tip, n.tipHash
	if n.self == core.MetachainShardId {
		tip, tipHash = n.metaTip, n.metaHsh
	}
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: tipHash, HeaderNonce: tip.GetNonce(), HeaderRound: tip.GetRound(), HeaderEpoch: tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	header := n.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	prior.active, err = prior.capture(header, n.hash(header))
	require.NoError(t, err)
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx) })
	finality := &FinalityImport{metaControlPrior: prior, args: ArgsFinalityImport{Accounts: n.store, SelfShardID: core.MetachainShardId}}
	history, err := NewNativeRootCommittedHistoryForFinality(finality, &x54R47RootTime{header: ctx}, key)
	require.NoError(t, err)
	return history, RootNativeSelectedContext{Shard: core.MetachainShardId, Executing: n.hash(header), Predecessor: tipHash, Root: root}
}

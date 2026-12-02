package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	triestub "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Isolated native-state qualification, not a role grant or owner-policy
// admission. The CEB/role facts are explicit synthetic fixtures; the
// inventory actually reads every native account at its committed root.
func TestQualF4PreSealNativeInventory(t *testing.T) {
	token := []byte(sp238SToken)
	origin := sp232Holder(1, 0x61)
	other := sp232Holder(1, 0x62)
	m := &marshal.GogoProtoMarshalizer{}
	role := []byte(core.ESDTRoleLocalMint)
	for _, name := range []string{"match", "unlisted", "unlisted malformed", "transfer addresses", "leaf bound", "bytes bound", "code leaf", "dirty", "wrong hash"} {
		t.Run(name, func(t *testing.T) {
			ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
				b.tokenType = uint32(core.Fungible)
				b.supplyOrigin, b.supplyOriginShard = origin, 1
				b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(role): {origin}}, string(role))
			})
			n := sp238SShard(t, 1, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
			setup := n.withSetup()
			sp238Put(t, n.store, shardMemberKey(token), []byte{1})
			sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
			raw, err := m.Marshal(&esdt.ESDTRoles{Roles: [][]byte{role}})
			require.NoError(t, err)
			putRole := func(address, value []byte) {
				a, err := n.store.LoadAccount(address)
				require.NoError(t, err)
				require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(append([]byte(adminRolesKeyPrefix), token...), value))
				require.NoError(t, n.store.SaveAccount(a))
			}
			putRole(origin, raw)
			// Include an unrelated account without a role/data trie and,
			// separately, native code/account leaves.
			a, err := n.store.LoadAccount(other)
			require.NoError(t, err)
			if name == "code leaf" {
				a.(state.UserAccountHandler).SetCode([]byte("synthetic fixture code"))
			}
			require.NoError(t, n.store.SaveAccount(a))
			switch name {
			case "unlisted":
				putRole(other, raw)
			case "unlisted malformed":
				putRole(other, []byte{0xff})
			case "transfer addresses":
				sp238Put(t, n.store, append([]byte(adminTransferRoleKeyPrefix), token...), origin)
			}
			_, err = n.store.Commit()
			require.NoError(t, err)
			if name == "dirty" {
				putRole(other, raw)
			}
			// The earlier listed-only reader sees none of the unlisted
			// assignments or transfer-address state.
			require.NoError(t, setup.VerifyLocalSetupAdminFacts(token, 1, ceb.hash))
			leaves, size := uint64(32), uint64(1<<20)
			if name == "leaf bound" {
				leaves = 1
			}
			if name == "bytes bound" {
				size = 1
			}
			inventory, err := NewNativeSetupAdminInventory(setup, leaves, size)
			require.NoError(t, err)
			root, journal := qualSP224State(t, n.store)
			hash := ceb.hash
			if name == "wrong hash" {
				hash = bytes.Repeat([]byte{0x44}, len(hash))
			}
			err = inventory.Verify(token, 1, hash)
			if name == "match" || name == "code leaf" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrSetupAdminState)
			}
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	_, err := NewNativeSetupAdminInventory(nil, 1, 1)
	require.ErrorIs(t, err, ErrSetupAdminState)
}

// Native management record and canonical readiness fixture. This is not
// a new PA operation; the internal monotone marker remains pending selection
// of its admission and complete origin inventory.
func TestQualF4PreSealAdminMutationOwner(t *testing.T) {
	token := []byte(sp238SToken)
	origin := sp232Holder(1, 0x61)
	manager := ReservedManagerAddress()
	role := core.ESDTRoleLocalMint
	nativeRecord := vm.DRWATokenAdminRecord{Owner: manager, TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true}
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = origin, 1
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{role: {origin}}, role)
		b.expectedTokenAdminStateHash = sp238AdminHash(token, 1, manager, core.FungibleESDT, tokenAdminFlags(nativeRecord), b.tokenAdminRoleBindings, 3)
	})
	w := sp238SSetupMetaWithCEB(t, ceb)
	store, m, h := w.meta.store, &marshal.GogoProtoMarshalizer{}, w.meta.hasher
	sp238Put(t, store, []byte(reservedManagerKey), manager)
	writeRecord := func(canPause bool) {
		a, err := store.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		record, err := m.Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: manager, TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true, CanPause: canPause, SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: origin, Roles: [][]byte{[]byte(role)}}}})
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(token, record))
		require.NoError(t, store.SaveAccount(a))
	}
	writeRecord(false)
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, open.Initialize(token))
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, m)
	require.NoError(t, err)
	facts, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096, Shards: 3, Reader: reader, OpenEffects: open.OpenEffects})
	require.NoError(t, err)
	admin, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: m, Hasher: h, Domain: func() []byte { return []byte(sp238Domain) }, Funding: w.funding, Block: w.meta.block, Evidence: w.host, Limits: w.meta.limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	require.NoError(t, admin.SetOpenEffects(open))
	fence, err := newSetupAdminMutationFence(w.origin, admin, facts)
	require.NoError(t, err)
	_, err = newSetupAdminMutationFence(w.origin, admin, facts)
	require.Error(t, err)
	require.NoError(t, fence.rejectMutation(token))
	// Missing owner and oversized keys must refuse before a native write.
	var noFence *setupAdminMutationFence
	w.refused("missing owner close", func() error { return noFence.close(token) })
	w.refused("missing owner expected", func() error { _, err := noFence.expected(token); return err })
	w.refused("oversized token key", func() error { return fence.rejectMutation(bytes.Repeat([]byte("a"), 4097)) })
	w.refused("unknown token lifecycle", func() error { return fence.close([]byte("MISSING-abcdef")) })
	w.refused("wrong lifecycle identity", func() error { _, err := fence.expected([]byte("MISSING-abcdef")); return err })
	fault := &f4InventoryFaultStore{AccountsAdapter: store, accountFailureAt: 1}
	old := fence.origin.codec.state.accounts
	fence.origin.codec.state.accounts = fault
	w.refused("unavailable marker account", func() error { return fence.rejectMutation(token) })
	fence.origin.codec.state.accounts = old
	w.refused("empty is not readiness", func() error { return fence.close(token) })
	w.refused("no marker", func() error { return fence.verifyHeld(token, 1, ceb.hash) })
	calls := w.open(setupReadinessPhase)
	tr, err := w.origin.transition(token, setupReadinessPhase)
	require.NoError(t, err)
	_, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 41, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), calls[id]) })
		require.NoError(t, w.present(setupReadinessPhase, s, sp238SItemKey(convergenceAckPrefix, binding), [][]byte{s.evidence(t, sp238SItemKey(setupReadinessStatePrefix, binding))}))
		if id == 2 {
			// Full canonical bitmap but the last real callback is still
			// outstanding: an empty admin accumulator cannot close it.
			w.refused("terminal funding unavailable", func() error { return fence.close(token) })
		}
		_, result, err := w.origin.Outcome(sp237Callback(s.shard, s.outputs[0]))
		require.NoError(t, err)
		require.True(t, result.Applied)
	}
	require.NoError(t, w.origin.verifyPreSealReadiness(token))
	writeRecord(true)
	w.refused("wrong current management record", func() error { return fence.close(token) })
	writeRecord(false)
	record, err := reader.TokenAdminRecord(token)
	require.NoError(t, err)
	actual, err := facts.stateHash(token, 1, record, ceb.body.tokenAdminRoleBindings)
	require.NoError(t, err)
	require.Equal(t, ceb.body.expectedTokenAdminStateHash, actual)
	_, err = facts.verifyMetaSetupAdminState(token, 1, ceb.hash)
	require.NoError(t, err)
	_, err = fence.expected(token)
	require.NoError(t, err)
	// An independently missing current dependency cannot be replaced by
	// a still-present readiness record. Fault only that native read.
	gateCodec := w.gate.args.Dependencies.codec
	oldGateStore := gateCodec.state.accounts
	gateCodec.state.accounts = &f4InventoryFaultStore{AccountsAdapter: oldGateStore, accountFailureAt: 1}
	w.refused("current dependency unavailable", func() error { return fence.close(token) })
	gateCodec.state.accounts = oldGateStore
	// Native marshal errors propagate at the exact phase-binding and
	// terminal-effect derivation boundaries, not as permission.
	for _, field := range []string{ConvergenceFamilySetup, setupPhaseEffectTag} {
		fault := &f4BatchFaultMarshalizer{Marshalizer: w.origin.codec.marshaller, first: field}
		w.origin.codec.marshaller = fault
		w.refused("cannot encode "+field, func() error { return fence.close(token) })
		w.origin.codec.marshaller = fault.Marshalizer
		require.Positive(t, fault.failures)
	}
	// A read of the retained marker, and the subsequent system-account
	// reload for its journal write, are separate native failure points.
	// First measure the real independently successful evidence read.
	count := &f4InventoryFaultStore{AccountsAdapter: store}
	w.origin.codec.state.accounts = count
	_, err = fence.expected(token)
	require.NoError(t, err)
	w.origin.codec.state.accounts = store
	require.Positive(t, count.accountReads)
	for _, offset := range []int{1, 2} {
		fault := &f4InventoryFaultStore{AccountsAdapter: store, accountFailureAt: count.accountReads + offset}
		w.origin.codec.state.accounts = fault
		w.refused("marker storage unavailable", func() error { return fence.close(token) })
		w.origin.codec.state.accounts = store
		require.Equal(t, fault.accountFailureAt, fault.accountReads)
	}
	// An outstanding effect is not evidence of drained administration.
	id, commitment := h.Compute("pending synthetic effect"), h.Compute("commitment")
	require.NoError(t, open.Add(token, id, commitment))
	w.refused("admin effect still open", func() error { return fence.close(token) })
	require.NoError(t, open.Remove(token, id, commitment))
	// Only the actual owner's accumulator suffices, even if the facts
	// verifier has a stale independent observation of an empty set.
	readOpen := facts.args.OpenEffects
	facts.args.OpenEffects = func([]byte) (uint64, []byte, error) { return 0, bytes.Clone(common.EmptyTrieHash), nil }
	require.NoError(t, open.Add(token, id, commitment))
	w.refused("actual owner still has an uncompleted effect", func() error { return fence.close(token) })
	require.NoError(t, open.Remove(token, id, commitment))
	facts.args.OpenEffects = readOpen
	key, err := setupAdminFenceKey(fence.origin.codec, token)
	require.NoError(t, err)
	// Corrupt retained record is a negative native-state fixture, not a
	// grant or a valid fence. It must never be silently replaced.
	snapshot := store.JournalLen()
	sp238Put(t, store, key, []byte("incomplete marker"))
	w.refused("conflicting retained marker", func() error { return fence.close(token) })
	require.NoError(t, store.RevertToSnapshot(snapshot))
	hashBeforeBlock := bytes.Clone(w.meta.block.hash)
	w.meta.block.hash = nil
	w.refused("executing block unavailable", func() error { return fence.close(token) })
	w.meta.block.hash = hashBeforeBlock
	beforeRoot, beforeJournal := w.state()
	require.NoError(t, fence.close(token))
	require.NoError(t, fence.verifyHeld(token, 1, ceb.hash))
	require.NoError(t, store.RevertToSnapshot(beforeJournal))
	revertedRoot, revertedJournal := w.state()
	require.Equal(t, beforeRoot, revertedRoot)
	require.Equal(t, beforeJournal, revertedJournal)
	require.NoError(t, fence.rejectMutation(token))
	require.Error(t, fence.verifyHeld(token, 1, ceb.hash))
	require.NoError(t, fence.close(token))
	require.NoError(t, fence.verifyHeld(token, 1, ceb.hash))
	root, journal := w.state()
	require.NoError(t, fence.close(token))
	after, afterJ := w.state()
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJ)
	w.refused("wrong epoch", func() error { return fence.verifyHeld(token, 2, ceb.hash) })
	w.refused("wrong CEB", func() error { return fence.verifyHeld(token, 1, bytes.Repeat([]byte{0x44}, 32)) })
	w.refused("new admin effect", func() error {
		out := &vmcommon.VMOutput{}
		id, gas, e := admin.Open(out, AdminEffectRequest{TokenID: token}, 1000)
		require.Empty(t, id)
		require.Zero(t, gas)
		require.Empty(t, out.OutputAccounts)
		require.ErrorIs(t, e, ErrSetupAdminState)
		return e
	})
	writeRecord(true)
	w.refused("current record changed after fence", func() error { return fence.verifyHeld(token, 1, ceb.hash) })
	writeRecord(false)
	require.NoError(t, fence.verifyHeld(token, 1, ceb.hash))
	w.origin.RequirePreSealAdminPhase()
	// The concrete admin owner is not the entire mutation inventory: the
	// canonical preseal phase reader must still refuse absent full fence.
	require.Error(t, w.origin.VerifyShardAdminState(token, 1, ceb.hash, 0, ceb.body.expectedTokenAdminStateHash))
	// Existing interface fixture only: the independent native fenced
	// record must still be rechecked even if the external contract says yes.
	require.NoError(t, w.origin.SetPreSealAdminFence(&f1PreSealSource{}))
	require.NoError(t, w.origin.verifyPreSealFence(token, 1, ceb.hash))
	writeRecord(true)
	w.refused("native owner not current at phase admission", func() error {
		_, err := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, SetupPreSealAdminPhase, 1000)
		return err
	})
	w.refused("native owner not current on recheck", func() error {
		return w.origin.verifyPreSealFence(token, 1, ceb.hash)
	})
}

// The canonical evidence reader is tested with the already-existing Q9 B
// interface fixtures only, independently of the missing complete producer.
// A real phase presenter applies native trie witnesses and funding outcomes;
// the test does not admit a production fence or all-locus inventory.
func TestQualF4PreSealEvidenceReader(t *testing.T) {
	origin := sp232Holder(1, 0x61)
	role := core.ESDTRoleLocalMint
	m := &marshal.GogoProtoMarshalizer{}
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = origin, 1
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{role: {origin}}, role)
	})
	w := sp238SSetupMetaWithCEB(t, ceb)
	token, hash, expected := w.token(), w.ceb.hash, w.ceb.body.expectedTokenAdminStateHash
	w.refused("phase not required", func() error { return w.origin.verifyPreSealFence(token, 1, hash) })
	w.origin.RequirePreSealAdminPhase()
	fence := &f1PreSealSource{}
	require.NoError(t, w.origin.SetPreSealAdminFence(fence))
	source, check, err := w.origin.Phase(SetupPreSealAdminPhase)
	require.NoError(t, err)
	require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))
	// Rebuild all owners over the committed native state; the fixture
	// source is reattached explicitly, never inferred from retained ACKs.
	reopen := func() {
		w.meta.restart()
		w.build(sp238Gate(t, w.meta.store), w.meta.store)
		w.origin.RequirePreSealAdminPhase()
		require.NoError(t, w.origin.SetPreSealAdminFence(fence))
		src, verifier, err := w.origin.Phase(SetupPreSealAdminPhase)
		require.NoError(t, err)
		require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, src, verifier))
	}
	read := func() error { return w.origin.VerifyShardAdminState(token, 1, hash, 0, expected) }
	w.refused("missing phase", read)
	ready := w.open(setupReadinessPhase)
	tReady, err := w.origin.transition(token, setupReadinessPhase)
	require.NoError(t, err)
	_, readyBinding, err := w.records.encode(tReady)
	require.NoError(t, err)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 41, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), ready[id]) })
		require.NoError(t, w.present(setupReadinessPhase, s, sp238SItemKey(convergenceAckPrefix, readyBinding), [][]byte{s.evidence(t, sp238SItemKey(setupReadinessStatePrefix, readyBinding))}))
		_, result, err := w.origin.Outcome(sp237Callback(s.shard, s.outputs[0]))
		require.NoError(t, err)
		require.True(t, result.Applied)
	}
	admin := w.open(SetupPreSealAdminPhase)
	tr, err := w.origin.transition(token, SetupPreSealAdminPhase)
	require.NoError(t, err)
	_, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 42, func(s *sp238SSetupShard) {
			owner := s.setup(false)
			require.NoError(t, owner.SetPreSealAdminSource(&f1PreSealSource{}))
			s.deliver(owner.Function(), ready[id])
			// Explicit isolated role-facts fixture: only the native read
			// and evidence transport are under qualification here.
			sp238Put(t, s.node.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
			inventory, err := NewNativeSetupAdminInventory(owner, 32, 1<<20)
			require.NoError(t, err)
			require.NoError(t, owner.SetNativeAdminInventory(inventory))
			require.ErrorIs(t, owner.SetNativeAdminInventory(inventory), ErrSetupShard)
			if id == 1 {
				// The canonical phase's actual consumer refuses the missing
				// local roles, even with the isolated interface fixture.
				_, err = s.node.store.Commit()
				require.NoError(t, err)
				root, journal := qualSP224State(t, s.node.store)
				out, err := owner.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), admin[id], "missing role fixture"))
				require.ErrorIs(t, err, ErrSetupAdminState)
				require.Nil(t, out)
				after, afterJ := qualSP224State(t, s.node.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJ)
				a, err := s.node.store.LoadAccount(origin)
				require.NoError(t, err)
				raw, err := m.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(role)}})
				require.NoError(t, err)
				require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(append([]byte(adminRolesKeyPrefix), token...), raw))
				require.NoError(t, s.node.store.SaveAccount(a))
			}
			_, err = s.node.store.Commit()
			require.NoError(t, err)
			s.deliver(owner.Function(), admin[id])
		})
		require.NoError(t, w.present(SetupPreSealAdminPhase, s, sp238SItemKey(convergenceAckPrefix, binding), [][]byte{s.evidence(t, sp238SItemKey(setupPreSealAdminPrefix, binding))}))
		w.refused("not all canonical items and funding terminal", read)
		_, result, err := w.origin.Outcome(sp237Callback(s.shard, s.outputs[1]))
		require.NoError(t, err)
		require.True(t, result.Applied)
		if id == 1 {
			reopen()
			w.refused("lagging third shard remains absent after reopen", read)
		}
	}
	// Canonical ACK and terminal funding remain readable after reconstruction.
	reopen()
	for id := uint32(0); id < 3; id++ {
		require.NoError(t, w.origin.VerifyShardAdminState(token, 1, hash, id, expected))
	}
	w.refused("wrong epoch", func() error { return w.origin.VerifyShardAdminState(token, 2, hash, 0, expected) })
	w.refused("wrong current hash", func() error {
		return w.origin.VerifyShardAdminState(token, 1, bytes.Repeat([]byte{7}, 32), 0, expected)
	})
	w.refused("wrong expected hash", func() error { return w.origin.VerifyShardAdminState(token, 1, hash, 0, bytes.Repeat([]byte{9}, 32)) })
	w.refused("unknown shard", func() error { return w.origin.VerifyShardAdminState(token, 1, hash, 3, expected) })
	gateCodec := w.gate.args.Dependencies.codec
	oldGateStore := gateCodec.state.accounts
	gateCodec.state.accounts = &f4InventoryFaultStore{AccountsAdapter: oldGateStore, accountFailureAt: 1}
	w.refused("current dependency unavailable", read)
	gateCodec.state.accounts = oldGateStore
	for _, field := range []string{ConvergenceFamilySetup, setupPhaseEffectTag} {
		fault := &f4BatchFaultMarshalizer{Marshalizer: w.origin.codec.marshaller, first: field}
		w.origin.codec.marshaller = fault
		w.refused("cannot encode "+field, read)
		w.origin.codec.marshaller = fault.Marshalizer
		require.Positive(t, fault.failures)
	}
	require.NoError(t, read())
	fence.err = ErrSetupAdminState
	w.refused("fence no longer held", read)
}

// Read-fault adapter delegates all native state except the selected failing
// read. It cannot fabricate a positive root, assignment or acknowledgement.
type f4InventoryFaultStore struct {
	state.AccountsAdapter
	accountFailureAt, rootFailureAt int
	accountReads, rootReads         int
	trieOverride                    common.Trie
	overrideTrie                    bool
}

var f4InventoryUnavailable = errors.New("synthetic unavailable native read")

func (f *f4InventoryFaultStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	f.accountReads++
	if f.accountReads == f.accountFailureAt {
		return nil, f4InventoryUnavailable
	}
	return f.AccountsAdapter.GetExistingAccount(address)
}

func (f *f4InventoryFaultStore) RootHash() ([]byte, error) {
	f.rootReads++
	if f.rootReads == f.rootFailureAt {
		return nil, f4InventoryUnavailable
	}
	return f.AccountsAdapter.RootHash()
}

func (f *f4InventoryFaultStore) GetTrie(root []byte) (common.Trie, error) {
	if f.overrideTrie {
		return f.trieOverride, nil
	}
	return f.AccountsAdapter.GetTrie(root)
}

func TestQualF4PreSealInventoryReadFailures(t *testing.T) {
	token := []byte(sp238SToken)
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = sp232Holder(1, 0x61), 1
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{core.ESDTRoleLocalMint: {b.supplyOrigin}}, core.ESDTRoleLocalMint)
	})
	n := sp238SShard(t, 0, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("ready"))))
	setup := n.withSetup()
	sp238Put(t, n.store, shardMemberKey(token), []byte{1})
	sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
	root, err := n.store.Commit()
	require.NoError(t, err)
	inventory, err := NewNativeSetupAdminInventory(setup, 32, 1<<20)
	require.NoError(t, err)
	require.NoError(t, inventory.Verify(token, 1, ceb.hash))
	var missing *NativeSetupAdminInventory
	require.ErrorIs(t, missing.Verify(token, 1, ceb.hash), ErrSetupAdminState)
	for _, c := range []struct {
		name  string
		fault f4InventoryFaultStore
	}{
		{name: "root unavailable", fault: f4InventoryFaultStore{rootFailureAt: 1}},
		{name: "second system read unavailable", fault: f4InventoryFaultStore{accountFailureAt: 2}},
		{name: "snapshot unavailable", fault: f4InventoryFaultStore{overrideTrie: true}},
		{name: "snapshot different root", fault: f4InventoryFaultStore{overrideTrie: true, trieOverride: &triestub.TrieStub{RootCalled: func() ([]byte, error) { return bytes.Repeat([]byte{0x76}, len(root)), nil }}}},
		{name: "iteration start unavailable", fault: f4InventoryFaultStore{overrideTrie: true, trieOverride: &triestub.TrieStub{
			RootCalled: func() ([]byte, error) { return bytes.Clone(root), nil },
			GetAllLeavesOnChannelCalled: func(*common.TrieIteratorChannels, context.Context, []byte, common.KeyBuilder, common.TrieLeafParser) error {
				return f4InventoryUnavailable
			},
		}}},
		{name: "final root unavailable", fault: f4InventoryFaultStore{rootFailureAt: 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			initial, journal := qualSP224State(t, n.store)
			c.fault.AccountsAdapter = n.store
			old := setup.args.Accounts
			oldCodec := setup.codec.state.accounts
			setup.args.Accounts = &c.fault
			setup.codec.state.accounts = &c.fault
			err := inventory.Verify(token, 1, ceb.hash)
			setup.args.Accounts = old
			setup.codec.state.accounts = oldCodec
			require.ErrorIs(t, err, ErrSetupAdminState)
			after, afterJ := qualSP224State(t, n.store)
			require.Equal(t, initial, after)
			require.Equal(t, journal, afterJ)
		})
	}
	// Isolated native leaf-decoder refusals: malformed leaf, missing
	// account, duplicated listed holder and an empty listed account.
	m := &marshal.GogoProtoMarshalizer{}
	other := sp232Holder(0, 0x67)
	raw, err := m.Marshal(&accounts.UserAccountData{Address: other})
	require.NoError(t, err)
	before, journal := qualSP224State(t, n.store)
	require.ErrorIs(t, inventory.verifyLeaf(other, []byte{0xff}, token, nil, nil), ErrSetupAdminState)
	require.ErrorIs(t, inventory.verifyLeaf(other, raw, token, nil, nil), ErrSetupAdminState)
	after, afterJ := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJ)
	a, err := n.store.LoadAccount(other)
	require.NoError(t, err)
	require.NoError(t, n.store.SaveAccount(a))
	_, err = n.store.Commit()
	require.NoError(t, err)
	raw, err = m.Marshal(&accounts.UserAccountData{Address: other, RootHash: a.(state.UserAccountHandler).GetRootHash()})
	require.NoError(t, err)
	listed := map[string]struct{}{string(other): {}}
	before, journal = qualSP224State(t, n.store)
	require.ErrorIs(t, inventory.verifyLeaf(other, raw, token, listed, map[string]struct{}{string(other): {}}), ErrSetupAdminState)
	require.ErrorIs(t, inventory.verifyLeaf(other, raw, token, listed, map[string]struct{}{}), ErrSetupAdminState)
	after, afterJ = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJ)
}

// Fault only the specified native Batch encoding. All other input and
// decoding behavior stays that of the actual installed marshalizer.
type f4BatchFaultMarshalizer struct {
	marshal.Marshalizer
	first    string
	failures int
}

func (f *f4BatchFaultMarshalizer) Marshal(obj interface{}) ([]byte, error) {
	b, ok := obj.(*batch.Batch)
	if ok && len(b.Data) > 0 && string(b.Data[0]) == f.first {
		f.failures++
		return nil, f4InventoryUnavailable
	}
	return f.Marshalizer.Marshal(obj)
}

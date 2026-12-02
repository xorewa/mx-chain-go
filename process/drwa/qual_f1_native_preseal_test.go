package drwa

import (
	"bytes"
	"encoding/binary"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Real native account values and canonical shard witnesses. The preceding
// registration/activation and CEB installation remain the SP2-38 fixture,
// not a claim that every OPEN origin has a native provider.
func TestQualF1NativePreSealAdminProviders(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	holder := sp232Holder(1, 7)
	manager := ReservedManagerAddress()
	role := []byte(core.ESDTRoleLocalMint)
	roles := [][]byte{role}
	bindings := sp238AdminBindings(map[string][][]byte{string(role): {holder}}, string(role))
	flags := tokenAdminFlags(vm.DRWATokenAdminRecord{CanAddSpecialRoles: true})
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = holder, 1
		b.tokenAdminRoleBindings = bindings
		b.expectedTokenAdminStateHash = sp238AdminHash(b.token, b.epoch, manager, core.FungibleESDT, flags, bindings, 3)
	})
	w := sp238SSetupMetaWithCEB(t, ceb)
	token, expected := w.token(), ceb.body.expectedTokenAdminStateHash
	putAccount := func(store state.AccountsAdapter, address, key, value []byte) {
		a, e := store.LoadAccount(address)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, store.SaveAccount(a))
	}
	raw, err := m.Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: manager, TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true, SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: holder, Roles: roles}}})
	require.NoError(t, err)
	putAccount(w.meta.store, core.ESDTSCAddress, token, raw)
	sp238Put(t, w.meta.store, []byte(reservedManagerKey), manager)
	effects := sp238SEffects2(t, w.meta.store)
	require.NoError(t, effects.Initialize(token))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	bind := func() (*SetupAdminState, *SetupNativePreSealFence, *OpenEffects) {
		w.origin.RequirePreSealAdminPhase()
		open := sp238SEffects2(t, w.meta.store)
		reader, e := systemSmartContracts.NewDRWABurnRoleReader(w.meta.store, m)
		require.NoError(t, e)
		admin, e := NewSetupAdminState(ArgsSetupAdminState{Accounts: w.meta.store, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096, Shards: 3, Reader: reader, OpenEffects: open.Read})
		require.NoError(t, e)
		_, e = NewSetupNativePreSealFence(nil, admin, open)
		require.Error(t, e)
		fence, e := NewSetupNativePreSealFence(w.origin, admin, open)
		require.NoError(t, e)
		_, e = NewSetupNativePreSealFence(w.origin, admin, open)
		require.Error(t, e)
		_, e = NewSetupNativePreSealFence(w.origin, admin, sp238SEffects2(t, w.meta.store))
		require.Error(t, e)
		require.False(t, fence.IsInterfaceNil())
		require.True(t, (*SetupNativePreSealFence)(nil).IsInterfaceNil())
		require.Error(t, (*SetupNativePreSealFence)(nil).VerifyPreSealAdminFence(token, 1, ceb.hash))
		source, check, e := w.origin.Phase(SetupPreSealAdminPhase)
		require.NoError(t, e)
		require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))
		return admin, fence, open
	}
	admin, fence, effects := bind()
	id, commitment := sp226Hash([]byte("effect")), sp226Hash([]byte("native effect commitment"))
	require.NoError(t, fence.VerifyPreSealAdminFence(token, 1, ceb.hash))
	require.NoError(t, effects.Add(token, id, commitment))
	w.refused("outstanding effect", func() error { return fence.VerifyPreSealAdminFence(token, 1, ceb.hash) })
	require.NoError(t, effects.Remove(token, id, commitment))
	w.refused("phase absent", func() error { return admin.VerifySetupAdminState(token, 1, ceb.hash) })
	readyCalls := w.open(setupReadinessPhase)
	ready := sp238SReady(t, ceb)
	for shard := uint32(0); shard < 3; shard++ {
		s := w.shard(shard, 42, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), readyCalls[shard]) })
		require.NoError(t, w.present(setupReadinessPhase, s, sp238SItemKey(convergenceAckPrefix, ready), [][]byte{s.evidence(t, sp238SItemKey(setupReadinessStatePrefix, ready))}))
		_, result, e := w.origin.Outcome(sp237Callback(shard, s.outputs[0]))
		require.NoError(t, e)
		require.True(t, result.Applied)
	}
	calls := w.open(SetupPreSealAdminPhase)
	w.refused("new origin behind durable fence", func() error { return effects.Add(token, id, commitment) })
	f1ReadFaults(t, w.meta.store, func() error { _, e := w.origin.preSealLocked(token); return e })
	native := w.origin.codec.marshaller
	mf := &sp237Marshaller{Marshalizer: native}
	w.origin.codec.marshaller = mf
	for at := 1; ; at++ {
		require.Less(t, at, 300)
		mf.at, mf.calls, mf.hit = at, 0, false
		locked, e := w.origin.preSealLocked(token)
		if !mf.hit {
			require.NoError(t, e)
			require.True(t, locked)
			break
		}
		require.Error(t, e)
	}
	w.origin.codec.marshaller = native
	tr, e := w.origin.transition(token, SetupPreSealAdminPhase)
	require.NoError(t, e)
	_, binding, e := w.records.encode(tr)
	require.NoError(t, e)
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(setupPreSealAdminPrefix, binding)
	roleKey := append([]byte(adminRolesKeyPrefix), token...)
	for shard := uint32(0); shard < 3; shard++ {
		s := w.shard(shard, 43, func(s *sp238SSetupShard) {
			store := s.node.store
			owner := s.setup(false)
			index, e := NewSetupRoleInventory(ArgsOpenEffects{Accounts: store, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096})
			require.NoError(t, e)
			source, e := NewSetupNativePreSealAdminSource(owner, index)
			require.NoError(t, e)
			_, e = NewSetupNativePreSealAdminSource(nil, index)
			require.Error(t, e)
			require.True(t, (*SetupNativePreSealAdminSource)(nil).IsInterfaceNil())
			require.False(t, source.IsInterfaceNil())
			require.NoError(t, owner.SetPreSealAdminSource(source))
			sp238Put(t, store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
			check := func() error { return source.VerifyCompletePreSealAdminState(token, 1, ceb.hash, shard, expected) }
			require.Error(t, check(), "missing explicit index")
			empty, e := index.initialValue(token, nil)
			require.NoError(t, e)
			_, e = index.initialValue(token, empty)
			require.Error(t, e)
			sp238Put(t, store, setupRoleHistoryKey(token), empty)
			removed := sp232Holder(shard, 8)
			putAccount(store, removed, []byte("retain account"), []byte{1})
			require.NoError(t, index.touch(token, removed))
			require.NoError(t, index.touch(token, removed))
			require.Error(t, index.touch(token, []byte{1}))
			_, e = NewSetupRoleInventory(ArgsOpenEffects{})
			require.Error(t, e)
			for _, bad := range [][]byte{nil, qualRecordFrame(token, []byte("short")), qualRecordFrame(token, append(bytes.Clone(removed), removed...)), qualRecordFrame([]byte("other"), removed)} {
				snapshot := store.JournalLen()
				sp238Put(t, store, setupRoleHistoryKey(token), bad)
				require.Error(t, check())
				require.NoError(t, store.RevertToSnapshot(snapshot))
			}
			// Encode and size refusal precede any history mutation.
			oldMax := index.codec.maxBytes
			index.codec.maxBytes = len(qualRecordFrame(token, removed))
			require.Error(t, index.touch(token, sp232Holder(shard, 9)))
			index.codec.maxBytes = oldMax
			// A failed history write is part of the role mutation journal,
			// not an independent observation.
			faults := &sp222FaultStore{qualNativeStore: store}
			nativeAccounts := index.codec.state.accounts
			index.codec.state.accounts = faults
			for _, kind := range []string{"write", "save"} {
				snap := store.JournalLen()
				faults.kind, faults.at, faults.count = kind, 1, 0
				require.Error(t, index.touch(token, sp232Holder(shard, 9)))
				faults.kind = ""
				require.NoError(t, store.RevertToSnapshot(snap))
			}
			index.codec.state.accounts = nativeAccounts

			if shard == 1 {
				raw, e := m.Marshal(&esdt.ESDTRoles{Roles: roles})
				require.NoError(t, e)
				putAccount(store, holder, roleKey, raw)
				require.Error(t, check(), "missing listed holder in index")
				require.NoError(t, index.touch(token, holder))
			}
			require.NoError(t, check())
			putAccount(store, removed, roleKey, []byte{0xff})
			require.Error(t, check())
			raw, e := m.Marshal(&esdt.ESDTRoles{Roles: roles})
			require.NoError(t, e)
			putAccount(store, removed, roleKey, raw)
			require.Error(t, check(), "unlisted holder still has role")
			putAccount(store, removed, roleKey, nil)
			require.NoError(t, check())
			sp238Put(t, store, append([]byte(adminTransferRoleKeyPrefix), token...), []byte{1})
			require.Error(t, check())
			sp238Put(t, store, append([]byte(adminTransferRoleKeyPrefix), token...), nil)
			require.Error(t, source.VerifyCompletePreSealAdminState(token, 1, ceb.hash, (shard+1)%3, expected))
			require.Error(t, source.VerifyCompletePreSealAdminState(token, 1, ceb.hash, shard, []byte("different")))
			require.Error(t, (*SetupNativePreSealAdminSource)(nil).VerifyCompletePreSealAdminState(token, 1, ceb.hash, shard, expected))
			f1ReadFaults(t, store, check)
			s.deliver(owner.Function(), readyCalls[shard])
			seal := s.sealOwner(owner)
			effect := AdminEffect{TokenID: token, Binding: "CURRENT_CEB", Epoch: 1}
			require.NoError(t, seal.VerifyAdminEffect(effect))
			sealBinding := sp238SBinding(ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", ceb.commitment(t))
			_, _, e = owner.SealStateItem(token, 1, sealBinding)
			require.Error(t, e, "seal without local B closure")
			s.deliver(owner.Function(), calls[shard])
			_, _, e = owner.SealStateItem(token, 1, sealBinding)
			require.NoError(t, e)
			require.Error(t, seal.VerifyAdminEffect(effect))
			require.NoError(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			require.NoError(t, owner.closeAdminWindow(token, 1, ceb.hash, true))
			require.Error(t, owner.closeAdminWindow(token, 2, ceb.hash, true))
		})
		w.refused("missing canonical shard evidence", func() error { return admin.VerifySetupAdminState(token, 1, ceb.hash) })
		require.NoError(t, w.present(SetupPreSealAdminPhase, s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		w.refused("missing terminal callback", func() error { return admin.VerifySetupAdminState(token, 1, ceb.hash) })
		_, result, e := w.origin.Outcome(sp237Callback(shard, s.outputs[1]))
		require.NoError(t, e)
		require.True(t, result.Applied)
	}
	require.NoError(t, admin.VerifySetupAdminState(token, 1, ceb.hash))
	require.Error(t, w.origin.VerifyShardAdminState(token, 1, ceb.hash, 3, expected))
	require.Error(t, w.origin.VerifyShardAdminState(token, 1, ceb.hash, 0, bytes.Repeat([]byte{1}, 32)))
	require.Error(t, (*SetupOrigin)(nil).VerifyShardAdminState(token, 1, ceb.hash, 0, expected))
	f1ReadFaults(t, w.meta.store, func() error { return admin.VerifySetupAdminState(token, 1, ceb.hash) })
	_, e = w.meta.store.Commit()
	require.NoError(t, e)
	w.build(sp238Gate(t, w.meta.store), w.meta.store)
	admin, _, effects = bind()
	require.NoError(t, admin.VerifySetupAdminState(token, 1, ceb.hash))
	w.refused("restart preserves origin closure", func() error { return effects.Add(token, id, commitment) })
	// OPEN phase still needs every independently owned native inventory.
	w.refused("missing other owners", func() error { _, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "OPEN", 1000); return e })
}

// The index is maintained by actual authenticated registry and admin result
// processors, not inferred from the currently listed roles.
func TestQualF1NativeRoleHistoryWriters(t *testing.T) {
	w := sp232New(t)
	shard := sp232ShardNew(t, 1, true)
	w.shards[1] = shard
	index := shard.registry.roleInventory
	require.Error(t, BindNativePreSealRoleInventory(nil, shard.registry, shard.function))
	token := []byte(sp232Token)
	_, holders, e := index.read(token)
	require.NoError(t, e)
	require.Empty(t, holders)
	request := w.grant(1, core.ESDTRoleLocalMint)
	request.Epoch = 1
	effect, calls := w.open(request)
	_, e = shard.deliver(calls[0])
	require.NoError(t, e)
	_, holders, e = index.read(token)
	require.NoError(t, e)
	require.Equal(t, [][]byte{shard.holder}, holders)
	_, e = shard.deliver(calls[0])
	require.NoError(t, e)
	_, holders, e = index.read(token)
	require.NoError(t, e)
	require.Equal(t, [][]byte{shard.holder}, holders)
	shard.settle()
	_, e = w.acknowledge(shard, effect, 0)
	require.NoError(t, e)
	revoke := request
	revoke.Origin = w.hash("native role removal")
	revoke.Payload = sp232Payload(core.BuiltInFunctionUnSetESDTRole, token, []byte(core.ESDTRoleLocalMint))
	revoke.Legs[0].Predecessor, revoke.Legs[0].Result = revoke.Legs[0].Result, revoke.Legs[0].Predecessor
	effect, calls = w.open(revoke)
	_, e = shard.deliver(calls[0])
	require.NoError(t, e)
	require.Empty(t, shard.roles())
	_, holders, e = index.read(token)
	require.NoError(t, e)
	require.Equal(t, [][]byte{shard.holder}, holders, "removal retains the origin holder")
	shard.settle()
	_, e = w.acknowledge(shard, effect, 0)
	require.NoError(t, e)
	// A bad or missing retained index refuses a role mutation, not an
	// opportunity to synthesize an empty history.
	sp238Put(t, shard.store, setupRoleHistoryKey(token), nil)
	request = w.grant(1, core.ESDTRoleLocalBurn)
	request.Epoch = 1
	_, calls = w.open(request)
	root, journal := qualSP224State(t, shard.store)
	_, e = shard.deliver(calls[0])
	require.Error(t, e)
	after, afterJournal := qualSP224State(t, shard.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Binding is all-or-nothing and cannot backfill an already classified
// member. First admission of a new member retains explicit history and
// refuses each missing/corrupt predecessor or native write fault.
func TestQualF1NativeRoleBindingAndInceptionRefusals(t *testing.T) {
	shard := sp232ShardNew(t, 1)
	store := shard.store
	m := &marshal.GogoProtoMarshalizer{}
	h := shard.f.reader.accounts.args.Hasher
	setup, e := NewSetupShard(ArgsSetupShard{Accounts: store, Marshaller: m, Hasher: h, Coordinator: sp238SCoordinator(t, 1), RecordBytes: 4096, AmountBytes: 32, Dependencies: sp238Gate(t, store), Effects: sp238SEffects2(t, store)})
	require.NoError(t, e)
	source := &f1PreSealSource{}
	require.NoError(t, setup.SetPreSealAdminSource(source))
	require.Error(t, BindNativePreSealRoleInventory(setup, shard.registry, shard.function))
	require.Nil(t, shard.registry.roleInventory)
	require.Nil(t, shard.function.roleInventory)
	// Rebuild a fresh setup owner over the same store.
	setup, e = NewSetupShard(setup.args)
	require.NoError(t, e)
	require.NoError(t, BindNativePreSealRoleInventory(setup, shard.registry, shard.function))
	require.Same(t, shard.registry.roleInventory, shard.function.roleInventory)
	require.Error(t, BindNativePreSealRoleInventory(setup, shard.registry, shard.function))
	index := shard.registry.roleInventory
	_, _, e = index.read([]byte(sp232Token))
	require.Error(t, e, "no backfill")
	delta := func(token []byte, ordinal uint64) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall, Arguments: [][]byte{token, binary.BigEndian.AppendUint64(nil, ordinal), make([]byte, 8)}}, RecipientAddr: registryDeltaSystemAddress(1), Function: RegistryDeltaFunctionName}
	}
	// A replay is not an inception. The absent old history stays unknown.
	_, e = shard.call(delta([]byte(sp232Token), 0))
	require.NoError(t, e)
	_, _, e = index.read([]byte(sp232Token))
	require.Error(t, e)
	token := []byte("FRESH-abcdef")
	snapshot := store.JournalLen()
	sp238Put(t, store, setupRoleHistoryKey(token), []byte("unexpected prior"))
	before, journal := qualSP224State(t, store)
	_, e = shard.call(delta(token, 1))
	require.ErrorIs(t, e, ErrSetupAdminState)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.NoError(t, store.RevertToSnapshot(snapshot))
	counter := &sp222FaultStore{qualNativeStore: store}
	shard.registry.accounts = counter
	for _, kind := range []string{"read", "write"} {
		for at := 1; ; at++ {
			require.Less(t, at, 10)
			root, journal := qualSP224State(t, store)
			counter.kind, counter.at, counter.count = kind, at, 0
			_, err := shard.call(delta(token, 1))
			hit := counter.count >= at
			counter.kind = ""
			if !hit {
				require.NoError(t, err)
				require.NoError(t, store.RevertToSnapshot(journal))
				break
			}
			require.Error(t, err)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
	}
	shard.registry.accounts = store
	require.NoError(t, shard.registry.BeginExecution())
	_, e = shard.call(delta(token, 1))
	require.NoError(t, e)
	_, holders, e := index.read(token)
	require.NoError(t, e)
	require.Empty(t, holders)
}

// The SP2-36 native same-shard creator replacement has two role loci. The
// epoch-one role writer must index both, in the actual transfer journal.
func TestQualF1NativeRoleHistoryCreatorTransfer(t *testing.T) {
	w := sp236New(t, core.SemiFungible)
	index, e := NewSetupRoleInventory(ArgsOpenEffects{Accounts: w.db, Marshaller: w.args.Marshalizer, Hasher: w.meta.meta.hasher, RecordBytes: 4096})
	require.NoError(t, e)
	require.NoError(t, w.function.SetSetupRoleInventory(index))
	w.binding.held[sp232Context("CURRENT_CEB", 1, nil, nil, nil)] = struct{}{}
	old := bytes.Clone(w.origin)
	request := w.handover(old, w.successor, "epoch-one creator replacement")
	request.Epoch = 1
	_, calls := w.meta.open(request)
	w.refusedLeg("missing role history", calls[0])
	empty, e := index.initialValue(w.token, nil)
	require.NoError(t, e)
	sp238Put(t, w.db, setupRoleHistoryKey(w.token), empty)
	require.NoError(t, index.touch(w.token, old))
	_, e = w.deliver(calls[0])
	require.NoError(t, e)
	_, holders, e := index.read(w.token)
	require.NoError(t, e)
	require.ElementsMatch(t, [][]byte{old, w.successor}, holders)
	require.Equal(t, []string{core.ESDTRoleNFTCreate}, w.rolesOf(w.successor))
}

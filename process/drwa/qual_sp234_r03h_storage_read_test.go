package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-34 R03.H: the DRWA consumers of this row that read native storage deny
// when a required read fails. Each case runs the real consumer over the real
// native store seen through sp234R03HReads, which records every native read
// (account load, item read) and fails exactly the selected one. An intact pass
// over the same view locates the consumer's own reads and is the control.

var errSP234R03H = errors.New("selected SP2-34 R03.H storage read fault")

type sp234R03HRead struct {
	load          bool
	address, item []byte
}

// sp234R03HReads is a view of a native account store that records every
// native read and fails the at-th one (zero: none) with errSP234R03H.
type sp234R03HReads struct {
	state.AccountsAdapter
	at    int
	reads []sp234R03HRead
}

func (s *sp234R03HReads) reset(at int) { s.at, s.reads = at, nil }

func (s *sp234R03HReads) read(load bool, address, item []byte) bool {
	s.reads = append(s.reads, sp234R03HRead{load: load, address: bytes.Clone(address), item: bytes.Clone(item)})
	return len(s.reads) == s.at
}

// itemRead is the 1-based position of the first read of item under address.
func (s *sp234R03HReads) itemRead(t *testing.T, address, item []byte) int {
	t.Helper()
	for i, r := range s.reads {
		if !r.load && bytes.Equal(r.address, address) && bytes.Equal(r.item, item) {
			return i + 1
		}
	}
	require.Fail(t, "no such item read", "%x/%x", address, item)
	return 0
}

// loadBefore is the 1-based position of the last load of address before the
// read at position.
func (s *sp234R03HReads) loadBefore(t *testing.T, address []byte, position int) int {
	t.Helper()
	for i := position - 2; i >= 0; i-- {
		if s.reads[i].load && bytes.Equal(s.reads[i].address, address) {
			return i + 1
		}
	}
	require.Fail(t, "no load before the read", "%x", address)
	return 0
}

type sp234R03HAccount struct {
	sp232Account
	reads *sp234R03HReads
}

type sp234R03HData struct {
	vmcommon.AccountDataHandler
	account *sp234R03HAccount
}

func (a *sp234R03HAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if a.reads.read(false, a.AddressBytes(), key) {
		return nil, 0, errSP234R03H
	}
	return a.sp232Account.RetrieveValue(key)
}

func (a *sp234R03HAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp234R03HData{AccountDataHandler: a.sp232Account.AccountDataHandler(), account: a}
}

func (d *sp234R03HData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if d.account.reads.read(false, d.account.AddressBytes(), key) {
		return nil, 0, errSP234R03H
	}
	return d.AccountDataHandler.RetrieveValue(key)
}

func (s *sp234R03HReads) wrap(address []byte, load func([]byte) (vmcommon.AccountHandler, error)) (vmcommon.AccountHandler, error) {
	if s.read(true, address, nil) {
		return nil, errSP234R03H
	}
	account, err := load(address)
	if err != nil {
		return nil, err
	}
	if native, ok := account.(sp232Account); ok {
		return &sp234R03HAccount{sp232Account: native, reads: s}, nil
	}
	return account, nil
}

func (s *sp234R03HReads) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(address, s.AccountsAdapter.GetExistingAccount)
}

func (s *sp234R03HReads) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(address, s.AccountsAdapter.LoadAccount)
}

func (s *sp234R03HReads) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp234R03HAccount); ok {
		account = wrapped.sp232Account
	}
	return s.AccountsAdapter.SaveAccount(account)
}

// Registration consumer: the registration's native materialization evidence
// (VerifyRegistrationMaterialization, data predicate and the E10 Verify it
// runs), composed as the classified factory composes it: the native ESDT record
// reader as Roles and Families, and the retained admin history bound
// (SetOpenEffects), so the conditional history reads run too. An intact pass
// enumerates every native read of the whole consumer; each one is then failed
// alone. Every failure denies with the injected fault in the chain, refuses at
// that read, and leaves the metachain root and journal byte-identical. Reads of
// the data predicate also carry ErrInvalidTypeMaterialization.
func TestQualSP234R03HRegistrationMaterializationDeniesWhenARequiredReadFails(t *testing.T) {
	w := sp233New(t, true)
	token, family := []byte(sp232Token), []byte(core.FungibleESDT)
	m := &marshal.GogoProtoMarshalizer{}
	record, err := m.Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: ReservedManagerAddress(), TokenType: bytes.Clone(family),
		TokenName: []byte("RegulatedToken"), TickerName: []byte("REGUL"), CanAddSpecialRoles: true})
	require.NoError(t, err)
	esdt, err := w.meta.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.NoError(t, esdt.(state.UserAccountHandler).SaveKeyValue(token, record))
	require.NoError(t, w.meta.store.SaveAccount(esdt))
	qualRecordPut(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())

	// install binds the history and the native reader over the world's
	// current store view and returns the readiness owner.
	install := func() *BurnForAllReadiness {
		t.Helper()
		open, installErr := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096})
		require.NoError(t, installErr)
		require.NoError(t, w.effects.SetOpenEffects(open))
		reader, installErr := systemSmartContracts.NewDRWABurnRoleReader(w.accounts, m)
		require.NoError(t, installErr)
		args := w.args()
		args.Roles, args.Families = reader, reader
		readiness, installErr := NewBurnForAllReadiness(args)
		require.NoError(t, installErr)
		return readiness
	}
	w.readiness = install()
	require.NoError(t, w.effects.open.Initialize(token))
	typeLegs, unsetLegs := w.open(string(family))
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, typeLegs[shard])
		w.apply(shard, unsetLegs[shard])
		w.acknowledge(shard)
	}
	_, err = w.meta.store.Commit()
	require.NoError(t, err)

	// The same owners rebuilt over the read view of the committed store.
	reads := &sp234R03HReads{AccountsAdapter: w.meta.store}
	w.accounts = reads
	w.sp232World.build()
	readiness := install()
	require.NotNil(t, w.effects.open, "the history reads are part of the consumer")

	// Control: every read intact; the evidence holds. The pass enumerates the
	// consumer's reads.
	root, journal := w.metaRoot(), w.meta.store.JournalLen()
	reads.reset(0)
	require.NoError(t, readiness.VerifyRegistrationMaterialization(token, family))
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, journal, w.meta.store.JournalLen())
	trace := append([]sp234R03HRead(nil), reads.reads...)
	total := len(trace)
	readinessItem := reads.itemRead(t, core.SystemAccountAddress, readiness.key(token))
	managerItem := reads.itemRead(t, core.SystemAccountAddress, []byte(reservedManagerKey))
	recordItem := reads.itemRead(t, core.ESDTSCAddress, token)
	require.Less(t, readinessItem, managerItem)
	require.Less(t, managerItem, recordItem)
	require.Greater(t, total, recordItem, "the E10 Verify reads follow the data predicate")
	for i, r := range trace {
		t.Logf("R03H_READ %d load=%t address=%x item=%x", i+1, r.load, r.address, r.item)
	}

	for at := 1; at <= total; at++ {
		reads.reset(at)
		var err error
		require.NotPanics(t, func() { err = readiness.VerifyRegistrationMaterialization(token, family) }, "read %d", at)
		require.ErrorIs(t, err, errSP234R03H, "read %d", at)
		if at <= recordItem {
			require.ErrorIs(t, err, ErrInvalidTypeMaterialization, "read %d", at)
		}
		require.Len(t, reads.reads, at, "read %d: refused at the failed read", at)
		require.Equal(t, root, w.metaRoot(), "read %d", at)
		require.Equal(t, journal, w.meta.store.JournalLen(), "read %d", at)
		t.Logf("R03H_REFUSAL %d %q", at, err.Error())
	}
	// The same view intact again: the refusals left nothing behind.
	reads.reset(0)
	require.NoError(t, readiness.VerifyRegistrationMaterialization(token, family))
	require.Len(t, reads.reads, total)
}

// sp234R03HFunction is the shard's admin-effect destination over the given
// view of the shard's native store, with everything else the shard's own.
func sp234R03HFunction(t *testing.T, shard *sp232Shard, accounts state.AccountsAdapter) *AdminEffectFunction {
	t.Helper()
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard.id)
	require.NoError(t, err)
	function, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: shard.f.reader.accounts.args.Hasher, Classifier: shard.registry, BuiltIns: shard.builtIns, Shard: shard.id,
		ShardOf: coordinator.ComputeId, Domain: func() []byte { return shard.domain }, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, function.SetBindingSource(shard.binding))
	return function
}

// Type/materialization consumer: the type guard of a dependent protected leg
// (typeMaterialized) reads the shard's global item of the token. A failed
// load of the system account or a failed read of the item denies the leg with
// ErrInvalidAdminEffect carrying the fault, before the binding is consulted:
// no output, root and journal unchanged, no role. Where the baseline
// materializes no type an unread item must not pass for an absent one.
func TestQualSP234R03HDependentLegDeniesWhenTheTypeReadFails(t *testing.T) {
	system := registryDeltaSystemAddress(1)
	nft := burnReadinessTypeByte[core.NonFungibleESDTv2]
	for _, c := range []struct {
		name     string
		required bool
		item     []byte
	}{
		{"type required, exact type", true, []byte{0, nft}},
		{"no type in the baseline, item missing", false, nil},
		{"no type in the baseline, item without a type", false, []byte{0, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := sp233New(t, c.required)
			w.typeRequired(c.required)
			if c.item != nil {
				w.plant(1, c.item)
			}
			leg := w.roleLeg(core.NonFungibleESDTv2, "role origin")
			shard := w.shards[1]
			shard.commit()
			reads := &sp234R03HReads{AccountsAdapter: shard.store}
			function := sp234R03HFunction(t, shard, reads)
			input := sp232Input(t, system, leg, "leg result hash")

			// An intact pass, reverted, locates the guard's reads.
			snapshot := shard.store.JournalLen()
			reads.reset(0)
			_, err := function.ProcessBuiltinFunction(nil, nil, input)
			require.NoError(t, err)
			item := reads.itemRead(t, core.SystemAccountAddress, sp233ItemKey)
			load := reads.loadBefore(t, core.SystemAccountAddress, item)
			require.NoError(t, shard.store.RevertToSnapshot(snapshot))
			require.Empty(t, shard.roles())

			for _, fault := range []struct {
				name string
				at   int
			}{{"system account load", load}, {"type item read", item}} {
				before, journal, calls := shard.root(), shard.store.JournalLen(), shard.binding.calls
				reads.reset(fault.at)
				var output *vmcommon.VMOutput
				var callErr error
				require.NotPanics(t, func() { output, callErr = function.ProcessBuiltinFunction(nil, nil, input) }, fault.name)
				require.ErrorIs(t, callErr, ErrInvalidAdminEffect, fault.name)
				require.ErrorIs(t, callErr, errSP234R03H, fault.name)
				require.Nil(t, output, fault.name)
				require.Len(t, reads.reads, fault.at, "%s: refused at the failed read", fault.name)
				require.Equal(t, before, shard.root(), fault.name)
				require.Equal(t, journal, shard.store.JournalLen(), fault.name)
				require.Equal(t, calls, shard.binding.calls, "%s: refused before the binding is consulted", fault.name)
				require.Empty(t, shard.roles(), fault.name)
			}

			// Control: the same leg over the same view, every read intact.
			reads.reset(0)
			output, err := function.ProcessBuiltinFunction(nil, nil, input)
			require.NoError(t, err)
			require.NotNil(t, output)
			require.Equal(t, sp232Roles(core.ESDTRoleLocalMint), shard.roles())
		})
	}
}

// Type/materialization consumer, metachain side: the protected type
// materialization (TypeMaterialization.Open) reads the admin-effect owner's
// records. Every native read of an Open failing denies it with that fault and
// opens nothing: no identifier, no gas returned, no transfer; the native
// caller's revert restores the root. The control opens the effect.
func TestQualSP234R03HMaterializationOpenDeniesWhenAReadFails(t *testing.T) {
	w := sp233New(t, true)
	reads := &sp234R03HReads{AccountsAdapter: w.meta.store}
	w.accounts = reads
	w.sp232World.build()
	on := w.flags()
	owner, err := NewTypeMaterialization(w.effects, on)
	require.NoError(t, err)
	request := TypeMaterializationRequest{TokenID: []byte(sp232Token), Family: []byte(core.MetaESDT), Origin: w.hash("origin"),
		Binding: "CURRENT_CEB", Epoch: 2}
	root := w.metaRoot()
	snapshot := w.meta.store.JournalLen()
	reads.reset(0)
	output := &vmcommon.VMOutput{}
	id, _, err := owner.Open(output, request, 100000)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	require.Len(t, sp232Transfers(output), 3)
	total := len(reads.reads)
	require.Greater(t, total, 0)
	require.NoError(t, w.meta.store.RevertToSnapshot(snapshot))
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, snapshot, w.meta.store.JournalLen())
	for at := 1; at <= total; at++ {
		reads.reset(at)
		output = &vmcommon.VMOutput{}
		var id []byte
		var remaining uint64
		var openErr error
		require.NotPanics(t, func() { id, remaining, openErr = owner.Open(output, request, 100000) }, "read %d", at)
		require.ErrorIs(t, openErr, errSP234R03H, "read %d", at)
		require.Nil(t, id, "read %d", at)
		require.Zero(t, remaining, "read %d", at)
		require.Empty(t, output.OutputAccounts, "read %d", at)
		require.Len(t, reads.reads, at, "read %d: refused at the failed read", at)
		require.NoError(t, w.meta.store.RevertToSnapshot(snapshot))
		require.Equal(t, root, w.metaRoot(), "read %d", at)
		require.Equal(t, snapshot, w.meta.store.JournalLen(), "read %d: journal restored", at)
	}
	reads.reset(0)
	id, _, err = owner.Open(&vmcommon.VMOutput{}, request, 100000)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	require.Len(t, reads.reads, total)
}

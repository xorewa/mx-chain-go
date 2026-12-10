package systemSmartContracts

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmcommonBuiltInFunctions "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-34 R03.H in the metachain ESDT system contract: the protected manager
// path and the protected native registration creator deny when a native
// storage read they require fails. Both run over the real native store (a
// trie-backed AccountsDB, qualNativeRegistration) seen through
// qualSP234R03HReads, which records every native read (account load, item
// read) and fails exactly the selected one. The protected manager reads its
// record through the node's real blockchain hook (hooks.BlockChainHookImpl)
// over that view, as the native execution context does.

var errQualSP234R03HRead = errors.New("selected SP2-34 R03.H storage read fault")

type qualSP234R03HRead struct {
	load          bool
	address, item []byte
}

// qualSP234R03HReads records every native read of a store and fails the at-th
// one (zero: none).
type qualSP234R03HReads struct {
	state.AccountsAdapter
	at    int
	reads []qualSP234R03HRead
}

func (s *qualSP234R03HReads) reset(at int) { s.at, s.reads = at, nil }

func (s *qualSP234R03HReads) read(load bool, address, item []byte) bool {
	s.reads = append(s.reads, qualSP234R03HRead{load: load, address: bytes.Clone(address), item: bytes.Clone(item)})
	return len(s.reads) == s.at
}

// qualSP234R03HNative is the native user account under both of its interfaces.
type qualSP234R03HNative interface {
	state.UserAccountHandler
	vmcommon.UserAccountHandler
}

type qualSP234R03HAccount struct {
	qualSP234R03HNative
	reads *qualSP234R03HReads
}

type qualSP234R03HData struct {
	vmcommon.AccountDataHandler
	account *qualSP234R03HAccount
}

func (a *qualSP234R03HAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if a.reads.read(false, a.AddressBytes(), key) {
		return nil, 0, errQualSP234R03HRead
	}
	return a.qualSP234R03HNative.RetrieveValue(key)
}

func (a *qualSP234R03HAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &qualSP234R03HData{AccountDataHandler: a.qualSP234R03HNative.AccountDataHandler(), account: a}
}

func (d *qualSP234R03HData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if d.account.reads.read(false, d.account.AddressBytes(), key) {
		return nil, 0, errQualSP234R03HRead
	}
	return d.AccountDataHandler.RetrieveValue(key)
}

func (s *qualSP234R03HReads) wrap(address []byte, load func([]byte) (vmcommon.AccountHandler, error)) (vmcommon.AccountHandler, error) {
	if s.read(true, address, nil) {
		return nil, errQualSP234R03HRead
	}
	account, err := load(address)
	if err != nil {
		return nil, err
	}
	if native, ok := account.(qualSP234R03HNative); ok {
		return &qualSP234R03HAccount{qualSP234R03HNative: native, reads: s}, nil
	}
	return account, nil
}

func (s *qualSP234R03HReads) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(address, s.AccountsAdapter.GetExistingAccount)
}

func (s *qualSP234R03HReads) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(address, s.AccountsAdapter.LoadAccount)
}

func (s *qualSP234R03HReads) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*qualSP234R03HAccount); ok {
		account = wrapped.qualSP234R03HNative
	}
	return s.AccountsAdapter.SaveAccount(account)
}

// qualSP234R03HPersisted is the persisted state of a native store: its root
// hash and journal length.
func qualSP234R03HPersisted(t *testing.T, s state.AccountsAdapter) ([]byte, int) {
	t.Helper()
	root, err := s.RootHash()
	require.NoError(t, err)
	return root, s.JournalLen()
}

// qualSP234R03HHook is the node's blockchain hook over the given accounts.
func qualSP234R03HHook(t *testing.T, accounts state.AccountsAdapter) *hooks.BlockChainHookImpl {
	t.Helper()
	pool := dataRetrieverMock.NewPoolsHolderMock()
	hook, err := hooks.NewBlockChainHookImpl(hooks.ArgBlockChainHook{
		Accounts: accounts, PubkeyConv: testscommon.NewPubkeyConverterMock(32), StorageService: &storageStubs.ChainStorerStub{},
		BlockChain: &testscommon.ChainHandlerStub{}, ShardCoordinator: processMock.NewOneShardCoordinatorMock(),
		Marshalizer: &processMock.MarshalizerMock{}, Uint64Converter: &processMock.Uint64ByteSliceConverterMock{},
		BuiltInFunctions: vmcommonBuiltInFunctions.NewBuiltInFunctionContainer(), NFTStorageHandler: &testscommon.SimpleNFTStorageHandlerStub{},
		GlobalSettingsHandler: &testscommon.ESDTGlobalSettingsHandlerStub{}, DataPool: pool, CompiledSCPool: pool.SmartContracts(),
		EpochNotifier: &epochNotifier.EpochNotifierStub{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		NilCompiledSCStore: true, EnableEpochs: config.EnableEpochs{DoNotReturnOldBlockInBlockchainHookEnableEpoch: math.MaxUint32},
		GasSchedule: testscommon.NewGasScheduleNotifierMock(make(map[string]map[string]uint64)), Counter: &testscommon.BlockChainHookCounterStub{},
		MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{}, EpochStartTrigger: &testscommon.EpochStartTriggerStub{},
		RoundHandler: &testscommon.RoundHandlerMock{},
	})
	require.NoError(t, err)
	return hook
}

// qualSP234R03HManager is the ESDT system contract whose native execution
// context reads the token's record from the real native store (committed in
// the ESDT system contract's account; no overlay holds it) through the real
// blockchain hook over the read view.
func qualSP234R03HManager(t *testing.T, roles []*ESDTRoles) (*esdt, *vmContext, *qualDRWARegistrationStore, *qualSP234R03HReads) {
	t.Helper()
	_, _, s, _, _, _ := qualNativeRegistration(t)
	args := createMockArgumentsForESDT()
	record, err := args.Marshalizer.Marshal(&ESDTDataV2{OwnerAddress: bytes.Clone(qualSP234Manager),
		TokenName: []byte("RegulatedToken"), TickerName: []byte("REGUL"), TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true,
		SpecialRoles: roles})
	require.NoError(t, err)
	account, err := s.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(qualSP234Token, record))
	require.NoError(t, s.SaveAccount(account))
	_, err = s.Commit()
	require.NoError(t, err)
	reads := &qualSP234R03HReads{AccountsAdapter: s.AccountsAdapter}
	contextArgs := createDefaultEeiArgs()
	contextArgs.DRWAClassifier = &publicClassifier{regulated: true}
	contextArgs.UserAccountsDB = s
	contextArgs.BlockChainHook = qualSP234R03HHook(t, reads)
	context, err := NewVMContext(contextArgs)
	require.NoError(t, err)
	context.SetSCAddress(core.ESDTSCAddress)
	args.Eei = context
	args.ESDTSCAddress = bytes.Clone(core.ESDTSCAddress)
	e, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	require.Empty(t, context.storageUpdate, "the record is read from the store, not from an overlay")
	return e, context, s, reads
}

// Protected manager: the record read of the role grant and the role
// revocation. A failed account load or item read denies with errDRWAManager.
// The native context turns the failed storage read into an absent record
// (upstream vmContext.GetStorageFromAddress), so the chain names the unknown
// token, not the storage error. Nothing is verified, mutated, carried or
// written: no overlay, output, log or message, and the persisted root and
// journal are byte-identical. The control is the same call on the same store
// with the reads intact.
func TestQualSP234R03HProtectedManagerDeniesWhenTheRecordReadFails(t *testing.T) {
	mint := [][]byte{[]byte(core.ESDTRoleLocalMint)}
	held := []*ESDTRoles{{Address: bytes.Clone(qualSP234Holder), Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}}}
	cases := []struct {
		name  string
		roles []*ESDTRoles
		run   func(e *esdt, admin drwaManagerContext) error
		check func(t *testing.T, token *ESDTDataV2)
	}{
		{"role grant", nil, func(e *esdt, admin drwaManagerContext) error {
			return e.drwaManagerSetSpecialRole(admin, qualSP234Token, qualSP234Holder, mint)
		}, func(t *testing.T, token *ESDTDataV2) {
			require.Len(t, token.SpecialRoles, 1)
			require.Equal(t, mint, token.SpecialRoles[0].Roles)
		}},
		{"role revocation", held, func(e *esdt, admin drwaManagerContext) error {
			return e.drwaManagerUnsetSpecialRole(admin, qualSP234Token, qualSP234Holder, mint)
		}, func(t *testing.T, token *ESDTDataV2) {
			require.Empty(t, token.SpecialRoles)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, context, s, reads := qualSP234R03HManager(t, c.roles)
			// An intact pass on a separate contract over the same store
			// locates the record's account load and item read.
			probe, _, _, probeReads := qualSP234R03HManager(t, c.roles)
			require.NoError(t, c.run(probe, &qualSP234Admin{manager: qualSP234Manager}))
			require.Len(t, probeReads.reads, 2, "one account load and one item read of the record")
			require.True(t, probeReads.reads[0].load)
			require.Equal(t, core.ESDTSCAddress, probeReads.reads[0].address)
			require.False(t, probeReads.reads[1].load)
			require.Equal(t, qualSP234Token, probeReads.reads[1].item)

			for _, fault := range []struct {
				name string
				at   int
			}{{"account load", 1}, {"record read", 2}} {
				admin := &qualSP234Admin{manager: qualSP234Manager}
				root, journal := qualSP234R03HPersisted(t, s)
				message := context.returnMessage
				reads.reset(fault.at)
				var err error
				require.NotPanics(t, func() { err = c.run(e, admin) }, fault.name)
				require.ErrorIs(t, err, errDRWAManager, fault.name)
				require.ErrorIs(t, err, vm.ErrNoTickerWithGivenName, fault.name)
				require.Len(t, reads.reads, fault.at, "%s: refused at the failed read", fault.name)
				require.Zero(t, admin.verified, "%s: no verification of a record that was not read", fault.name)
				require.Zero(t, admin.carried, "%s: no shard effect", fault.name)
				require.Empty(t, context.storageUpdate, "%s: no record overlay", fault.name)
				require.Empty(t, context.outputAccounts, fault.name)
				require.Empty(t, context.logs, fault.name)
				require.Equal(t, message, context.returnMessage, fault.name)
				afterRoot, afterJournal := qualSP234R03HPersisted(t, s)
				require.Equal(t, root, afterRoot, fault.name)
				require.Equal(t, journal, afterJournal, fault.name)
			}

			// Control: the same contract, context and store, reads intact.
			admin := &qualSP234Admin{manager: qualSP234Manager}
			reads.reset(0)
			require.NoError(t, c.run(e, admin))
			require.Len(t, reads.reads, 2)
			require.Equal(t, 1, admin.verified)
			require.Equal(t, 1, admin.carried)
			token, err := e.getExistingToken(qualSP234Token)
			require.NoError(t, err)
			c.check(t, token)
			require.Empty(t, context.outputAccounts)
			require.Empty(t, context.logs)
		})
	}
}

// Protected native registration creator (registerDRWAToken, the native
// creation and count core under the registration owner): every native read of
// the whole operation, the registry owner's included, failing alone denies it
// with that fault in the chain; an ESDT system contract account that is not a
// user account denies with errInvalidDRWARegistration. In each case the
// persisted root and journal are byte-identical, and no overlay, output, log
// or adapter remains. The control registers the token on the same store.
func TestQualSP234R03HRegistrationCreatorDeniesWhenANativeReadFails(t *testing.T) {
	// With the native cleanup flag active, createNewToken adds the global burn
	// role and the creator's normalization re-reads the record; without it the
	// creator's first read-error check is the only one on that path.
	for name, cleanup := range map[string]bool{"cleanup flag active": true, "cleanup flag inactive": false} {
		t.Run(name, func(t *testing.T) {
			native := func(t *testing.T) (*esdt, *vmContext, *qualDRWARegistrationStore, func() error) {
				e, context, s, r, _, request := qualNativeRegistration(t)
				stub := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
				stub.AddActiveFlags(common.ESDTNFTCreateOnMultiShardFlag)
				if cleanup {
					stub.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
				} else {
					// The mock ESDT arguments enable the flag by default.
					stub.RemoveActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
				}
				require.Equal(t, cleanup, e.enableEpochsHandler.IsFlagEnabled(common.ESDTMetadataContinuousCleanupFlag))
				return e, context, s, func() error { return e.registerDRWAToken(r, request) }
			}
			refused := func(t *testing.T, e *esdt, context *vmContext, s *qualDRWARegistrationStore, register func() error, sentinel error, label string) {
				t.Helper()
				original := e.eei
				root, journal := qualSP234R03HPersisted(t, s)
				var err error
				require.NotPanics(t, func() { err = register() }, label)
				require.ErrorIs(t, err, sentinel, label)
				afterRoot, afterJournal := qualSP234R03HPersisted(t, s)
				require.Equal(t, root, afterRoot, label)
				require.Equal(t, journal, afterJournal, label)
				require.Empty(t, context.storageUpdate, label)
				require.Empty(t, context.output, label)
				require.Empty(t, context.outputAccounts, label)
				require.Empty(t, context.logs, label)
				require.Same(t, original, e.eei, label)
			}

			// Control and enumeration.
			_, context, s, register := native(t)
			reads := &qualSP234R03HReads{AccountsAdapter: s.AccountsAdapter}
			s.AccountsAdapter = reads
			require.NoError(t, register())
			require.Len(t, context.output, 1, "the control registers the token")
			total := len(reads.reads)
			esdtReads := 0
			for _, r := range reads.reads {
				if bytes.Equal(r.address, core.ESDTSCAddress) {
					esdtReads++
				}
			}
			require.Greater(t, esdtReads, 0, "the creator reads the ESDT system contract's account")
			for i, r := range reads.reads {
				t.Logf("R03H_CREATOR_READ %d load=%t address=%x item=%x", i+1, r.load, r.address, r.item)
			}

			for at := 1; at <= total; at++ {
				e, context, s, register := native(t)
				faulty := &qualSP234R03HReads{AccountsAdapter: s.AccountsAdapter}
				s.AccountsAdapter = faulty
				faulty.reset(at)
				refused(t, e, context, s, register, errQualSP234R03HRead, "read")
				require.GreaterOrEqual(t, len(faulty.reads), at, "read %d was reached", at)
			}

			// The ESDT system contract account loads as another kind than a user
			// account, at each of the creator's loads of it.
			_, _, counted, countRegister := native(t)
			count := &creationFault{calls: make(map[string]int)}
			counted.AccountsAdapter = &creationStore{AccountsAdapter: counted.AccountsAdapter, f: count}
			require.NoError(t, countRegister())
			loads := count.calls["invalid-user"]
			require.Greater(t, loads, 0)
			for at := 1; at <= loads; at++ {
				e, context, s, register := native(t)
				f := &creationFault{kind: "invalid-user", at: at, calls: make(map[string]int), failure: errQualSP234R03HRead}
				s.AccountsAdapter = &creationStore{AccountsAdapter: s.AccountsAdapter, f: f}
				refused(t, e, context, s, register, errInvalidDRWARegistration, "invalid account")
				require.True(t, f.hit)
			}
		})
	}
}

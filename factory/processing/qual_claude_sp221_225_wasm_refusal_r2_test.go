package processing

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/processProxy"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/disabled"
	accountFactory "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	stateParsers "github.com/multiversx/mx-chain-go/state/parsers"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/evictionWaitingList"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	testState "github.com/multiversx/mx-chain-go/testscommon/state"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
)

// SP2-21 / SP2-25 R01.04-R07.04, second round, on the candidate only. It
// closes the four points of the R38 review of 4271fd9bc0:
//  1. the refusal happens before any account is loaded: every call of the
//     accounts adapter that the hook and the built-in functions are given is
//     recorded, and none happens before the refusal;
//  2. the asynchronous refusal (S04) is accounted for exactly: the committed
//     root equals the twin's once, and only once, the contract's own native
//     callback record is added to the twin;
//  3. the metachain half of the contract's asynchronous call to the ESDT
//     system contract runs on a factory-built metachain with the DRWA
//     classification owner: a regulated token is refused there with
//     unchanged metachain state and the refusal returns to the contract; a
//     created token stays ordinary;
//  4. user-signed regulated transfers into and out of a contract are denied,
//     with unchanged state, on a shard whose transaction and smart-contract
//     processors carry the direct-holder route exactly as
//     newShardBlockProcessor wires it (blockProcessorCreator.go L332-L340,
//     L401).

// ---------------------------------------------------------------- point 1

// qualCWAccessRecorder is the state-accesses collector of the node's own
// account store: AccountsDB reports to it every account read (getAccount,
// accountsDB.go L1199-L1215, on every LoadAccount and GetExistingAccount of an
// existing account), code read and write. It records them and otherwise
// behaves as the disabled collector the in-memory test store uses.
type qualCWAccessRecorder struct {
	state.StateAccessesCollector
	mut      sync.Mutex
	accesses []string
}

func (r *qualCWAccessRecorder) AddStateAccess(access *stateChange.StateAccess) {
	r.mut.Lock()
	r.accesses = append(r.accesses, fmt.Sprintf("%s %d %x", access.Type.String(), access.Operation, access.MainTrieKey))
	r.mut.Unlock()
	r.StateAccessesCollector.AddStateAccess(access)
}

func (r *qualCWAccessRecorder) IsInterfaceNil() bool { return r == nil }

// take returns the accesses recorded since the last take.
func (r *qualCWAccessRecorder) take() []string {
	r.mut.Lock()
	defer r.mut.Unlock()
	accesses := r.accesses
	r.accesses = nil
	return accesses
}

// qualCWRecordedStore is integrationtests.CreateInMemoryShardAccountsDB
// (testscommon/integrationtests/factory.go L85-L139) with the recorder as the
// store's state-accesses collector: the same store object then serves the
// hook, the built-in functions, the DRWA owners and the processors, as on a
// node.
func qualCWRecordedStore(t *testing.T, recorder *qualCWAccessRecorder) *state.AccountsDB {
	t.Helper()
	recorder.StateAccessesCollector = disabled.NewDisabledStateAccessesCollector()
	ewl, err := evictionWaitingList.NewMemoryEvictionWaitingList(evictionWaitingList.MemoryEvictionWaitingListArgs{RootHashesSize: 100, HashesSize: 10000})
	require.NoError(t, err)
	storageArgs := testStorage.GetStorageManagerArgs()
	storageArgs.MainStorer = testscommon.CreateMemUnit()
	storageArgs.Marshalizer = integrationtests.TestMarshalizer
	storageArgs.Hasher = integrationtests.TestHasher
	trieStorage, err := trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
	tr, err := trie.NewTrie(trieStorage, integrationtests.TestMarshalizer, integrationtests.TestHasher, flags, integrationtests.MaxTrieLevelInMemory)
	require.NoError(t, err)
	pruning, err := storagePruningManager.NewStoragePruningManager(ewl, 10)
	require.NoError(t, err)
	creator, err := accountFactory.NewAccountCreator(accountFactory.ArgsAccountCreator{Hasher: integrationtests.TestHasher,
		Marshaller: integrationtests.TestMarshalizer, EnableEpochsHandler: flags, StateAccessesCollector: disabled.NewDisabledStateAccessesCollector()})
	require.NoError(t, err)
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{ProcessingMode: common.Normal,
		Marshaller: integrationtests.TestMarshalizer, AddressConverter: &testscommon.PubkeyConverterMock{},
		ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{}, StateMetrics: &testState.StateMetricsStub{}, AccountFactory: creator,
		ChannelsProvider: iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(), LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(),
		StateStatsHandler: statistics.NewStateStatistics()})
	require.NoError(t, err)
	store, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: integrationtests.TestHasher, Marshaller: integrationtests.TestMarshalizer,
		AccountFactory: creator, StoragePruningManager: pruning, AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: snapshots, StateAccessesCollector: recorder})
	require.NoError(t, err)
	return store
}

// TestQualClaudeSP221225WasmRefusalBeforeAnyAccountLoad: for every scenario,
// the hook's ProcessBuiltInFunction on the regulated token returns the
// admission's refusal while the node's store reports no state access at all:
// no account read, code read or write (blockChainHook.go L625-L628 before
// getUserAccounts L630, L753-L791). The same recorder reports the account
// reads of the identical call on an ordinary token, so an empty record is an
// observation, not an instrument that cannot see.
func TestQualClaudeSP221225WasmRefusalBeforeAnyAccountLoad(t *testing.T) {
	for _, scenario := range qualCWScenarios() {
		scenario := scenario
		t.Run(strings.Join(scenario.Families, "_")+"/"+scenario.Name, func(t *testing.T) {
			hk, _ := qualCWDRWAHooks()
			counter := &qualCWAccessRecorder{}
			hk.store = func(t *testing.T) *state.AccountsDB { return qualCWRecordedStore(t, counter) }
			n := qualCWRegister(t, qualCWNode(t, hk))
			start, err := n.store.RootHash()
			require.NoError(t, err)

			input := qualCWHookInput(t, n, scenario, qualCWRegulated)
			counter.take()
			output, err := n.hook.ProcessBuiltInFunction(input)
			calls := counter.take()
			require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
			require.Nil(t, output)
			require.Empty(t, calls, "the refusal precedes every state access: no account is read")
			root, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, start, root)
			require.Zero(t, n.store.JournalLen())

			// The recorder sees the account reads of the same call on the
			// ordinary token (getUserAccounts, blockChainHook.go L753-L791: the
			// caller when it is on this shard, else the recipient).
			ordinary := qualCWHookInput(t, n, scenario, qualCWOrdinaryA)
			_, ordinaryErr := n.hook.ProcessBuiltInFunction(ordinary)
			calls = counter.take()
			t.Logf("ORDINARY_ACCESSES %s err=%v accesses=%q", scenario.Name, ordinaryErr, calls)
			loaded := ordinary.CallerAddr
			if bytes.Equal(loaded, core.ESDTSCAddress) {
				loaded = ordinary.RecipientAddr
			}
			require.Contains(t, calls, fmt.Sprintf("%s %d %x", stateChange.Read.String(), stateChange.GetAccount, loaded))
		})
	}
}

// ---------------------------------------------------------------- point 2

// qualCWLogicalData is every key and value of one account's data trie, as the
// native data-trie leaf parser reads them.
func qualCWLogicalData(t *testing.T, n *qualCWShard, address []byte) map[string][]byte {
	t.Helper()
	require.Zero(t, n.store.JournalLen(), "read only committed state")
	account, err := n.store.GetExistingAccount(address)
	require.NoError(t, err)
	root := account.(state.UserAccountHandler).GetRootHash()
	out := map[string][]byte{}
	if common.IsEmptyTrie(root) {
		return out
	}
	tr, err := n.store.GetTrie(root)
	require.NoError(t, err)
	parser, err := stateParsers.NewDataTrieLeafParser(address, &marshal.GogoProtoMarshalizer{}, n.pcf.coreData.EnableEpochsHandler())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 64), ErrChan: errChan.NewErrChanWrapper()}
	require.NoError(t, tr.GetAllLeavesOnChannel(channels, ctx, root, keyBuilder.NewKeyBuilder(), parser))
	for leaf := range channels.LeavesChan {
		key := string(leaf.Key())
		require.NotContains(t, out, key)
		out[key] = bytes.Clone(leaf.Value())
	}
	require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
	return out
}

// qualCWAccountRecord is one account's main-trie record.
func qualCWAccountRecord(t *testing.T, n *qualCWShard, address []byte) *accounts.UserAccountData {
	t.Helper()
	raw := r22CaptureRawAccounts(t, n.store)
	leaf, found := raw.Main[hex.EncodeToString(address)]
	require.True(t, found)
	record := &accounts.UserAccountData{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, leaf.Raw))
	return record
}

// qualCWCallbackRecordKeys are the keys forwarder-raw's callBack writes for
// one callback with no payment: its callback_args vector (length and first
// item), as the wasm's own storage key names ("callback_args", ".len",
// ".item") give them.
func qualCWCallbackRecordKeys() []string {
	return []string{"callback_args.len", "callback_args.item\x00\x00\x00\x01"}
}

// qualCWRequireOnlyCallbackRecord: after the asynchronous refusal, a and the
// twin (to which only the sender's native nonce and fee were applied) differ
// in exactly the contract's callback record. Every main-trie leaf other than
// the contract's is equal; the contract's record differs only in its data
// root; its data trie differs only by the callback record's keys, none of
// them a token key, the item holding a non-zero code and the refusal text.
// Adding exactly those keys to the twin gives the same committed root.
func qualCWRequireOnlyCallbackRecord(t *testing.T, a, twin *qualCWShard, refusal string) {
	t.Helper()
	rawA, rawTwin := r22CaptureRawAccounts(t, a.store), r22CaptureRawAccounts(t, twin.store)
	contract := hex.EncodeToString(a.c1)
	for key, leaf := range rawA.Main {
		other, found := rawTwin.Main[key]
		require.True(t, found, key)
		if key == contract {
			continue
		}
		require.True(t, r22RawLeafEqual(&leaf, &other), "main leaf %s", key)
	}
	require.Len(t, rawTwin.Main, len(rawA.Main))
	recordA, recordTwin := qualCWAccountRecord(t, a, a.c1), qualCWAccountRecord(t, twin, a.c1)
	require.NotEqual(t, recordTwin.RootHash, recordA.RootHash)
	recordA.RootHash, recordTwin.RootHash = nil, nil
	require.Equal(t, recordTwin, recordA, "the contract's record differs only in its data root")

	dataA, dataTwin := qualCWLogicalData(t, a, a.c1), qualCWLogicalData(t, twin, a.c1)
	var added []string
	for key, value := range dataA {
		other, found := dataTwin[key]
		if found {
			require.Equal(t, other, value, "%q", key)
			continue
		}
		added = append(added, key)
	}
	for key := range dataTwin {
		_, found := dataA[key]
		require.True(t, found, "%q removed", key)
	}
	sort.Strings(added)
	t.Logf("CALLBACK_RECORD keys=%q", added)
	expected := qualCWCallbackRecordKeys()
	sort.Strings(expected)
	require.Equal(t, expected, added, "exactly the native callback record")
	for _, key := range added {
		require.False(t, strings.HasPrefix(key, core.ProtectedKeyPrefix), "%q", key)
	}
	item := dataA["callback_args.item\x00\x00\x00\x01"]
	require.Contains(t, string(item), refusal)
	t.Logf("CALLBACK_RECORD item=%x", item)

	account, err := twin.store.LoadAccount(a.c1)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	for _, key := range added {
		require.NoError(t, user.SaveKeyValue([]byte(key), dataA[key]))
	}
	require.NoError(t, twin.store.SaveAccount(user))
	twin.commit()
	rootA, err := a.store.RootHash()
	require.NoError(t, err)
	rootTwin, err := twin.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootA, rootTwin, "the twin plus exactly the callback record is the refused node's committed root")
}

// TestQualClaudeSP221225WasmAsyncRefusalExactRootAccounting: S04 (the
// contract's asynchronous ESDTTransfer of the regulated token) against a twin
// given only the sender's native nonce and fee; the one other difference is
// the contract's callback record.
func TestQualClaudeSP221225WasmAsyncRefusalExactRootAccounting(t *testing.T) {
	var async qualCWScenario
	for _, scenario := range qualCWScenarios() {
		if strings.HasPrefix(scenario.Name, "S04_") {
			async = scenario
		}
	}
	require.NotEmpty(t, async.Name)
	a, twin := qualCWDRWANode(t), qualCWDRWANode(t)
	before := a.balances()
	nonce := a.nonce(qualCWUser1)
	step := async.run(a, qualCWRegulated)
	require.Equal(t, vmcommon.Ok.String(), step.Code)
	code, message := a.lastCallback(t)
	require.NotEqual(t, []byte{0}, code)
	require.Contains(t, string(message), qualCWRefusalText)
	require.Equal(t, before, a.balances())
	twin.hk.begin(t)
	twin.applySender(t, nonce+1, a.egld(qualCWUser1))
	twin.commit()
	qualCWRequireOnlyCallbackRecord(t, a, twin, qualCWRefusalText)
}

// ---------------------------------------------------------------- point 3

type qualCWDRWAMeta struct {
	owner *drwa.MetaClassification
}

// qualCWDRWAMetaHooks give the metachain node what newMetaBlockProcessor
// gives a DRWA deployment (blockProcessorCreator.go L766, L777-L783, L856): the
// carrier names in the built-in container, createProcessingVMMeta (the VM
// factory with the DRWA classification owner bound) and the account-deletion
// guard of the smart-contract processor, with the owners
// qualLanetP43MetaNodeWith installs on a deployment node.
func qualCWDRWAMetaHooks() (qualCWMetaHooks, *qualCWDRWAMeta) {
	d := &qualCWDRWAMeta{}
	return qualCWMetaHooks{
		prepare: func(t *testing.T, pcf *processComponentsFactory) {
			pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
			pcf.drwaNativeValidationSource = &nativeValidation.NativeValidationSource{
				ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, Hasher: pcf.coreData.Hasher(), ArgsParser: smartContract.NewArgumentParser(),
				EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(), ChainID: "inert-chain",
			}
			records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
			pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{RecordBytes: 4096,
				FieldBytes: 2048, RoleBytes: 64, Members: 8, AggregateBytes: 1 << 16, Records: records, RetainedBytes: retainedBytes,
				NewRecordsPerEpoch: newRecordsPerEpoch, AdmissionRole: []byte("admission role of the test"),
				IndependentRole: []byte("independent role of the test")}}
			pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000, installGas: 4000000,
				withdrawGas: 4000000, cancelGas: 3000000}
			pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2, acknowledgeGas: 1000000}
			pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
			pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
			pcf.bootstrapComponents = &qualLanetP43Bootstrap{&qualSP222Bootstrap{coordinator: pcf.bootstrapComponents.ShardCoordinator()}}
			require.True(t, pcf.isDRWADeployment())
		},
		install: func(t *testing.T, pcf *processComponentsFactory, builtIns vmcommon.BuiltInFunctionContainer) {
			require.NoError(t, pcf.installDRWAMetachainCarrierNames(builtIns))
		},
		vm: func(t *testing.T, pcf *processComponentsFactory, builtIns vmcommon.BuiltInFunctionFactory) (process.VirtualMachinesContainerFactory, process.VirtualMachinesContainer) {
			enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
			require.NoError(t, err)
			factory, container, owner, err := pcf.createProcessingVMMeta(builtIns.BuiltInFunctionContainer(), builtIns.NFTStorageHandler(),
				builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{}, enabledAt)
			require.NoError(t, err)
			require.NotNil(t, owner)
			d.owner = owner
			user := pcf.state.AccountsAdapter().(*state.AccountsDB)
			finality, err := pcf.newDRWAFinalityImport(user, &processMocks.HeaderValidatorMock{})
			require.NoError(t, err)
			require.NoError(t, installDRWARegistrationOwners(owner, finality))
			require.NoError(t, pcf.installDRWARegistrationIngress(owner))
			require.NoError(t, pcf.installDRWAProgrammeAuthorityInstallation(finality))
			require.NoError(t, pcf.installDRWAActivationIngress(owner, finality))
			require.NoError(t, pcf.installDRWASetupOperations(owner, finality))
			return factory, container
		},
		scArgs: func(t *testing.T, vmFactory process.VirtualMachinesContainerFactory, args *scrCommon.ArgsNewSmartContractProcessor) {
			args.DRWAAccountDeletionGuard = nativeDRWAAccountDeletionGuard(vmFactory)
			require.NotNil(t, args.DRWAAccountDeletionGuard)
		},
		begin:     func(t *testing.T) { require.NoError(t, d.owner.BeginExecution()) },
		committed: func(t *testing.T) { require.NoError(t, d.owner.Committed()) },
	}, d
}

// qualCWDRWAMetaNode is the enforced metachain node over a DRWA genesis whose
// registry holds the regulated token, with the ESDT system contract's
// records of the contract's tokens.
func qualCWDRWAMetaNode(t *testing.T, owner []byte) (*qualCWMeta, *qualCWDRWAMeta) {
	t.Helper()
	store := integrationtests.CreateInMemoryShardAccountsDB()
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, store, records, retainedBytes, newRecordsPerEpoch, qualCWRegulated)
	qualCWSeedMetaTokens(t, store, owner)
	hk, d := qualCWDRWAMetaHooks()
	meta := qualCWMetaNode(t, store, hk)
	hk.begin(t)
	regulated, err := d.owner.ClassifyToken([]byte(qualCWRegulated))
	require.NoError(t, err)
	require.True(t, regulated, "the metachain's classification owner holds the regulated token")
	return meta, d
}

// qualCWMetaRefusal is the ESDT system contract's DRWA denial
// (drwaPublicCall.go executeDRWAESDTCallAtEntry).
const qualCWMetaRefusal = "DRWA public operation denied"

// TestQualClaudeSP221225WasmMetaRegulatedRefusal: the contract's asynchronous
// call of each ESDT system contract endpoint that names an existing token,
// with the regulated token, through the enforced shard and the enforced
// factory-built metachain. The metachain refuses at the ESDT system
// contract's entry: its committed root equals a twin's that never received
// the call, no token record changes, nothing is sent to any shard's system
// account (no SendGlobalSettingToAll fan-out, no role, type or token-ID
// update); the refusal returns to the contract's callback, and the shard's
// positions and system account are unchanged.
func TestQualClaudeSP221225WasmMetaRegulatedRefusal(t *testing.T) {
	for _, scenario := range qualCWMetaScenarios() {
		scenario := scenario
		if !scenario.Regulated {
			continue
		}
		t.Run(strings.Join(scenario.Families, "_")+"/"+scenario.Name, func(t *testing.T) {
			shard := qualCWDRWANode(t)
			meta, d := qualCWDRWAMetaNode(t, shard.c1)
			twin, _ := qualCWDRWAMetaNode(t, shard.c1)
			metaStart, err := meta.store.RootHash()
			require.NoError(t, err)
			twinStart, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, metaStart, twinStart)
			recordsBefore := meta.records(t, qualCWMetaTokens)
			shardBefore := shard.balances()
			systemBefore := qualCWLogicalData(t, shard, qualCWSystemAccount())
			contractTokensBefore := qualCWTokenKeys(qualCWLogicalData(t, shard, shard.c1))

			hop := qualCWRunMetaHop(t, shard, meta, scenario, qualCWRegulated, qualCWMetaTokens)
			t.Logf("META_REFUSAL %s code=%s err=%q results=%d", scenario.Name, hop.Meta.Code, hop.Meta.Err, len(hop.Meta.Results))
			require.Empty(t, hop.Meta.Err)
			require.Equal(t, vmcommon.UserError.String(), hop.Meta.Code)
			require.Equal(t, recordsBefore, hop.Meta.Records, "no token record changed")
			require.Equal(t, metaStart, mustDecodeHex(t, hop.Meta.Root), "the refused call left the metachain's state unchanged")
			committed, err := meta.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, twinStart, committed, "equal to the twin that never received the call")
			require.Len(t, meta.results, 1, "only the asynchronous callback is emitted")
			callback, isSCR := meta.results[0].(*smartContractResult.SmartContractResult)
			require.True(t, isSCR)
			require.Equal(t, shard.c1, callback.RcvAddr)
			require.Contains(t, string(callback.ReturnMessage), qualCWMetaRefusal)
			for _, result := range meta.results {
				scr := result.(*smartContractResult.SmartContractResult)
				require.False(t, bytes.HasPrefix(scr.RcvAddr, core.SystemAccountAddress[:len(core.SystemAccountAddress)-1]), "no fan-out to a system account")
			}
			regulated, err := d.owner.ClassifyToken([]byte(qualCWRegulated))
			require.NoError(t, err)
			require.True(t, regulated)

			require.Len(t, hop.Return, 1)
			require.Equal(t, vmcommon.Ok.String(), hop.Return[0].Code, hop.Return[0].Err)
			code, message := shard.lastCallback(t)
			require.NotEqual(t, []byte{0}, code, "the contract's callback reports the failed call")
			require.Contains(t, string(message), qualCWMetaRefusal, "the refusal reaches the contract, the actual caller")
			require.Equal(t, shardBefore, shard.balances(), "no position moved")
			require.Equal(t, systemBefore, qualCWLogicalData(t, shard, qualCWSystemAccount()), "no global setting reached the shard")
			require.Equal(t, contractTokensBefore, qualCWTokenKeys(qualCWLogicalData(t, shard, shard.c1)), "the contract's token state is unchanged")
		})
	}
}

// records are the ESDT system contract's records of the given tokens.
func (n *qualCWMeta) records(t *testing.T, tokens []string) map[string]string {
	t.Helper()
	account, err := n.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	out := map[string]string{}
	for _, token := range tokens {
		raw, _, retrieveErr := contract.RetrieveValue([]byte(token))
		require.NoError(t, retrieveErr)
		require.NotEmpty(t, raw, token)
		out[token] = hex.EncodeToString(raw)
	}
	return out
}

func mustDecodeHex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	require.NoError(t, err)
	return raw
}

// qualCWTokenKeys keeps the token keys of a data trie.
func qualCWTokenKeys(all map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for key, value := range all {
		if strings.HasPrefix(key, core.ProtectedKeyPrefix+core.ESDTKeyIdentifier) {
			out[key] = value
		}
	}
	return out
}

// TestQualClaudeSP221225WasmMetaOrdinaryDRWAEqualsNative: the ordinary
// metachain transcript (every scenario with its ordinary token, and the three
// creating endpoints) on the enforced shard and enforced factory-built
// metachain equals the node pair without DRWA in every code, error, result,
// log, token record and account, roots aside (the enforced metachain holds the
// DRWA genesis records, the enforced shard the registry member). The node
// pair without DRWA is compared with upstream 5123176d1f by
// TestQualClaudeSP221225WasmMetaOrdinaryPortable. The created tokens are
// contained: ordinary to the metachain's classification owner and to the
// shard's registry, whose regulated member is unchanged.
func TestQualClaudeSP221225WasmMetaOrdinaryDRWAEqualsNative(t *testing.T) {
	nativeShard := qualCWNode(t, qualCWHooks{})
	nativeStore := integrationtests.CreateInMemoryShardAccountsDB()
	qualCWSeedMetaTokens(t, nativeStore, nativeShard.c1)
	nativeMeta := qualCWMetaNode(t, nativeStore, qualCWMetaHooks{})
	enforcedShard := qualCWDRWANode(t)
	enforcedMeta, d := qualCWDRWAMetaNode(t, enforcedShard.c1)

	expected := qualCWMetaOrdinaryTranscript(t, nativeShard, nativeMeta)
	var actual []qualCWMetaHop
	for _, scenario := range qualCWMetaScenarios() {
		hop := qualCWRunMetaHop(t, enforcedShard, enforcedMeta, scenario, scenario.Ordinary, qualCWMetaTokens)
		actual = append(actual, hop)
		if scenario.Regulated {
			continue
		}
		created := qualLanetP43TokenFromLogs(enforcedMeta.logs, scenario.Function)
		require.NotEmpty(t, created, scenario.Name)
		t.Logf("CREATED %s %s", scenario.Name, created)
		regulated, err := d.owner.ClassifyToken([]byte(created))
		require.NoError(t, err)
		require.False(t, regulated, "%s: a token the contract creates is ordinary on the metachain", scenario.Name)
		regulated, err = enforcedShard.pcf.drwaShardTokenClassifier().ClassifyToken([]byte(created))
		require.NoError(t, err)
		require.False(t, regulated, "%s: and on the shard", scenario.Name)
	}
	regulated, err := d.owner.ClassifyToken([]byte(qualCWRegulated))
	require.NoError(t, err)
	require.True(t, regulated)
	regulated, err = enforcedShard.pcf.drwaShardTokenClassifier().ClassifyToken([]byte(qualCWRegulated))
	require.NoError(t, err)
	require.True(t, regulated)

	expectedView, actualView := qualCWMetaTranscriptView(expected, true), qualCWMetaTranscriptView(actual, true)
	require.Len(t, actualView, len(expectedView))
	for i := range expectedView {
		require.Equal(t, expectedView[i], actualView[i], "%d", i)
	}
	t.Logf("QUAL_CW_ENFORCED_META_ORDINARY_TRANSCRIPT_ROOTLESS=%s", qualCWJSON(t, actualView))
}

// ---------------------------------------------------------------- point 4

// qualCWHeaderMilliseconds is the synthetic header time of the
// direct-holder node's blocks.
const qualCWHeaderMilliseconds = uint64(1_765_000_000_000)

type qualCWOriginalSelector interface {
	SelectDRWADirectHolderOriginal(tx *transaction.Transaction) bool
}

// qualCWDirectHolderHooks are the enforced node's hooks plus the processors
// as newShardBlockProcessor builds them on a DRWA deployment: the
// smart-contract processor proxy (processProxy, as the factory) with the
// native direct-holder owner (newDRWANativeDirectHolderOwner) and the
// VM factory's account-deletion guard (none on a shard), and the transaction processor
// with the retained native validation source (DRWAOriginalSource). The source
// is complete (CheckCompleteForLeaseAuthentication) and shares every
// dependency instance with the transaction processor (bindDRWAOriginalSource,
// drwaOriginalValidation.go L152-L177), as the factory's core components give
// both the same instances; the signing providers are the native ed25519 ones.
func qualCWDirectHolderHooks() qualCWHooks {
	hk, _ := qualCWDRWAHooks()
	var source *nativeValidation.NativeValidationSource
	var node *qualCWShard
	var end func()
	registryBegin, registryCommitted := hk.begin, hk.committed
	// Every block evaluates its header as the block processors do
	// (qualSP224Evaluate: SetEpochStartHeader, BeginDRWAHeaderEvaluationForHeader,
	// install) and ends the evaluation after the commit: the route reads the
	// evaluated header time (directHolderNativeOwner.go L174-L184), which
	// exists only for a Supernova (V3) header with a millisecond timestamp
	// (process/drwa/headertime/evaluatedHeaderTime.go L104, L132-L141).
	hk.begin = func(t *testing.T) {
		registryBegin(t)
		if end != nil {
			end()
			end = nil
		}
		header := &block.HeaderV3{Epoch: 12, ShardID: 0, Round: 440, Nonce: 5, TimestampMs: qualCWHeaderMilliseconds, ChainID: []byte("inert-chain")}
		require.NoError(t, node.hook.SetEpochStartHeader(header))
		install, finish, err := node.hook.BeginDRWAHeaderEvaluationForHeader(header)
		require.NoError(t, err)
		end = finish
		require.NoError(t, install(header))
		_, err = node.hook.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
	}
	hk.committed = func(t *testing.T) {
		if end != nil {
			end()
			end = nil
		}
		registryCommitted(t)
	}
	hk.scProcessor = func(t *testing.T, n *qualCWShard, args scrCommon.ArgsNewSmartContractProcessor) process.SmartContractProcessorFacade {
		node = n
		t.Cleanup(func() {
			if end != nil {
				end()
			}
		})
		pcf := n.pcf
		source = &nativeValidation.NativeValidationSource{
			ProtoMarshalizer: args.Marshalizer, SignMarshalizer: &marshal.JsonMarshalizer{}, Hasher: args.Hasher, TxSignHasher: keccak.NewKeccak(),
			KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: &ed25519sig.Ed25519Signer{}, Converter: args.PubkeyConv,
			VersionChecker: versioning.NewTxVersionChecker(1), Coordinator: args.ShardCoordinator, FeeHandler: args.EconomicsFee,
			VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: args.ArgsParser,
			EnableEpochsHandler: args.EnableEpochsHandler, ChainID: "inert-chain",
		}
		require.NoError(t, source.CheckCompleteForLeaseAuthentication())
		pcf.drwaNativeValidationSource = source
		crawler := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
		pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{crawler}
		pcf.config.BuiltInFunctions.DNSV2Addresses = []string{crawler}
		parser, err := parsers.NewESDTTransferParser(args.Marshalizer)
		require.NoError(t, err)
		owner, err := pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, n.builtIns, parser)
		require.NoError(t, err)
		require.NotNil(t, owner)
		args.DRWADirectHolderOwner = owner
		// What the factory passes; only the metachain VM factory provides a
		// guard (process/factory/metachain/vmContainerFactory.go L316), so a
		// shard's is nil, as on a node.
		args.DRWAAccountDeletionGuard = nativeDRWAAccountDeletionGuard(n.vmFactory)
		proxy, err := processProxy.NewSmartContractProcessorProxy(args, n.epochs)
		require.NoError(t, err)
		return proxy
	}
	hk.txArgs = func(t *testing.T, n *qualCWShard, args *nativeValidation.ArgsNewTxProcessor) {
		require.NotNil(t, source)
		args.Marshalizer, args.SignMarshalizer, args.Hasher = source.ProtoMarshalizer, source.SignMarshalizer, source.Hasher
		args.PubkeyConv, args.TxVersionChecker, args.ShardCoordinator = source.Converter, source.VersionChecker, source.Coordinator
		args.EconomicsFee, args.EnableEpochsHandler = source.FeeHandler, source.EnableEpochsHandler
		args.DRWAOriginalSource = source
	}
	return hk
}

// qualCWDirectHolderNode is that node with the regulated token registered and
// the signer seeded.
func qualCWDirectHolderNode(t *testing.T) *qualCWShard {
	t.Helper()
	n := qualCWRegister(t, qualCWNode(t, qualCWDirectHolderHooks()))
	qualCWSeedSigner(t, n)
	n.hk.begin(t)
	return n
}

// qualCWCustodyCases are the user-signed transactions of contract custody in
// both directions: into the contract (C01-C03) and out of it (C04 back to
// the signer, and S01-S04 to another user or contract), all signed by the
// user and processed by the transaction processor.
func qualCWCustodyCases() []qualCWScenario {
	cases := qualCWCustodyScenarios()
	for _, scenario := range qualCWScenarios() {
		if scenario.tx != nil && scenario.Families[0] == "R01" {
			cases = append(cases, scenario)
		}
	}
	return cases
}

// TestQualClaudeSP221225WasmDirectHolderRouteContractCustody: on the node
// whose processors carry the direct-holder route as the factory wires it,
// the route is live (it selects a user-to-user regulated transfer) and does
// not take a contract endpoint (directHolderNativeOwner.go L148,
// L163); every user-signed regulated transfer into or out of a contract
// is refused by the existing admission, the refusal reaches the signer (or
// the contract's callback for the asynchronous call), no position moves and
// the committed root equals a twin's given only the sender's native nonce and
// fee (plus, for the asynchronous call, exactly the callback record).
func TestQualClaudeSP221225WasmDirectHolderRouteContractCustody(t *testing.T) {
	for _, scenario := range qualCWCustodyCases() {
		scenario := scenario
		t.Run(scenario.Name, func(t *testing.T) {
			a, twin := qualCWDirectHolderNode(t), qualCWDirectHolderNode(t)
			startA, err := a.store.RootHash()
			require.NoError(t, err)
			startTwin, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, startA, startTwin)
			selector, ok := a.scrs.(qualCWOriginalSelector)
			require.True(t, ok, "the factory's processor proxy exposes the route's selector")
			holder := &transaction.Transaction{Nonce: a.nonce(qualCWUser1), Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: bytes.Clone(qualCWUser2),
				GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1,
				Data: []byte(core.BuiltInFunctionESDTTransfer + "@" + qualCWArgs([]byte(qualCWRegulated), big.NewInt(5).Bytes()))}
			require.True(t, selector.SelectDRWADirectHolderOriginal(holder), "the route is installed and selects a regulated user-to-user transfer")
			tx := scenario.tx(a, qualCWRegulated)
			require.False(t, selector.SelectDRWADirectHolderOriginal(tx), "the route does not take a contract endpoint")

			before := a.balances()
			nonce, egld := a.nonce(qualCWUser1), a.egld(qualCWUser1)
			step := a.execute(scenario.Name, tx)
			t.Logf("CUSTODY %s code=%s err=%q results=%d logs=%d", scenario.Name, step.Code, step.Err, len(step.Results), len(step.Logs))
			for _, line := range step.Logs {
				t.Logf("CUSTODY_LOG %s %s", scenario.Name, qualCWReadableLog(line))
			}
			if step.Err != "" {
				// The native outcome of a failed user built-in: the transaction
				// is kept with its gas consumed, never a block-level error
				// (process/block/preprocess/transactions.go L1381-L1390).
				require.Equal(t, process.ErrFailedTransaction.Error(), step.Err)
			}
			require.Equal(t, before, a.balances(), "no regulated position moved into or out of a contract")
			for _, result := range a.results {
				if failed, isTx := result.(*transaction.Transaction); isTx {
					// The failed original itself, given to the processor's
					// bad-transaction forwarder (the native failed-builtin path).
					require.Equal(t, process.ErrFailedTransaction.Error(), step.Err)
					require.Equal(t, tx, failed)
					continue
				}
				scr, isSCR := result.(*smartContractResult.SmartContractResult)
				require.True(t, isSCR, "%T", result)
				require.False(t, bytes.Equal(scr.RcvAddr, qualCWUser2), scenario.Name)
				require.False(t, bytes.Equal(scr.RcvAddr, a.c2), scenario.Name)
				require.False(t, bytes.HasPrefix(scr.Data, []byte(scenario.Function+"@")), "%s emitted %q", scenario.Name, scr.Data)
			}
			require.Equal(t, nonce+1, a.nonce(qualCWUser1))
			fee := new(big.Int).Sub(egld, a.egld(qualCWUser1))
			require.Positive(t, fee.Sign())
			require.LessOrEqual(t, fee.Uint64(), qualCWGasLimit*qualCWGasPrice)
			twin.applySender(t, nonce+1, a.egld(qualCWUser1))
			if strings.HasPrefix(scenario.Name, "S04_") {
				require.Equal(t, vmcommon.Ok.String(), step.Code)
				code, message := a.lastCallback(t)
				require.NotEqual(t, []byte{0}, code)
				require.Contains(t, string(message), qualCWRefusalText)
				twin.commit()
				qualCWRequireOnlyCallbackRecord(t, a, twin, qualCWRefusalText)
				return
			}
			require.NotEqual(t, vmcommon.Ok.String(), step.Code)
			require.True(t, qualCWRefusalReached(a, qualCWUser1), "the refusal reaches the signer")
			twinRoot, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, step.Root, hex.EncodeToString(twinRoot), "only the sender's native accounting differs")
			twin.commit()
			committedA, err := a.store.RootHash()
			require.NoError(t, err)
			committedTwin, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, committedA, committedTwin)
		})
	}
}

// TestQualClaudeSP221225WasmDirectHolderCustodyOrdinaryEqualsNative: on the
// same node, the ordinary custody scenarios and the round-one ordinary
// transcript equal the node without DRWA, roots aside (the registry member);
// the node without DRWA is compared with upstream 5123176d1f by
// TestQualClaudeSP221225WasmCustodyOrdinaryPortable and
// TestQualClaudeSP221225WasmOrdinaryPortable.
func TestQualClaudeSP221225WasmDirectHolderCustodyOrdinaryEqualsNative(t *testing.T) {
	native := qualCWNode(t, qualCWHooks{})
	qualCWSeedSigner(t, native)
	enforced := qualCWDirectHolderNode(t)
	expected := append(qualCWCustodyOrdinaryTranscript(t, native), qualCWOrdinaryTranscript(t, native)...)
	actual := append(qualCWCustodyOrdinaryTranscript(t, enforced), qualCWOrdinaryTranscript(t, enforced)...)
	require.Len(t, actual, len(expected))
	for i := range expected {
		expected[i].Root, actual[i].Root = "", ""
		require.Equal(t, expected[i], actual[i], expected[i].Name)
	}
	t.Logf("QUAL_CW_DIRECT_HOLDER_ORDINARY_TRANSCRIPT_ROOTLESS=%s", qualCWJSON(t, actual))
}

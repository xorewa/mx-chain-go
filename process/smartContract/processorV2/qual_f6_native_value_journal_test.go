package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/stateAccesses"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This is ordinary native payment/return application accounting, not a DRWA
// terminal receipt. The VM output and header scope are local synthetic inputs;
// the SCR construction, account journal, result application, state-access
// attribution, serialization and committed trie readback are native owners.
// Neither the state-access export nor a completion log authenticates a
// regulated effect, a source debit, a final header or a lawful refund.
func TestQualF6NativeOrdinaryValueJournal(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	caller, beneficiary := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	caller[31], beneficiary[31] = 0, 0
	contract := make([]byte, 32)
	contract[9], contract[31] = 5, 1
	shards := func(self uint32) *testscommon.ShardsCoordinatorMock {
		return &testscommon.ShardsCoordinatorMock{
			SelfIDCalled:    func() uint32 { return self },
			ComputeIdCalled: func(addr []byte) uint32 { return uint32(addr[len(addr)-1]) },
		}
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixCorrectSmallIntAndGasLimitsFlag)
	original := &transaction.Transaction{
		SndAddr: caller, RcvAddr: contract, Value: big.NewInt(7), GasPrice: 1, GasLimit: 5000,
	}
	originalHash, err := core.CalculateHash(codec, hasher, original)
	require.NoError(t, err)

	sourceArgs := createMockSmartContractProcessorArguments()
	sourceArgs.ArgsParser = smartContract.NewArgumentParser()
	sourceArgs.Marshalizer, sourceArgs.Hasher = codec, hasher
	sourceArgs.EnableEpochsHandler, sourceArgs.ShardCoordinator = flags, shards(1)
	source, err := NewSmartContractProcessorV2(sourceArgs)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		target []byte
	}{{"application payment", beneficiary}, {"return to original caller", caller}} {
		t.Run(tc.name, func(t *testing.T) {
			outputAccount := &vmcommon.OutputAccount{Address: tc.target, BalanceDelta: big.NewInt(7),
				OutputTransfers: []vmcommon.OutputTransfer{{Index: 1, Value: big.NewInt(7), CallType: vmData.DirectCall}},
			}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, OutputAccounts: map[string]*vmcommon.OutputAccount{string(tc.target): outputAccount}}
			callback, results := source.createSmartContractResults(&vmcommon.VMInput{CallType: vmData.DirectCall}, output, outputAccount, original, originalHash)
			require.False(t, callback)
			require.Len(t, results, 1)
			scr := results[0].result.(*smartContractResult.SmartContractResult)
			require.Equal(t, contract, scr.SndAddr)
			require.Equal(t, tc.target, scr.RcvAddr)
			require.Equal(t, caller, scr.OriginalSender)
			require.Equal(t, originalHash, scr.OriginalTxHash)
			require.Equal(t, originalHash, scr.PrevTxHash)
			require.Equal(t, big.NewInt(7), scr.Value)
			scrHash, err := core.CalculateHash(codec, hasher, scr)
			require.NoError(t, err)

			type observation struct {
				before, after, stored []byte
				journal               int
				logs                  []*vmcommon.LogEntry
			}
			var ordinary []observation
			for _, v2 := range []bool{false, true} {
				trieDB, accessDB := testscommon.NewMemDbMock(), testscommon.NewMemDbMock()
				storage := &storageManager.StorageManagerStub{GetCalled: trieDB.Get, PutCalled: trieDB.Put,
					GetFromCurrentEpochCalled: trieDB.Get, GetIdentifierCalled: trieDB.GetIdentifier, GetStateStatsHandlerCalled: trieDB.GetStateStatsHandler}
				storer, err := stateAccesses.NewStateAccessesStorer(&storageMock.StorerStub{PutCalled: accessDB.Put, GetCalled: accessDB.Get}, codec)
				require.NoError(t, err)
				collector, err := stateAccesses.NewCollector(storer, stateAccesses.WithCollectWrite(), stateAccesses.WithAccountChanges())
				require.NoError(t, err)
				newStore := func(c state.StateAccessesCollector) *state.AccountsDB {
					tr, e := trie.NewTrie(storage, codec, hasher, flags, 5)
					require.NoError(t, e)
					creator, e := factory.NewAccountCreator(factory.ArgsAccountCreator{Hasher: hasher, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: c})
					require.NoError(t, e)
					store, e := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hasher, Marshaller: codec, AccountFactory: creator,
						StateAccessesCollector: c, StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
						SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), AddressConverter: testscommon.NewPubkeyConverterMock(32)})
					require.NoError(t, e)
					return store
				}
				store := newStore(collector)
				acc, err := store.LoadAccount(tc.target)
				require.NoError(t, err)
				holder := acc.(state.UserAccountHandler)
				require.NoError(t, holder.AddToBalance(big.NewInt(13)))
				holder.IncreaseNonce(2)
				require.NoError(t, holder.SaveKeyValue([]byte("ordinary"), []byte("unchanged")))
				require.NoError(t, store.SaveAccount(holder))
				// The ordinary source debit is supplied as a labelled
				// pending-value premise, not executed or authenticated here:
				// caller started with 20, beneficiary 13, and 7 is in flight.
				// Both local accounts therefore hold 13 before result application.
				other := caller
				if bytes.Equal(tc.target, caller) {
					other = beneficiary
				}
				counterpart, err := store.LoadAccount(other)
				require.NoError(t, err)
				otherHolder := counterpart.(state.UserAccountHandler)
				require.NoError(t, otherHolder.AddToBalance(big.NewInt(13)))
				require.NoError(t, store.SaveAccount(otherHolder))
				require.Equal(t, big.NewInt(33), new(big.Int).Add(
					new(big.Int).Add(holder.GetBalance(), otherHolder.GetBalance()), original.Value))
				before, err := store.Commit()
				require.NoError(t, err)
				require.Zero(t, store.JournalLen())

				// Use the existing actual result processor with ordinary
				// routing/payability fixtures, not a new admission path.
				args := createMockSmartContractProcessorArguments()
				args.AccountsDB, args.ArgsParser = store, smartContract.NewArgumentParser()
				args.Marshalizer, args.Hasher = codec, hasher
				args.EnableEpochsHandler, args.ShardCoordinator = flags, shards(0)
				args.EnableRoundsHandler = &testscommon.EnableRoundsHandlerStub{}
				args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.MoveBalance, process.MoveBalance, false
				}}
				args.BlockChainHook = &testscommon.BlockChainHookStub{IsPayableCalled: func(from, to []byte) (bool, error) {
					require.Equal(t, scr.SndAddr, from)
					require.Equal(t, scr.RcvAddr, to)
					return true, nil
				}}
				obs := observation{before: before}
				args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(key []byte, item data.TransactionHandler, logs []*vmcommon.LogEntry) error {
					require.Equal(t, scrHash, key)
					require.Equal(t, scr, item)
					require.Len(t, logs, 1)
					require.Equal(t, tc.target, logs[0].Address)
					require.Equal(t, [][]byte{originalHash}, logs[0].Topics)
					obs.logs = append(obs.logs, logs...)
					return nil
				}}
				var consumer interface {
					ProcessSmartContractResult(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
				}
				if v2 {
					consumer, err = NewSmartContractProcessorV2(args)
				} else {
					consumer, err = smartContract.NewSmartContractProcessor(args)
				}
				require.NoError(t, err)
				header := hasher.Compute("ordinary local execution scope")
				collector.BeginExecution(header)
				code, err := consumer.ProcessSmartContractResult(scr)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
				obs.journal = store.JournalLen()
				require.Positive(t, obs.journal)
				require.Len(t, obs.logs, 1)
				obs.after, err = store.Commit()
				require.NoError(t, err)
				require.NotEqual(t, obs.before, obs.after)
				collector.EndExecution(header)
				retained, err := collector.TakeStateAccessesForHeader(header, obs.after)
				require.NoError(t, err)
				require.Len(t, retained, 1)
				entry := retained[string(scrHash)]
				require.NotNil(t, entry)
				require.Len(t, entry.StateAccess, 1)
				write := entry.StateAccess[0]
				require.Equal(t, scrHash, write.TxHash)
				require.Equal(t, tc.target, write.MainTrieKey)
				require.Equal(t, stateChange.Write, write.Type)
				require.Equal(t, stateChange.SaveAccount, write.Operation)
				require.Equal(t, stateChange.AddAccountChange(stateChange.NoChange, stateChange.BalanceChanged), write.AccountChanges)
				encodedAccount := &accounts.UserAccountData{}
				require.NoError(t, codec.Unmarshal(encodedAccount, write.MainTrieVal))
				require.Equal(t, big.NewInt(20), encodedAccount.Balance)
				require.EqualValues(t, 2, encodedAccount.Nonce)

				// Read the native serialized state-access export and recreate
				// the committed account store. Its origin hash is a different
				// identity; the observation is attributed to the actual SCR.
				obs.stored, err = accessDB.Get(scrHash)
				require.NoError(t, err)
				persisted := &stateChange.StateAccesses{}
				require.NoError(t, codec.Unmarshal(persisted, obs.stored))
				require.Equal(t, entry, persisted)
				_, err = accessDB.Get(originalHash)
				require.Error(t, err, "no original execution evidence in this fixture")
				reopened := newStore(stateDisabled.NewDisabledStateAccessesCollector())
				require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(obs.after)))
				acc, err = reopened.GetExistingAccount(tc.target)
				require.NoError(t, err)
				readHolder := acc.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(20), readHolder.GetBalance())
				require.EqualValues(t, 2, readHolder.GetNonce())
				// Exact native readback of both local positions. Only the
				// named payment/return recipient gains the pending quantity.
				readOther, err := reopened.GetExistingAccount(other)
				require.NoError(t, err)
				otherBalance := readOther.(state.UserAccountHandler).GetBalance()
				require.Equal(t, big.NewInt(13), otherBalance)
				require.Equal(t, big.NewInt(33), new(big.Int).Add(readHolder.GetBalance(), otherBalance))
				value, _, err := readHolder.RetrieveValue([]byte("ordinary"))
				require.NoError(t, err)
				require.Equal(t, []byte("unchanged"), value)
				root, err := reopened.RootHash()
				require.NoError(t, err)
				require.Equal(t, obs.after, root)
				require.Zero(t, reopened.JournalLen())
				ordinary = append(ordinary, obs)
			}
			require.Equal(t, ordinary[0], ordinary[1], "legacy and V2 ordinary native application agree")
		})
	}
}

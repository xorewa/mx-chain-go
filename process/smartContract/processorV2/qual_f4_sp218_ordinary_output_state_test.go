package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Apply successful ordinary VM outputs to the real native account store.
// The fixture is inert metadata: no deploy or upgrade transaction is executed.
func TestQualF4SP218OrdinaryOutputStateReadback(t *testing.T) {
	owner := bytes.Repeat([]byte{0x24}, 32)
	owner[31] = 0
	contract := make([]byte, 32)
	contract[8], contract[10] = 5, 7
	require.True(t, core.IsSmartContractAddress(contract))
	require.False(t, core.IsSmartContractAddress(owner))
	key := []byte("ordinary-setting")
	db := qualPartialsR01Accounts(t)
	args := createMockSmartContractProcessorArguments()
	args.AccountsDB = db
	args.Hasher = blake2b.NewBlake2b()
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
	args.ShardCoordinator = shards
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: owner, RcvAddr: contract, Value: big.NewInt(0), GasLimit: 10000, GasPrice: 2}
	txHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	codeV1 := []byte("ordinary inert metadata v1")
	codeV2 := []byte("ordinary inert metadata v2")
	metadataV1 := (&vmcommon.CodeMetadata{Upgradeable: true}).ToBytes()
	metadataV2 := (&vmcommon.CodeMetadata{Upgradeable: true, Readable: true}).ToBytes()

	for _, stage := range []struct {
		label                  string
		code, metadata, value  []byte
		nonce                  uint64
		identifier             string
		wantCode, wantMetadata []byte
	}{
		{"initial", codeV1, metadataV1, []byte("one"), 1, core.SCDeployIdentifier, codeV1, metadataV1},
		{"regular", nil, nil, []byte("two"), 2, "", codeV1, metadataV1},
		{"upgrade", codeV2, metadataV2, []byte("three"), 3, core.SCUpgradeIdentifier, codeV2, metadataV2},
		{"unchanged-code", codeV2, metadataV2, []byte("four"), 3, "", codeV2, metadataV2},
	} {
		t.Run(stage.label, func(t *testing.T) {
			outputAccount := &vmcommon.OutputAccount{
				Address: contract, Nonce: stage.nonce, BalanceDelta: big.NewInt(0),
				Code: stage.code, CodeMetadata: stage.metadata, CodeDeployerAddress: owner,
				StorageUpdates: map[string]*vmcommon.StorageUpdate{
					string(key): {Offset: key, Data: stage.value, Written: true},
				},
			}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, OutputAccounts: map[string]*vmcommon.OutputAccount{string(contract): outputAccount}}
			processor := NewVMOutputAccountsProcessor(sc, &vmcommon.VMInput{CallType: vmData.DirectCall}, output, tx, txHash)
			createdAsync, results, err := processor.Run()
			require.NoError(t, err)
			require.False(t, createdAsync)
			require.Empty(t, results)
			root, err := db.Commit()
			require.NoError(t, err)
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			loaded, err := db.GetExistingAccount(contract)
			require.NoError(t, err)
			account := loaded.(state.UserAccountHandler)
			require.Equal(t, owner, account.GetOwnerAddress())
			require.Equal(t, stage.wantMetadata, account.GetCodeMetadata())
			require.Equal(t, stage.wantCode, db.GetCode(account.GetCodeHash()))
			require.Equal(t, args.Hasher.Compute(string(stage.wantCode)), account.GetCodeHash())
			require.Equal(t, stage.nonce, account.GetNonce())
			require.Equal(t, big.NewInt(0), account.GetBalance())
			value, _, err := account.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, stage.value, value)
			if stage.identifier == "" {
				require.Empty(t, output.Logs)
				return
			}
			require.Len(t, output.Logs, 1)
			require.Equal(t, []byte(stage.identifier), output.Logs[0].Identifier)
			require.Equal(t, contract, output.Logs[0].Address)
			require.Equal(t, [][]byte{contract, owner, account.GetCodeHash()}, output.Logs[0].Topics)
		})
	}
}

// Native developer-reward allocation uses the receiving shard's ordinary
// account store. Remote output gas is reserved in the source calculation,
// but no remote reward account is created on the local shard.
func TestQualF4SP218OrdinaryDeveloperRewardPersistence(t *testing.T) {
	for _, isSCR := range []bool{false, true} {
		t.Run(map[bool]string{false: "transaction", true: "result"}[isSCR], func(t *testing.T) {
			address := func(id, shard byte) []byte {
				a := make([]byte, 32)
				a[8], a[10], a[31] = 5, id, shard
				require.True(t, core.IsSmartContractAddress(a))
				return a
			}
			main, local, remote := address(1, 0), address(2, 0), address(3, 1)
			sender := bytes.Repeat([]byte{0x27}, 32)
			sender[31] = 0
			db := qualPartialsR01Accounts(t)
			for _, a := range [][]byte{main, local} {
				account, err := db.LoadAccount(a)
				require.NoError(t, err)
				u := account.(state.UserAccountHandler)
				require.NoError(t, u.AddToBalance(big.NewInt(50)))
				u.AddToDeveloperReward(big.NewInt(3))
				require.NoError(t, db.SaveAccount(u))
			}
			initialRoot, err := db.Commit()
			require.NoError(t, err)
			args := createMockSmartContractProcessorArguments()
			args.AccountsDB = db
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.ComputeIdCalled = func(a []byte) uint32 { return uint32(a[31]) }
			args.ShardCoordinator = shards
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				DeveloperPercentageCalled: func() float64 { return 0.25 },
				ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 10 },
				ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
					return core.SafeMul(tx.GetGasPrice(), gas)
				},
			}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			var tx data.TransactionHandler = &transaction.Transaction{SndAddr: sender, RcvAddr: main, Value: big.NewInt(0), GasLimit: 200, GasPrice: 4}
			if isSCR {
				tx = &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: main, Value: big.NewInt(0), GasLimit: 200, GasPrice: 4}
			}
			out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 30, OutputAccounts: map[string]*vmcommon.OutputAccount{
				string(main):   {Address: main},
				string(local):  {Address: local, GasUsed: 20, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 15, GasLocked: 5}}},
				string(remote): {Address: remote, GasUsed: 11, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 7, GasLocked: 3}}},
			}}
			require.NoError(t, sc.updateDeveloperRewards(tx, out, 5))
			root, err := db.Commit()
			require.NoError(t, err)
			require.NotEqual(t, initialRoot, root)
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			// (200 - 30 - 5 - 15 - 5 - 20 - 7 - 3 - 11) = 104.
			// Native transactions additionally spend 10 move-balance gas.
			// Processing price 4 times 25% gives one unit per rewarded gas.
			wantMain := int64(104)
			if !isSCR {
				wantMain -= 10
			}
			for _, item := range []struct {
				a      []byte
				reward int64
			}{{main, 3 + wantMain}, {local, 23}} {
				a, err := db.GetExistingAccount(item.a)
				require.NoError(t, err)
				u := a.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(item.reward), u.GetDeveloperReward())
				require.Equal(t, big.NewInt(50), u.GetBalance())
			}
			_, err = db.GetExistingAccount(remote)
			require.ErrorIs(t, err, state.ErrAccNotFound)
		})
	}
}

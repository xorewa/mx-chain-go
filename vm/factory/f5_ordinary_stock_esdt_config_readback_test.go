package factory

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	commonfactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	processfactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmprocess "github.com/multiversx/mx-chain-go/vm/process"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Actual shipped typed stock configuration -> stock epoch/gas notifier ->
// native standalone ordinary system factory -> public read-only config view.
// No token operation or configuration writer is invoked. The two complete
// retained records are the explicit detached positive model fixtures, not
// an actual deployment, setting change, or evidence of authority.
func TestF5OrdinaryStockESDTConfigProjection(t *testing.T) {
	dir := filepath.Join("..", "..", "cmd", "node", "config")
	cfg, err := common.LoadSystemSmartContractsConfig(filepath.Join(dir, "systemSmartContractsConfig.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(dir, "enableEpochs.toml"))
	require.NoError(t, err)
	mainCfg, err := common.LoadMainConfig(filepath.Join(dir, "config.toml"))
	require.NoError(t, err)
	economicsCfg, err := common.LoadEconomicsConfig(filepath.Join(dir, "economics.toml"))
	require.NoError(t, err)
	total, ok := new(big.Int).SetString(economicsCfg.GlobalSettings.GenesisTotalSupply, 10)
	require.True(t, ok)
	require.Positive(t, total.Sign())
	addressConverter, err := commonfactory.NewPubkeyConverter(mainCfg.AddressPubkeyConverter)
	require.NoError(t, err)

	// Independently reviewed SP2-17 ordinary config model anchors; raw legacy
	// display text is kept opaque. Its two equal public outputs do not prove
	// whether the native persisted record was absent or present.
	display, err := hex.DecodeString("6572643166706b6367656c3467636d68387a717164743034337966636e35747978383337336b67367132716d6b787a75346471616d633073777473363563")
	require.NoError(t, err)
	baseCost, err := hex.DecodeString("4563918244f40000")
	require.NoError(t, err)
	distinctCost, err := hex.DecodeString("8ac7230489e80000")
	require.NoError(t, err)
	require.Equal(t, display, []byte(cfg.ESDTSystemSCConfig.OwnerAddress))
	require.Equal(t, "5000000000000000000", cfg.ESDTSystemSCConfig.BaseIssuingCost)
	require.Equal(t, uint32(1), epochCfg.EnableEpochs.ESDTEnableEpoch)
	require.Equal(t, []config.GasScheduleByEpochs{{StartEpoch: 0, FileName: "gasScheduleV9.toml"}}, epochCfg.GasSchedule.GasScheduleByEpochs)

	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochs)
	require.NoError(t, err)
	schedule, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: epochCfg.GasSchedule, ConfigDir: filepath.Join(dir, "gasSchedules"),
		EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(schedule.UnRegisterAll)
	epochs.CheckEpoch(&block.Header{Epoch: 1})
	require.True(t, flags.IsFlagEnabled(common.ESDTFlag))
	stockGas := schedule.LatestGasScheduleCopy()
	require.Equal(t, uint64(50000000), stockGas[common.MetaChainSystemSCsCost]["ESDTOperations"])

	type fixture struct {
		name   string
		record *systemSmartContracts.ESDTConfig
		want   [][]byte
		db     *state.AccountsDB
		root   []byte
		raw    []byte
		system vmcommon.VMExecutionHandler
		reads  int
	}
	makeRecord := func(cost []byte, min, max uint32) *systemSmartContracts.ESDTConfig {
		return &systemSmartContracts.ESDTConfig{
			OwnerAddress: bytes.Clone(display), BaseIssuingCost: new(big.Int).SetBytes(cost),
			MinTokenNameLength: min, MaxTokenNameLength: max,
		}
	}
	fixtures := []*fixture{
		{name: "A", want: [][]byte{display, baseCost, {10}, {20}}},
		{name: "B", record: makeRecord(baseCost, 10, 20), want: [][]byte{display, baseCost, {10}, {20}}},
		{name: "C", record: makeRecord(distinctCost, 11, 19), want: [][]byte{display, distinctCost, {11}, {19}}},
	}

	codec := &marshal.GogoProtoMarshalizer{}
	for _, f := range fixtures {
		store := integrationtests.CreateMemUnit()
		writer := integrationtests.CreateAccountsDB(store, flags)
		t.Cleanup(func() { require.NoError(t, writer.Close()) })
		account, err := writer.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.NoError(t, user.AddToBalance(big.NewInt(1)))
		if f.record != nil {
			f.raw, err = codec.Marshal(f.record)
			require.NoError(t, err)
			require.NotEmpty(t, f.raw)
			require.NoError(t, user.SaveKeyValue([]byte("esdtConfig"), f.raw))
		}
		require.NoError(t, writer.SaveAccount(account))
		f.root, err = writer.Commit()
		require.NoError(t, err)

		f.db = integrationtests.CreateAccountsDB(store, flags)
		require.NoError(t, f.db.RecreateTrie(holders.NewDefaultRootHashesHolder(f.root)))
		t.Cleanup(func() { require.NoError(t, f.db.Close()) })
		host, err := systemSmartContracts.NewVMContext(systemSmartContracts.VMContextArgs{
			BlockChainHook: &mock.BlockChainHookStub{
				GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
					require.Equal(t, core.ESDTSCAddress, address)
					require.Equal(t, []byte("esdtConfig"), key)
					f.reads++
					native, getErr := f.db.GetExistingAccount(address)
					require.NoError(t, getErr)
					raw, depth, readErr := native.(state.UserAccountHandler).RetrieveValue(key)
					// The no-configuration case has an absent ordinary value by premise.
					// Return the actual retained bytes; no override or protected data.
					if f.record == nil {
						require.Empty(t, raw)
						require.ErrorIs(t, readErr, state.ErrNilTrie)
						return nil, depth, nil
					}
					require.NoError(t, readErr)
					require.Equal(t, f.raw, raw)
					return bytes.Clone(raw), depth, nil
				},
			},
			CryptoHook: hooks.NewVMCryptoHook(), InputParser: parsers.NewCallArgsParser(),
			ValidatorAccountsDB: &stateMock.AccountsStub{}, UserAccountsDB: f.db,
			ChanceComputer: &mock.RaterMock{}, EnableEpochsHandler: flags,
		})
		require.NoError(t, err)
		args := createMockNewSystemScFactoryArgs()
		args.SystemEI = host
		args.SystemSCConfig = cfg
		args.GasSchedule = schedule
		args.EnableEpochsHandler = flags
		args.AddressPubKeyConverter = addressConverter
		args.Marshalizer = codec
		args.Economics = &economicsmocks.EconomicsHandlerMock{GenesisTotalSupplyCalled: func() *big.Int { return new(big.Int).Set(total) }}
		native, err := NewSystemSCFactory(args)
		require.NoError(t, err)
		container, err := native.Create()
		require.NoError(t, err)
		readOnly, err := NewReadOnlySCContainer(container)
		require.NoError(t, err)
		ordinary, err := container.Get(vm.ESDTSCAddress)
		require.NoError(t, err)
		observed, err := readOnly.Get(vm.ESDTSCAddress)
		require.NoError(t, err)
		require.Same(t, ordinary, observed)
		require.True(t, observed.CanUseContract())
		f.system, err = vmprocess.NewSystemVM(vmprocess.ArgsNewSystemVM{
			SystemEI: host, SystemContracts: readOnly, VmType: processfactory.SystemVirtualMachine, GasSchedule: schedule,
		})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.system.Close()) })
	}

	read := func(f *fixture) *vmcommon.VMOutput {
		before := f.reads
		out, err := f.system.RunSmartContractCall(&vmcommon.ContractCallInput{
			VMInput:       vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{1}, 32), CallValue: big.NewInt(0), GasProvided: 100000000},
			RecipientAddr: bytes.Clone(vm.ESDTSCAddress), Function: "getContractConfig",
		})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.Empty(t, out.ReturnMessage)
		require.Equal(t, f.want, out.ReturnData)
		require.Equal(t, uint64(50000000), out.GasRemaining)
		require.Empty(t, out.Logs)
		for _, account := range out.OutputAccounts {
			require.Empty(t, account.StorageUpdates)
			require.Zero(t, account.BalanceDelta.Sign())
		}
		require.Equal(t, before+1, f.reads)
		after, err := f.db.RootHash()
		require.NoError(t, err)
		require.Equal(t, f.root, after)
		require.Zero(t, f.db.JournalLen())
		require.Equal(t, stockGas, schedule.LatestGasScheduleCopy())
		return out
	}

	// All finite two-per-snapshot read orderings from the independent model;
	// actual cold native stores remain unchanged between read calls.
	orders, calls := 0, 0
	firstOutputs := make(map[string]*vmcommon.VMOutput)
	var visit func([]int, [3]int)
	visit = func(prefix []int, count [3]int) {
		if len(prefix) == 6 {
			orders++
			for _, idx := range prefix {
				f := fixtures[idx]
				observed := read(f)
				if first, ok := firstOutputs[f.name]; ok {
					require.Equal(t, first, observed, "snapshot %s, order %v", f.name, prefix)
				} else {
					firstOutputs[f.name] = observed
				}
				calls++
			}
			return
		}
		for i := range fixtures {
			if count[i] < 2 {
				next := count
				next[i]++
				visit(append(append([]int(nil), prefix...), i), next)
			}
		}
	}
	visit(nil, [3]int{})
	require.Equal(t, 90, orders)
	require.Equal(t, 540, calls)
	for _, f := range fixtures {
		require.Equal(t, 180, f.reads)
	}
	require.Equal(t, firstOutputs["A"], firstOutputs["B"])
	distinct := *firstOutputs["C"]
	distinct.ReturnData = firstOutputs["A"].ReturnData
	require.Equal(t, firstOutputs["A"], &distinct, "only the three configured data fields differ")
	t.Logf("ordinary exact model: %d interleavings, %d native read-only calls, 180 each", orders, calls)
}

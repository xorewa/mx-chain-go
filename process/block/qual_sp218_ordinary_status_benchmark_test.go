package block

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmFactory "github.com/multiversx/mx-chain-go/vm/factory"
	vmMock "github.com/multiversx/mx-chain-go/vm/mock"
	vmProcess "github.com/multiversx/mx-chain-go/vm/process"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
)

type ordinaryBenchmarkClassifier struct{}

func (c *ordinaryBenchmarkClassifier) IsInterfaceNil() bool { return c == nil }
func (*ordinaryBenchmarkClassifier) ValidateAccounts(state.AccountsAdapter, state.AccountsAdapter) error {
	return nil
}
func (*ordinaryBenchmarkClassifier) WithTokenClassification(_ state.AccountsAdapter, _ []byte, execute func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	return execute(false)
}

var ordinaryPresenceResult bool

// Compare the healthy existing owner lookups on the same native VM and block
// container, with and without an ordinary-only classifier test dependency.
// This measures local accessor overhead, not node throughput or admission.
func BenchmarkQualSP218OrdinaryStatusLookups(b *testing.B) {
	for _, tc := range []struct {
		name       string
		configured bool
	}{{"disabled", false}, {"enabled", true}} {
		b.Run(tc.name, func(b *testing.B) {
			accounts := &stateMock.AccountsStub{}
			args := systemSmartContracts.VMContextArgs{
				BlockChainHook: &vmMock.BlockChainHookStub{}, CryptoHook: hooks.NewVMCryptoHook(),
				InputParser: parsers.NewCallArgsParser(), UserAccountsDB: accounts, ValidatorAccountsDB: accounts,
				ChanceComputer: &vmMock.RaterMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
			}
			if tc.configured {
				args.DRWAClassifier = &ordinaryBenchmarkClassifier{}
			}
			ctx, err := systemSmartContracts.NewVMContext(args)
			if err != nil {
				b.Fatal(err)
			}
			sc := vmFactory.NewSystemSCContainer()
			if err = ctx.SetSystemSCContainer(sc); err != nil {
				b.Fatal(err)
			}
			runtime, err := vmProcess.NewSystemVM(vmProcess.ArgsNewSystemVM{
				SystemEI: ctx, SystemContracts: sc, VmType: factory.SystemVirtualMachine,
				GasSchedule: testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
					"BaseOpsAPICost": {"AsyncCallStep": 1000, "AsyncCallbackGasLock": 3000},
				}),
			})
			if err != nil {
				b.Fatal(err)
			}
			container := containers.NewVirtualMachinesContainer()
			if err = container.Add(factory.SystemVirtualMachine, runtime); err != nil {
				b.Fatal(err)
			}
			bp := &baseProcessor{vmContainer: container, drwaStateOwnerExclusive: tc.configured}
			if runtime.DRWANativeCallConfigured() != tc.configured || bp.drwaExecutionError() != nil {
				b.Fatal("ordinary owner lookup result changed")
			}
			b.Run("classifier_presence", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					ordinaryPresenceResult = runtime.DRWANativeCallConfigured()
				}
				if ordinaryPresenceResult != tc.configured {
					b.Fatal("presence result changed")
				}
			})
			b.Run("native_block_error", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if err := bp.drwaExecutionError(); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

package processing_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/processing"
	genesisMock "github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/transactionEvaluator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/stretchr/testify/require"
)

type r24NoHashCore struct{ factory.CoreComponentsHolder }

func (c r24NoHashCore) Hasher() hashing.Hasher { return nil }

type r24NoCurrentPool struct{ dataRetriever.PoolsHolder }

func (p r24NoCurrentPool) CurrentBlockTxs() dataRetriever.TransactionCacher { return nil }

type r24NoCurrentData struct{ factory.DataComponentsHolder }

func (d r24NoCurrentData) Datapool() dataRetriever.PoolsHolder {
	return r24NoCurrentPool{d.DataComponentsHolder.Datapool()}
}

type r24NoRoundsCore struct{ factory.CoreComponentsHolder }

func (c r24NoRoundsCore) EnableRoundsHandler() common.EnableRoundsHandler { return nil }

type r24NoVersionCore struct{ factory.CoreComponentsHolder }

func (c r24NoVersionCore) TxVersionChecker() process.TxVersionCheckerHandler { return nil }

func TestR24SimulatorCreationUnavailableDependencies(t *testing.T) {
	missingDNS := errors.New("synthetic DNS inventory unavailable")
	type specimen struct {
		name    string
		alter   func(*processing.ProcessComponentsFactoryArgs)
		trigger process.EpochStartTriggerHandler
		want    error
	}
	for _, id := range []uint32{2, core.MetachainShardId} {
		coordinator := mock.NewMultiShardsCoordinatorMock(3)
		coordinator.CurrentShard = id
		base := components.GetProcessComponentsFactoryArgs(coordinator)
		cases := []specimen{
			{"unavailable API accounts", func(args *processing.ProcessComponentsFactoryArgs) {
				s := factoryMock.NewStateComponentsMockFromRealComponent(args.State)
				s.AccountsAPI = nil
				args.State = s
			}, &testscommon.EpochStartTriggerStub{}, transactionEvaluator.ErrNilAccountsAdapter},
			{"unavailable hasher", func(args *processing.ProcessComponentsFactoryArgs) {
				args.CoreData = r24NoHashCore{args.CoreData}
			}, &testscommon.EpochStartTriggerStub{}, process.ErrNilHasher},
			{"unavailable epoch trigger", func(_ *processing.ProcessComponentsFactoryArgs) {}, nil, hooks.ErrNilEpochStartTriggerHandler},
			{"unavailable version checker", func(args *processing.ProcessComponentsFactoryArgs) {
				args.CoreData = r24NoVersionCore{args.CoreData}
			}, &testscommon.EpochStartTriggerStub{}, process.ErrNilTransactionVersionChecker},
			{"unavailable current transaction pool", func(args *processing.ProcessComponentsFactoryArgs) {
				args.Data = r24NoCurrentData{args.Data}
			}, &testscommon.EpochStartTriggerStub{}, process.ErrNilTxForCurrentBlockHandler},
			{"invalid crawler configuration", func(args *processing.ProcessComponentsFactoryArgs) {
				args.Config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{"not-a-valid-address"}
			}, &testscommon.EpochStartTriggerStub{}, nil},
		}
		if id == core.MetachainShardId {
			cases = append(cases, specimen{"invalid system contract price", func(args *processing.ProcessComponentsFactoryArgs) {
				copyConfig := *args.SystemSCConfig
				copyConfig.StakingSystemSCConfig.GenesisNodePrice = "not a number"
				args.SystemSCConfig = &copyConfig
			}, &testscommon.EpochStartTriggerStub{}, nil})
			cases = append(cases, specimen{"unavailable peer accounts", func(args *processing.ProcessComponentsFactoryArgs) {
				s := factoryMock.NewStateComponentsMockFromRealComponent(args.State)
				s.PeersAcc = nil
				args.State = s
			}, &testscommon.EpochStartTriggerStub{}, transactionEvaluator.ErrNilAccountsAdapter})
		} else {
			cases = append(cases, specimen{"unavailable round handler", func(args *processing.ProcessComponentsFactoryArgs) {
				args.CoreData = r24NoRoundsCore{args.CoreData}
			}, &testscommon.EpochStartTriggerStub{}, process.ErrNilEnableRoundsHandler})
			cases = append(cases, specimen{"unavailable DNS inventory", func(args *processing.ProcessComponentsFactoryArgs) {
				args.SmartContractParser = &genesisMock.SmartContractParserStub{
					GetDeployedSCAddressesCalled: func(_ string) (map[string]struct{}, error) { return nil, missingDNS },
				}
			}, &testscommon.EpochStartTriggerStub{}, missingDNS})
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				args := base
				c.alter(&args)
				pcf, err := processing.NewProcessComponentsFactory(args)
				require.NoError(t, err)
				evaluator, vmFactory, err := pcf.CreateAPITransactionEvaluator(c.trigger)
				if c.want != nil {
					require.ErrorIs(t, err, c.want)
				} else {
					require.Error(t, err)
				}
				require.True(t, check.IfNil(evaluator))
				require.True(t, check.IfNil(vmFactory))
			})
		}
	}
}

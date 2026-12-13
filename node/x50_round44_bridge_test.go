package node

import (
	"github.com/multiversx/mx-chain-core-go/core/closing"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	apiComp "github.com/multiversx/mx-chain-go/factory/api"
	"github.com/multiversx/mx-chain-go/process"
)

type x50ConsensusComponents struct {
	mainFactory.ConsensusComponentsHandler
	bootstrapper process.Bootstrapper
}

func (holder *x50ConsensusComponents) Bootstrapper() process.Bootstrapper { return holder.bootstrapper }

func X50CreateApiFacade(args *apiComp.ApiResolverArgs, server shared.UpgradeableHttpServerHandler) (closing.Closer, error) {
	current := &Node{
		coreComponents: args.CoreComponents, dataComponents: args.DataComponents,
		stateComponents: args.StateComponents, bootstrapComponents: args.BootstrapComponents,
		cryptoComponents: args.CryptoComponents, processComponents: args.ProcessComponents,
		statusCoreComponents: args.StatusCoreComponents, statusComponents: args.StatusComponents,
		consensusComponents: &x50ConsensusComponents{bootstrapper: args.Bootstrapper},
	}
	runner := &nodeRunner{configs: args.Configs}
	return runner.createApiFacade(current, server, args.GasScheduleNotifier, common.GetClosedUnbufferedChannel())
}

package nodesCoordinator

import (
	"errors"
	"github.com/multiversx/mx-chain-core-go/core"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/stretchr/testify/require"
)

type qualF3PersistFault struct {
	storage.Storer
	failure error
}

func (f *qualF3PersistFault) Put([]byte, []byte) error { return f.failure }

type qualF3LeavingFault struct {
	NodesCoordinatorHelper
	failure error
}

func (f *qualF3LeavingFault) ComputeAdditionalLeaving([]*state.ShardValidatorInfo) (map[uint32][]Validator, error) {
	return nil, f.failure
}

type qualF3ShuffleFault struct {
	NodesShuffler
	result  *ResUpdateNodes
	failure error
}

func (f *qualF3ShuffleFault) UpdateNodeLists(ArgsUpdateNodes) (*ResUpdateNodes, error) {
	return f.result, f.failure
}

func TestQualF3StrictNativeEpochPreparationFailures(t *testing.T) {
	fault := errors.New("controlled native preparation dependency failure")
	for _, name := range []string{"empty body", "same epoch nil body", "invalid validator", "leaving", "parameters", "shuffler", "invalid lists", "persist", "healthy"} {
		t.Run(name, func(t *testing.T) {
			args := createArguments()
			args.ValidatorInfoCacher = dataPool.NewCurrentEpochValidatorInfoPool()
			nc, err := NewIndexHashedNodesCoordinator(args)
			require.NoError(t, err)
			require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
			body := createBlockBodyFromNodesCoordinator(nc, 0, nc.validatorInfoCacher)
			header := &block.MetaBlock{Epoch: 1, PrevRandSeed: []byte("unit next epoch"), EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{}}}}
			switch name {
			case "empty body":
				body = nil
			case "same epoch nil body":
				header.Epoch = 0
				body = nil
			case "invalid validator":
				hash := []byte("controlled invalid validator input")
				nc.validatorInfoCacher.AddValidatorInfo(hash, &state.ShardValidatorInfo{})
				body = &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.PeerBlock, TxHashes: [][]byte{hash}}}}
			case "leaving":
				nc.nodesCoordinatorHelper = &qualF3LeavingFault{NodesCoordinatorHelper: nc.nodesCoordinatorHelper, failure: fault}
			case "parameters":
				nc.chainParametersHandler = &chainParameters.ChainParametersHandlerStub{ChainParametersForEpochCalled: func(uint32) (config.ChainParametersByEpochConfig, error) {
					return config.ChainParametersByEpochConfig{}, fault
				}}
			case "shuffler":
				nc.shuffler = &qualF3ShuffleFault{NodesShuffler: nc.shuffler, failure: fault}
			case "invalid lists":
				nc.shuffler = &qualF3ShuffleFault{NodesShuffler: nc.shuffler, result: &ResUpdateNodes{}}
			case "persist":
				nc.bootStorer = &qualF3PersistFault{Storer: nc.bootStorer, failure: fault}
			}
			err = nc.PrepareDRWAEpoch(header, body)
			switch name {
			case "healthy", "same epoch nil body":
				require.NoError(t, err)
			case "leaving", "parameters", "shuffler", "persist":
				require.ErrorIs(t, err, fault)
			default:
				require.Error(t, err)
			}
		})
	}
}

func TestQualF3EpochActionPersistenceFailure(t *testing.T) {
	args := createArguments()
	args.ChanStopNode = make(chan endProcess.ArgEndProcess, 1)
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	nc.nodesConfig[1] = nc.nodesConfig[0]
	nc.bootStorer = &qualF3PersistFault{Storer: nc.bootStorer, failure: errors.New("controlled native storage failure")}
	nc.EpochStartAction(&block.MetaBlock{Epoch: 1})
	require.Equal(t, "drwaExecutionFailure", (<-args.ChanStopNode).Reason)
}

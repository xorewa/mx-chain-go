package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportCore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/node/mock"
	nodeFactoryMock "github.com/multiversx/mx-chain-go/node/mock/factory"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR38StandardTokenShuffleProfileLifecycle(t *testing.T) {
	dir := t.TempDir()
	healthDir := filepath.Join(dir, "health")
	require.NoError(t, os.Mkdir(healthDir, 0700))
	cfg := &config.Configs{
		GeneralConfig: &config.Config{},
		FlagsConfig:   &config.ContextFlagsConfig{WorkingDir: dir},
	}
	cfg.GeneralConfig.Health.FolderPath = "health"
	runner := &nodeRunner{configs: cfg}
	cfg.GeneralConfig.Debug.ShuffleOut = config.ShuffleOutDebugConfig{CallGCWhenShuffleOut: true, ExtraPrintsOnShuffleOut: true, DoProfileOnShuffleOut: true}
	runner.shuffleOutStatsAndGC()
	files, err := os.ReadDir(healthDir)
	require.NoError(t, err)
	require.Empty(t, files, "health disabled")
	cfg.FlagsConfig.UseHealthService = true
	runner.shuffleOutStatsAndGC()
	files, err = os.ReadDir(healthDir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Contains(t, files[0].Name(), "softrestart")
	info, err := files[0].Info()
	require.NoError(t, err)
	require.Positive(t, info.Size())
}

func TestR38StandardTokenConfigCopyUnavailablePaths(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	dest := filepath.Join(dir, "dest")
	require.ErrorIs(t, copyDirectory(source, dest), os.ErrNotExist)
	require.NoError(t, os.Mkdir(source, 0700))
	contents := []byte("normal configuration")
	require.NoError(t, os.WriteFile(filepath.Join(source, "config.toml"), contents, 0600))
	require.NoError(t, os.WriteFile(dest, []byte("existing file"), 0600))
	require.Error(t, copyDirectory(source, dest))
	// A missing source or unavailable destination must not overwrite a local configuration.
	copySingleFile(source, filepath.Join(dir, "missing.toml"))
	require.NoFileExists(t, filepath.Join(source, "missing.toml"))
	copySingleFile(dest, filepath.Join(source, "config.toml"))
	actual, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, []byte("existing file"), actual)
	actual, err = os.ReadFile(filepath.Join(source, "config.toml"))
	require.NoError(t, err)
	require.Equal(t, contents, actual)
}

func TestR38StandardTokenValidatorIndexLocalDelivery(t *testing.T) {
	readErr := errors.New("local index source unavailable")
	keys := map[uint32][][]byte{2: {[]byte("validator")}}
	for _, tc := range []struct {
		name    string
		drivers bool
		err     error
		want    bool
	}{
		{"no driver", false, nil, false}, {"source unavailable", true, readErr, false}, {"local driver", true, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			coord := &shardingMocks.NodesCoordinatorStub{GetAllEligibleValidatorsPublicKeysCalled: func(epoch uint32) (map[uint32][][]byte, error) {
				reads++
				require.EqualValues(t, 7, epoch)
				if tc.err != nil {
					return nil, tc.err
				}
				return keys, nil
			}}
			var saved []*outportCore.ValidatorsPubKeys
			driver := &outport.OutportStub{
				HasDriversCalled:            func() bool { return tc.drivers },
				SaveValidatorsPubKeysCalled: func(value *outportCore.ValidatorsPubKeys) { saved = append(saved, value) },
			}
			indexValidatorsListIfNeeded(2, driver, coord, 7)
			if tc.drivers {
				require.Equal(t, 1, reads)
			} else {
				require.Zero(t, reads)
			}
			if tc.want {
				require.Equal(t, []*outportCore.ValidatorsPubKeys{{ShardID: 2, Epoch: 7, ShardValidatorsPubKeys: outportCore.ConvertPubKeys(keys)}}, saved)
			} else {
				require.Empty(t, saved)
			}
		})
	}
}

func TestR38StandardTokenEpochReadbackLocalFailures(t *testing.T) {
	diskErr := errors.New("epoch storage unavailable")
	for _, shard := range []uint32{0, core.MetachainShardId} {
		for _, stage := range []string{"store", "read", "decode", "success"} {
			t.Run(stage+core.GetShardIDString(shard), func(t *testing.T) {
				m := &processMock.MarshalizerMock{}
				var raw []byte
				var unit dataRetriever.UnitType
				var err error
				if shard == core.MetachainShardId {
					unit = dataRetriever.MetaBlockUnit
					raw, err = m.Marshal(&block.MetaBlock{Nonce: 13, Round: 22, Epoch: 2, RootHash: []byte("state")})
				} else {
					unit = dataRetriever.BlockHeaderUnit
					raw, err = m.Marshal(&block.Header{Nonce: 13, Round: 22, Epoch: 2, ShardID: shard, RootHash: []byte("state")})
				}
				require.NoError(t, err)
				m.Fail = stage == "decode"
				reads := 0
				n := &Node{
					coreComponents:      &nodeFactoryMock.CoreComponentsMock{IntMarsh: m, EnableEpochsHandlerField: &enableEpochsHandlerMock.EnableEpochsHandlerStub{}},
					bootstrapComponents: &mainFactoryMocks.BootstrapComponentsStub{ShCoordinator: &processMock.CoordinatorStub{SelfIdCalled: func() uint32 { return shard }}},
					dataComponents: &nodeFactoryMock.DataComponentsMock{Store: &storageMock.ChainStorerStub{GetStorerCalled: func(got dataRetriever.UnitType) (storage.Storer, error) {
						require.Equal(t, unit, got)
						if stage == "store" {
							return nil, diskErr
						}
						return &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
							reads++
							require.Equal(t, []byte(core.EpochStartIdentifier(2)), key)
							require.EqualValues(t, 2, epoch)
							if stage == "read" {
								return nil, diskErr
							}
							return raw, nil
						}}, nil
					}}},
				}
				result, err := n.GetEpochStartDataAPI(2)
				switch stage {
				case "store":
					require.ErrorIs(t, err, diskErr)
					require.Nil(t, result)
					require.Zero(t, reads)
				case "read":
					require.ErrorIs(t, err, diskErr)
					require.Nil(t, result)
					require.Equal(t, 1, reads)
				case "decode":
					require.Error(t, err)
					require.Nil(t, result)
					require.Equal(t, 1, reads)
				default:
					require.NoError(t, err)
					require.EqualValues(t, 13, result.Nonce)
					require.EqualValues(t, 22, result.Round)
					require.EqualValues(t, 2, result.Epoch)
					require.Equal(t, "7374617465", result.StateRootHash)
					require.Equal(t, 1, reads)
				}
			})
		}
	}
}

func TestR38StandardTokenCloseReportsAllLocalErrors(t *testing.T) {
	var order []string
	n := &Node{closableComponents: []mainFactory.Closer{
		&mock.CloserStub{CloseCalled: func() error { order = append(order, "first"); return errors.New("first device close") }},
		&mock.CloserStub{CloseCalled: func() error { order = append(order, "second"); return nil }},
		&mock.CloserStub{CloseCalled: func() error { order = append(order, "third"); return errors.New("third device close") }},
	}}
	err := n.Close()
	require.ErrorIs(t, err, ErrNodeCloseFailed)
	require.ErrorContains(t, err, "first device close")
	require.ErrorContains(t, err, "third device close")
	require.Equal(t, []string{"third", "second", "first"}, order)
}

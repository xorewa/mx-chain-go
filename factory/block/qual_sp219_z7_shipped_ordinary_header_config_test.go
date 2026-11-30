package block_test

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	coreBlock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	headerFactory "github.com/multiversx/mx-chain-go/factory/block"
	"github.com/stretchr/testify/require"
)

// Exercise the actual shipped format selection as a local object-construction
// contract. No header is signed, submitted, validated for admission or executed.
func TestQualSP219Z7ShippedOrdinaryHeaderVersionFactories(t *testing.T) {
	dir := "../../cmd/node/config"
	cfg, err := common.LoadMainConfig(filepath.Join(dir, "config.toml"))
	require.NoError(t, err)
	epochs, err := common.LoadEpochConfig(filepath.Join(dir, "enableEpochs.toml"))
	require.NoError(t, err)
	rounds, err := common.LoadRoundConfig(filepath.Join(dir, "enableRounds.toml"))
	require.NoError(t, err)
	activation, ok := rounds.RoundActivations["SupernovaEnableRound"]
	require.True(t, ok)
	startRound, err := strconv.ParseUint(activation.Round, 10, 64)
	require.NoError(t, err)
	versions := cfg.Versions.VersionsByEpochs
	require.Equal(t, "default", cfg.Versions.DefaultVersion)
	require.Equal(t, []config.VersionByEpochs{
		{StartEpoch: 0, StartRound: 0, Version: "*"},
		{StartEpoch: epochs.EnableEpochs.ScheduledMiniBlocksEnableEpoch, StartRound: 0, Version: "2"},
		{StartEpoch: epochs.EnableEpochs.SupernovaEnableEpoch, StartRound: startRound, Version: "3"},
	}, versions)
	h, err := headerFactory.NewHeaderVersionHandler(versions, cfg.Versions.DefaultVersion)
	require.NoError(t, err)
	shard, err := headerFactory.NewShardHeaderFactory(h)
	require.NoError(t, err)
	meta, err := headerFactory.NewMetaHeaderFactory(h)
	require.NoError(t, err)

	for _, point := range []struct {
		epoch               uint32
		round               uint64
		version             string
		shardType, metaType data.HeaderHandler
	}{
		{0, 0, "default", &coreBlock.Header{}, &coreBlock.MetaBlock{}},
		{1, 1, "2", &coreBlock.HeaderV2{}, &coreBlock.MetaBlock{}},
		{2, 439, "2", &coreBlock.HeaderV2{}, &coreBlock.MetaBlock{}},
		{2, 440, "3", &coreBlock.HeaderV3{}, &coreBlock.MetaBlockV3{}},
		{3, 441, "3", &coreBlock.HeaderV3{}, &coreBlock.MetaBlockV3{}},
	} {
		t.Run(fmt.Sprintf("epoch_%d_round_%d", point.epoch, point.round), func(t *testing.T) {
			require.Equal(t, point.version, h.GetVersion(point.epoch, point.round))
			s := shard.Create(point.epoch, point.round)
			m := meta.Create(point.epoch, point.round)
			require.IsType(t, point.shardType, s)
			require.IsType(t, point.metaType, m)
			for _, header := range []data.HeaderHandler{s, m} {
				require.Equal(t, point.epoch, header.GetEpoch())
				require.Equal(t, []byte(point.version), header.GetSoftwareVersion())
				if point.version == "3" {
					require.Equal(t, point.round, header.GetRound())
				}
			}
		})
	}
}

package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/fieldsChecker"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/errors"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// The actual native checker, over the same loaded native chain parameters
// and hasher as this factory fixture; no proof or signed request is created.
func qualF2R1SizeChecker(t *testing.T, pcf *processComponentsFactory) common.FieldsSizeChecker {
	t.Helper()
	parameters, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParameters:         pcf.config.GeneralSettings.ChainParametersByEpoch,
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	sizes, err := fieldsChecker.NewFieldsSizeChecker(parameters, pcf.coreData.Hasher())
	require.NoError(t, err)
	return sizes
}

func TestQualF2R1ClassifiedNativeFactoryConstruction(t *testing.T) {
	for _, tc := range []struct {
		name, overlay string
		shard         uint32
		change        func(*processComponentsFactory)
		want          error
		refused       bool
	}{
		{name: "classified metachain", overlay: "ClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", shard: core.MetachainShardId},
		{name: "classified execution shard", overlay: "ClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", shard: 1, change: func(p *processComponentsFactory) {
			p.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = nil
		}},
		{name: "unclassified metachain", overlay: "MaxCertificateValidityMilliseconds = 100\n", shard: core.MetachainShardId, change: func(p *processComponentsFactory) {
			p.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = nil
		}},
		{name: "classified missing duration", overlay: "ClassifiedSyntheticQualification = true\n", shard: core.MetachainShardId, refused: true},
		{name: "classified missing checker", overlay: "ClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", shard: core.MetachainShardId, change: func(p *processComponentsFactory) {
			p.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = nil
		}, want: errors.ErrNilFieldsSizeChecker, refused: true},
		{name: "classified missing shard count", overlay: "ClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", shard: core.MetachainShardId, change: func(p *processComponentsFactory) {
			p.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId}}
		}, want: nodesCoordinator.ErrInvalidNumberOfShards, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcf, _ := qualSP222Factory(t)
			effective := qualS1EffectiveConfigs(t)
			pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
			coordinator, err := sharding.NewMultiShardCoordinator(3, tc.shard)
			require.NoError(t, err)
			pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
			pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
			pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
			raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\n" + tc.overlay)
			path := filepath.Join(t.TempDir(), "drwa.toml")
			require.NoError(t, os.WriteFile(path, raw, 0600))
			pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
			require.NoError(t, err)
			pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
			pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{
				RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10,
			}}
			accounts := qualSP225GenesisStore(t)
			root, err := accounts.RootHash()
			require.NoError(t, err)
			if tc.change != nil {
				tc.change(pcf)
			}
			owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
			if tc.refused {
				require.Error(t, err)
				if tc.want != nil {
					require.ErrorIs(t, err, tc.want)
				}
				require.Nil(t, owner)
				require.Nil(t, pcf.drwaFinalityImport)
			} else {
				require.NoError(t, err)
				require.NotNil(t, owner)
				installed, isMeta := owner.(*drwaMetaFinalityImport)
				require.Equal(t, tc.shard == core.MetachainShardId, isMeta)
				if isMeta {
					require.Same(t, pcf.drwaFinalityImport, installed.FinalityImport)
					require.NotNil(t, installed.DRWAConvergenceHost())
				} else {
					require.Same(t, pcf.drwaFinalityImport, owner)
				}
			}
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Zero(t, accounts.JournalLen())
		})
	}
}

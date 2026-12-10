package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// TEST ONLY verified effectivity supplier at the factory receiving boundary;
// no live profile effectivity, class appointment or operation is established.
type qualR50SP264ProfilePin struct{ pin [32]byte }

func (p *qualR50SP264ProfilePin) ReadVerifiedActiveProfileDigest() ([32]byte, error) {
	return p.pin, nil
}
func (p *qualR50SP264ProfilePin) IsInterfaceNil() bool { return p == nil }

// TEST ONLY: the original accounts locus, without an evaluated block.
type qualR50SP264InactiveTime struct {
	accounts state.AccountsAdapter
}

func (s *qualR50SP264InactiveTime) IsInterfaceNil() bool                      { return s == nil }
func (s *qualR50SP264InactiveTime) GetAccountsAdapter() state.AccountsAdapter { return s.accounts }
func (s *qualR50SP264InactiveTime) EvaluatedHeaderTimeContext() (*drwa.HeaderTimeContext, error) {
	return nil, drwa.ErrInactiveHeaderTime
}

func TestQualR50SP264FactoryConfiguredParams(t *testing.T) {
	pcf, _ := qualSP222Factory(t)
	effective := qualS1EffectiveConfigs(t)
	pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
	pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	profile, err := os.ReadFile("../../config/testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	pin := sha256.Sum256(profile)
	params, err := config.DecodeDRWAProfileParams(profile, pin)
	require.NoError(t, err)
	pcf.drwaInitialProgrammeStartup = (&config.DRWAInitialProgrammeStartup{
		Minimum: config.DRWAMinimumGenesis{ProfileDigest: pin, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 4096},
		Limits:  config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10},
	}).Clone()
	pcf.drwaStartupProfileParams = params
	accounts := qualSP225GenesisStore(t)
	pcf.drwaMetaHeaderTime.source = &qualR50SP264InactiveTime{accounts: accounts}
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.NotNil(t, owner)
	// Actual factory caller installs the receiving resolver, but the real
	// source has no active-profile evidence producer yet.
	native := pcf.drwaFinalityImport.NativeActiveProfileParams()
	require.NotNil(t, native)
	_, err = native.MinTimelockForActionClass("RECOVER_PROGRAM_OPERATIONAL_AUTHORITY")
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	// Actual factory->MetaControlInitial->reader wiring; given a TEST ONLY
	// current source, the receiving owner obtains the exact pinned values.
	reader, err := pcf.drwaFinalityImport.ConfiguredActiveProfileParams(&qualR50SP264ProfilePin{pin: pin})
	require.NoError(t, err)
	v, err := reader.MinTimelockForActionClass("RECOVER_PROGRAM_OPERATIONAL_AUTHORITY")
	require.NoError(t, err)
	require.Equal(t, drwa.HeaderMilliseconds(60000), v)
	_, err = pcf.drwaFinalityImport.ConfiguredActiveProfileParams(nil)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	pcf.drwaMetaHeaderTime.source = nil
	_, err = pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, accounts.JournalLen())
}

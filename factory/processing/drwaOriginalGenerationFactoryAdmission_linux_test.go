//go:build linux

package processing

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMocks "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	retrieverMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	testFactories "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/update"
	updateMocks "github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

type x20EpochProviderCore struct{ *qualD18Core }

func (c *x20EpochProviderCore) GenesisTime() time.Time { return time.Unix(1, 0) }
func (c *x20EpochProviderCore) EnableEpochsHandler() common.EnableEpochsHandler {
	return enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
}
func (c *x20EpochProviderCore) ChainParametersHandler() process.ChainParametersHandler {
	return nil
}

func (c *x20EpochProviderCore) EnableRoundsHandler() common.EnableRoundsHandler   { return nil }
func (c *x20EpochProviderCore) CommonConfigsHandler() common.CommonConfigsHandler { return nil }

func x20ClassificationAtFactoryAdmission(t *testing.T) *processComponentsFactory {
	t.Helper()
	factory, _, _ := sp259GenesisPreparationFixture(t)
	// Use the same pinned classified configuration as the other native factory
	// tests and keep the existing synthetic identity and empty account store.
	effective := qualS1EffectiveConfigs(t)
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	overlay := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(overlay, raw, 0600))
	var err error
	factory.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, overlay, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	factory.coreData = &x20EpochProviderCore{factory.coreData.(*qualD18Core)}
	return factory
}

func TestDRWAOriginalGenerationFactoryClearsAttemptOnEarlyRefusal(t *testing.T) {
	factory := x20ClassificationAtFactoryAdmission(t)
	factory.prefConfigs.Preferences.FullArchive = true
	components, err := factory.Create()
	require.ErrorIs(t, err, process.ErrNilChainParametersHandler)
	require.Nil(t, components)
	require.Nil(t, factory.drwaCaptureAttempt)
	require.NoError(t, checkAbsentDRWAIdentity(factory.drwaInitialProgrammeStartup.OriginalDatabasePath))
	componentRetry, err := factory.Create()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Nil(t, componentRetry)
}

type x20WorkBoundProcessor struct {
	*mock.InterceptorProcessorStub
	bound []*common.StartupWork
}

func (p *x20WorkBoundProcessor) SetStartupWork(work *common.StartupWork) {
	p.bound = append(p.bound, work)
}

func TestDRWAOriginalGenerationRetiresOnlySuccessfulIngressRegistrations(t *testing.T) {
	factory := &processComponentsFactory{drwaCaptureAttempt: &drwaOriginalGenerationAttempt{}}
	processor := &x20WorkBoundProcessor{InterceptorProcessorStub: &mock.InterceptorProcessorStub{}}
	interceptor := x20CaptureInterceptor(t, false, nil, processor)
	main := newCaptureTestMessenger(nil)
	refused := errors.New("archive registration refused")
	archive := &p2pmocks.MessengerStub{
		RegisterMessageProcessorCalled: func(string, string, p2p.MessageProcessor) error { return refused },
		UnregisterMessageProcessorCalled: func(string, string) error {
			t.Error("cleanup tried to detach a registration the messenger refused")
			return nil
		},
	}
	require.NoError(t, factory.captureMessenger(main).RegisterMessageProcessor("topic", "processor", interceptor))
	require.ErrorIs(t, factory.captureMessenger(archive).RegisterMessageProcessor("topic", "processor", interceptor), refused)
	require.Equal(t, []*common.StartupWork{factory.drwaCaptureWork()}, processor.bound)

	copied := main.processors[[2]string{"topic", "processor"}]
	err := factory.drwaCaptureAttempt.capture(func() error { return refused }, nil)
	require.ErrorIs(t, err, refused)
	require.ErrorIs(t, err, ErrDRWAOriginalGenerationCapture)
	require.Empty(t, main.processors)
	_, err = copied.ProcessReceivedMessage(nil, "", nil)
	require.ErrorIs(t, err, p2p.ErrMessageShouldBeIgnored)
}

func TestDRWAOriginalGenerationFactoryBindsEquivocationMetricToCapture(t *testing.T) {
	factory := x20ClassificationAtFactoryAdmission(t)
	factory.epochNotifier = &epochNotifier.EpochNotifierStub{}
	var metrics []string
	factory.statusCoreComponents = &testFactories.StatusCoreComponentsStub{AppStatusHandlerField: &statusHandler.AppStatusHandlerStub{
		IncrementHandler: func(key string) { metrics = append(metrics, key) },
	}}
	proofs := &retrieverMocks.ProofsPoolMock{RegisterEquivocationHandlerCalled: func(handler func(data.HeaderProofHandler, []data.HeaderProofHandler)) {
		require.NotNil(t, factory.drwaCaptureWork())
		handler(nil, nil)
		factory.drwaCaptureWork().Fence()
		factory.drwaCaptureWork().Wait()
		handler(nil, nil)
	}}
	factory.data = &factoryMocks.DataComponentsMock{DataPool: &retrieverMocks.PoolsHolderStub{ProofsCalled: func() dataRetriever.ProofsPool { return proofs }}}
	components, err := factory.Create()
	require.ErrorIs(t, err, process.ErrNilHeadersDataPool)
	require.Nil(t, components)
	require.Equal(t, []string{common.MetricNumEquivocationProofs}, metrics)
	require.Nil(t, factory.drwaCaptureAttempt)
	require.NoError(t, checkAbsentDRWAIdentity(factory.drwaInitialProgrammeStartup.OriginalDatabasePath))
}

func TestDRWAOriginalGenerationFactoryDefersPeerHardforkThroughCapture(t *testing.T) {
	pcf := &processComponentsFactory{
		drwaCaptureAttempt: &drwaOriginalGenerationAttempt{},
		crypto:             &factoryMocks.CryptoComponentsMock{PubKeyBytes: []byte{1}},
		coreData: &factoryMocks.CoreComponentsMock{
			ValPubKeyConv:            testscommon.NewPubkeyConverterMock(1),
			ChanStopProcess:          make(chan endProcess.ArgEndProcess, 1),
			EpochNotifierWithConfirm: &updateMocks.EpochStartNotifierStub{},
			RoundHandlerField:        &testscommon.RoundHandlerMock{},
			EnableEpochsHandlerField: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
			EnableRoundsHandlerField: &testscommon.EnableRoundsHandlerStub{},
		},
		importStartHandler: &updateMocks.ImportStartHandlerStub{},
	}
	pcf.config.Hardfork.PublicKeyToListenFrom = "02"
	pcf.config.Hardfork.CloseAfterExportInMinutes = 2
	pcf.config.Hardfork.EnableTrigger = true
	pcf.config.Hardfork.EnableTriggerFromP2P = true
	hardfork, err := pcf.createHardforkTrigger(&updateMocks.EpochHandlerStub{})
	require.NoError(t, err)
	message := []byte("hardfork trigger@00")
	recognized, err := hardfork.TriggerReceived(message, message, []byte{3})
	require.True(t, recognized)
	require.ErrorIs(t, err, update.ErrTriggerPubKeyMismatch, "ordinary peer authentication remains active before DRWA capture")
	payload, started := hardfork.RecordedTriggerMessage()
	require.False(t, started)
	require.Empty(t, payload)

	require.NoError(t, pcf.drwaCaptureAttempt.capture(func() error { return nil }, nil))
	recognized, err = hardfork.TriggerReceived(message, message, []byte{3})
	require.True(t, recognized)
	require.ErrorIs(t, err, update.ErrTriggerPubKeyMismatch)
}

func TestDRWAOriginalOutputVerifierRejectsReplacementStageInode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	final := syntheticOriginalOutputPath(t, path)
	raw := fixture.db.values[drwaOriginalGenerationProvenanceKey]
	other := filepath.Join(t.TempDir(), "independent")
	require.NoError(t, os.WriteFile(other, raw, 0600))
	file, err := os.Open(other)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	err = fixture.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
		stage := opener.(drwaStagedOriginalOutput)
		stage.file = file
		_, err := fixture.unit.verifyOriginalGenerationLocked(stage, fixture.expected, raw, fixture.m, fixture.h)
		return err
	}, nil)
	require.ErrorIs(t, err, errDRWAProvenanceTorn)
	requireNoSyntheticOutput(t, final)
	preserved, err := os.ReadFile(other)
	require.NoError(t, err)
	require.Equal(t, raw, preserved)
}

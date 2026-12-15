package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x43FactoryRootSource struct{}

func (*x43FactoryRootSource) IsInterfaceNil() bool { return false }
func (*x43FactoryRootSource) ReadSelectedRoot() (drwa.RootSelectedRecord, error) {
	return drwa.RootSelectedRecord{}, drwa.ErrRootEffectivity
}
func (*x43FactoryRootSource) VerifyInitial(drwa.RootSelectedRecord) error {
	return drwa.ErrRootEffectivity
}
func (*x43FactoryRootSource) VerifyStart(drwa.RootSelectedRecord) error {
	return drwa.ErrRootEffectivity
}
func (*x43FactoryRootSource) VerifyTerminal(drwa.RootSelectedRecord) error {
	return drwa.ErrRootEffectivity
}
func (*x43FactoryRootSource) ReadCompletedPhase(drwa.RootSelectedRecord, drwa.RootFencePhase) (drwa.RootPhaseReceipt, error) {
	return drwa.RootPhaseReceipt{}, drwa.ErrRootEffectivity
}

type x43FactoryRootQuote struct{}

func (*x43FactoryRootQuote) IsInterfaceNil() bool { return false }
func (*x43FactoryRootQuote) RootGasQuote(drwa.RootSelectedRecord) (drwa.RootGasQuote, error) {
	return drwa.RootGasQuote{}, drwa.ErrCarrierFunding
}
func (*x43FactoryRootQuote) VerifyPayingRootOriginal(drwa.RootSelectedRecord, string,
	drwa.RootFencePhase, []byte, []byte, []byte) error {
	return drwa.ErrCarrierFunding
}

type x43FactoryRootEmitter struct{}

func (*x43FactoryRootEmitter) IsInterfaceNil() bool { return false }
func (*x43FactoryRootEmitter) BuildRootPhase(drwa.RootSelectedRecord, drwa.RootFencePhase, uint64) (*vmcommon.VMOutput, error) {
	return nil, drwa.ErrCarrierFunding
}

type x43FactoryRootRetry struct{}

func (*x43FactoryRootRetry) IsInterfaceNil() bool { return false }
func (*x43FactoryRootRetry) PinnedRootRetryBudget(drwa.RootSelectedRecord, []byte,
	drwa.RootFencePhase) (drwa.RootGasRetryBudget, error) {
	return drwa.RootGasRetryBudget{}, drwa.ErrCarrierFunding
}
func (*x43FactoryRootRetry) VerifyPaidRootRetry(drwa.RootSelectedRecord, drwa.RootFencePhase,
	uint32, []byte, []byte) error {
	return drwa.ErrRootEffectivity
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootGasFactoryRejectsAssetAndInstallsOnlyExactSelectedOwner(t *testing.T) {
	var absent *processComponentsFactory
	require.ErrorIs(t, absent.AttachDRWARootStartFunding(nil), drwa.ErrCarrierFunding)
	bare := &processComponentsFactory{}
	require.ErrorIs(t, bare.AttachDRWARootStartFunding(new(drwa.RootStartFundingOwner)), drwa.ErrCarrierFunding)
	require.ErrorIs(t, bare.AttachDRWARootGasPhase(nil), drwa.ErrCarrierFunding)
	require.NoError(t, bare.installDRWARootGasPhase(nil), "an absent gas owner publishes no driver")
	require.ErrorIs(t, bare.AttachDRWARootReplicaCarrier(nil), drwa.ErrRootEffectivity)
	require.ErrorIs(t, bare.AttachDRWARootPhaseAck(nil), drwa.ErrRootEffectivity)
	require.NoError(t, bare.installDRWARootReplicaCarrier(nil, nil),
		"an absent replica owner publishes no shard function")
	require.NoError(t, bare.installDRWARootPhaseAck(nil),
		"an absent ACK owner publishes no callback reader")

	user := integrationtests.CreateInMemoryShardAccountsDB()
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, true, user, peer)
	boundary, err := drwa.NewRollbackContainment(user)
	require.NoError(t, err)
	writer, err := drwa.NewRootNativeWriter(drwa.ArgsRootNativeWriter{Accounts: user,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096,
		Boundary: boundary, Source: &x43FactoryRootSource{}})
	require.NoError(t, err)
	owner, err := drwa.NewRootGasPhaseOwner(writer, &x43FactoryRootQuote{}, &x43FactoryRootEmitter{}, 4096)
	require.NoError(t, err)
	require.NoError(t, owner.BindRetrySource(&x43FactoryRootRetry{}))
	ordinary := qualSP225Factory(t, core.MetachainShardId, false, user, peer)
	require.NoError(t, ordinary.AttachDRWARootGasPhase(owner))
	require.ErrorIs(t, ordinary.installDRWARootGasPhase(&drwa.MetaClassification{}), drwa.ErrCarrierFunding,
		"ordinary startup cannot publish a DRWA root driver")
	require.NoError(t, pcf.AttachDRWARootGasPhase(owner))
	require.ErrorIs(t, pcf.AttachDRWARootGasPhase(owner), drwa.ErrCarrierFunding)
	classification, err := drwa.NewMetaClassification(drwa.ArgsMetaClassification{Accounts: user, PeerAccounts: peer,
		Coordinator: pcf.bootstrapComponents.ShardCoordinator()})
	require.NoError(t, err)
	require.NoError(t, pcf.installDRWARootGasPhase(classification))
	require.ErrorIs(t, pcf.installDRWARootGasPhase(classification), drwa.ErrInvalidRegistryRegistration)
	// The test suppliers refuse; installation cannot invent a source, quote or emitter.
}

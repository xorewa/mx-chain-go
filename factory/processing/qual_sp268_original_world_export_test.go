package processing

import (
	"crypto/sha256"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/factory"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// SP2-68 I2, Rev17 F3: the two PROTECTED_ORIGINAL routes are selected only by
// the native direct-holder owner that newShardBlockProcessor installs
// (blockProcessorCreator.go L332-339) into the transaction processor it
// creates (L381-405). These helpers prepare an ordinary created factory so
// that its own newBlockProcessor constructs that shard node; the test
// (qual_sp268_protected_original_routes_test.go) captures the transaction
// processor the creator hands to the scheduled-transactions handler (L408).

// SP268OriginalWorld prepares the factory before its block processor is
// constructed. Both nodes read the epoch flags of the node configuration the
// DRWA candidate is admitted from (qualS1EffectiveConfigs: Supernova from
// epoch 2; the shared test core components never enable it) on the factory's
// own epoch notifier. A deployed node is LanetCovDeploy's (called); with
// synthetic, its candidate is the classified synthetic one of
// newF2NativeHolderPolicyFactory, on which the creator reserves the two
// holder decision originals (drwaShardRegistry.go L60-65). The node without
// DRWA keeps the ordinary factory over an empty store.
func SP268OriginalWorld(t *testing.T, pcf *processComponentsFactory, deployed, synthetic bool) *state.AccountsDB {
	t.Helper()
	epochs, err := enablers.NewEnableEpochsHandler(qualS1EffectiveConfigs(t).EpochConfig.EnableEpochs, pcf.epochNotifier)
	require.NoError(t, err)
	pcf.coreData = &sp268OriginalCore{CoreComponentsHolder: pcf.coreData, epochs: epochs, notifier: pcf.epochNotifier}
	if !deployed {
		user := integrationtests.CreateInMemoryShardAccountsDB()
		pcf.state = &lanetCovState{StateComponentsHolder: pcf.state, user: user, peer: integrationtests.CreateInMemoryShardAccountsDB()}
		return user
	}
	LanetCovDeploy(t, pcf)
	if synthetic {
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 596000\n")
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(qualS1EffectiveConfigs(t), path,
			sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, err)
		pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	}
	user, ok := pcf.state.AccountsAdapter().(*state.AccountsDB)
	require.True(t, ok)
	return user
}

// SP268OriginalBegin begins what the block processor begins for a block of
// the given epoch and round: the epoch on the factory's notifier and, on a
// deployed node, the evaluated header of the hook the creator installed
// (pcf.drwaShardHeaderTime, the one source drwaHeaderTimeSource returned)
// and the execution of the shard registry it installed.
func SP268OriginalBegin(t *testing.T, pcf *processComponentsFactory, epoch uint32, round uint64) {
	t.Helper()
	header := qualSP224Header(pcf.bootstrapComponents.ShardCoordinator().SelfId(), epoch, round, 1234567)
	pcf.coreData.(*sp268OriginalCore).notifier.CheckEpoch(header)
	if !pcf.isDRWADeployment() {
		return
	}
	hook, ok := pcf.drwaShardHeaderTime.source.(*hooks.BlockChainHookImpl)
	require.True(t, ok, "the block processor's hook")
	require.Same(t, pcf.state.AccountsAdapter(), hook.GetAccountsAdapter())
	_, _, err := qualSP224Evaluate(t, hook, header)
	require.NoError(t, err)
	registry, ok := pcf.drwaShardRegistrySource.(interface{ BeginExecution() error })
	require.True(t, ok, "the shard registry the block processor installed")
	require.NoError(t, registry.BeginExecution())
}

// SP268OriginalSigner gives the transaction a new sender and the factory's own
// chain, minimum version and minimum gas price, and returns the sender and a
// signer with its key, over the factory's transaction signing providers (the
// ones its native validation source holds).
func SP268OriginalSigner(t *testing.T, pcf *processComponentsFactory, tx *transaction.Transaction) ([]byte, func([]byte) []byte) {
	t.Helper()
	private, public := pcf.crypto.TxSignKeyGen().GeneratePair()
	sender, err := public.ToByteArray()
	require.NoError(t, err)
	tx.SndAddr = sender
	tx.ChainID = []byte(pcf.coreData.ChainID())
	tx.Version = pcf.coreData.MinTransactionVersion()
	tx.GasPrice = pcf.coreData.EconomicsData().MinGasPrice()
	if tx.Value == nil {
		tx.Value = big.NewInt(0)
	}
	return sender, func(message []byte) []byte {
		signature, signErr := pcf.crypto.TxSingleSigner().Sign(private, message)
		require.NoError(t, signErr)
		return signature
	}
}

// SP268OriginalMessage is the native signing message of the transaction.
func SP268OriginalMessage(t *testing.T, pcf *processComponentsFactory, tx *transaction.Transaction) []byte {
	t.Helper()
	message, err := tx.GetDataForSigning(pcf.coreData.AddressPubKeyConverter(), pcf.coreData.TxMarshalizer(), pcf.coreData.TxSignHasher())
	require.NoError(t, err)
	return message
}

// sp268OriginalCore keeps the factory's core components with the epoch flags
// SP268OriginalWorld gives it.
type sp268OriginalCore struct {
	factory.CoreComponentsHolder
	epochs   common.EnableEpochsHandler
	notifier process.EpochNotifier
}

func (c *sp268OriginalCore) EnableEpochsHandler() common.EnableEpochsHandler { return c.epochs }

package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519SingleSig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/factory/interceptorscontainer"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// Construction C of DEFECTS item 25: the metachain lease authenticates every
// original at execution with the node's validation source. A deployment node
// whose components lack one of the providers that check needs is refused
// where the factory forms the source - at construction - with the distinct
// error; the pool is not configured and nothing is retained. With every
// provider present the same call succeeds (the control).
func TestQualSP238ANodeWhoseComponentsLackAProviderOfTheLeaseAuthenticationIsRefusedAtConstruction(t *testing.T) {
	store := integrationtests.CreateInMemoryShardAccountsDB()
	build := func(remove string) (*processComponentsFactory, *qualSP225ReceiptPool, interceptorscontainer.CommonInterceptorsContainerFactoryArgs) {
		pcf := qualSP225Factory(t, core.MetachainShardId, true, store, store)
		pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
		components, crypto := pcf.coreData.(*factoryMock.CoreComponentsMock), pcf.crypto.(*factoryMock.CryptoComponentsMock)
		components.TxMarsh, components.TxSignHasherField = &marshal.JsonMarshalizer{}, keccak.NewKeccak()
		components.TxVersionCheckHandler = versioning.NewTxVersionChecker(1)
		crypto.TxKeyGen, crypto.TxSig = signing.NewKeyGenerator(ed25519.NewEd25519()), &ed25519SingleSig.Ed25519Signer{}
		pool := &qualSP225ReceiptPool{ShardedDataCacherNotifier: testscommon.NewShardedDataStub()}
		args := interceptorscontainer.CommonInterceptorsContainerFactoryArgs{
			CoreComponents: pcf.coreData, CryptoComponents: pcf.crypto, ShardCoordinator: pcf.bootstrapComponents.ShardCoordinator(),
			DataPool:     &dataMock.PoolsHolderStub{TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return pool }},
			TxFeeHandler: &economicsmocks.EconomicsHandlerMock{}, ArgumentsParser: smartContract.NewArgumentParser(),
		}
		switch remove {
		case "internal marshaller":
			components.IntMarsh = nil
		case "transaction marshaller":
			components.TxMarsh = nil
		case "hasher":
			components.Hash = nil
		case "signing hasher":
			components.TxSignHasherField = nil
		case "key generator":
			crypto.TxKeyGen = nil
		case "signer":
			crypto.TxSig = nil
		case "address converter":
			components.AddrPubKeyConv = nil
		case "version checker":
			components.TxVersionCheckHandler = nil
		case "shard coordinator":
			args.ShardCoordinator = nil
		case "fee handler":
			args.TxFeeHandler = nil
		case "arguments parser":
			args.ArgumentsParser = nil
		case "flags handler":
			components.EnableEpochsHandlerField = nil
		case "chain identifier":
			components.ChainIdCalled = func() string { return "" }
		}
		return pcf, pool, args
	}

	pcf, pool, args := build("")
	require.NoError(t, pcf.configureNativeValidationSource(args), "the control: every provider present")
	require.Len(t, pool.configured, 1)
	require.NotNil(t, pcf.drwaNativeValidationSource)
	require.NoError(t, pcf.drwaNativeValidationSource.CheckCompleteForLeaseAuthentication())

	for _, missing := range []string{"internal marshaller", "transaction marshaller", "hasher", "signing hasher", "key generator", "signer",
		"address converter", "version checker", "shard coordinator", "fee handler", "arguments parser", "flags handler", "chain identifier"} {
		t.Run(missing, func(t *testing.T) {
			pcf, pool, args := build(missing)
			err := pcf.configureNativeValidationSource(args)
			require.ErrorIs(t, err, nativeValidation.ErrLeaseOriginalSourceIncomplete)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Empty(t, pool.configured, "the pool is not configured")
			require.Nil(t, pcf.drwaNativeValidationSource, "nothing is retained")
		})
	}
}

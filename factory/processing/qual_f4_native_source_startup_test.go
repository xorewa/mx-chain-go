package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	commonfactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/config"
	factorymock "github.com/multiversx/mx-chain-go/factory/mock"
	integrationMocks "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/process"
	interceptorFactory "github.com/multiversx/mx-chain-go/process/interceptors/factory"
	processmock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/networksharding"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMocks "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/multiversx/mx-chain-go/testscommon/stakingcommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// The real native interceptor constructors finalize the internal marshalizer
// when SizeCheckDelta is nonzero. The classified source, real pool receipt
// verifier and native shard transaction processor must all own that instance.
// All data remain local in this constructor/interception-only qualification;
// no live node, business authority or transaction execution is constructed.
func TestQualF4NativeSourceStartupUsesFinalInterceptorMarshalizer(t *testing.T) {
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		name := "meta"
		if shard != core.MetachainShardId {
			name = string(rune('0' + shard))
		}
		t.Run(name, func(t *testing.T) {
			store := integrationtests.CreateInMemoryShardAccountsDB()
			pcf := qualSP225Factory(t, shard, true, store, store)
			pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
			pcf.config.Marshalizer.SizeCheckDelta = 10
			coreData := pcf.coreData.(*factorymock.CoreComponentsMock)
			originalMarshalizer := coreData.InternalMarshalizer()
			coreData.TxMarsh, coreData.TxSignHasherField = &marshal.JsonMarshalizer{}, keccak.NewKeccak()
			coreData.TxVersionCheckHandler = versioning.NewTxVersionChecker(1)
			converter, err := commonfactory.NewPubkeyConverter(config.PubkeyConfig{Length: 32, Type: "bech32", Hrp: "erd"})
			require.NoError(t, err)
			coreData.AddrPubKeyConv = converter
			coreData.EconomicsHandler = stakingcommon.CreateEconomicsData()
			require.NotNil(t, coreData.EconomicsHandler)
			coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
			require.NoError(t, err)
			pcf.bootstrapComponents = &qualG25Bootstrap{coordinator: coordinator}
			crypto := pcf.crypto.(*factorymock.CryptoComponentsMock)
			crypto.TxKeyGen = signing.NewKeyGenerator(ed25519.NewEd25519())
			crypto.TxSig = &ed25519sig.Ed25519Signer{}
			// Block signing providers are required by the native factory, but
			// neither they nor any network are used by this source qualification.
			crypto.BlKeyGen = &cryptoMocks.KeyGenStub{}
			crypto.BlockSig = &cryptoMocks.SingleSignerStub{}
			crypto.MultiSigContainer = &cryptoMocks.MultiSignerContainerMock{MultiSigner: &cryptoMocks.MultisignerMock{}}
			crypto.PeerSignHandler = &cryptoMocks.PeerSignatureHandlerStub{}
			pcf.state.(*factorymock.StateComponentsHolderStub).AccountsAdapterAPICalled = pcf.state.AccountsAdapter
			pools := dataMock.NewPoolsHolderMock()
			pcf.data.(*factorymock.DataComponentsMock).DataPool = pools
			peers := &p2pmocks.PeersHolderStub{}
			pcf.network = &factorymock.NetworkComponentsMock{
				Messenger: &p2pmocks.MessengerStub{}, FullArchiveNetworkMessengerField: &p2pmocks.MessengerStub{},
				InputAntiFlood: &integrationMocks.P2PAntifloodHandlerStub{}, PreferredPeersHolder: peers,
			}
			pcf.whiteListHandler = &testscommon.WhiteListHandlerStub{}
			pcf.whiteListerVerifiedTxs = &testscommon.WhiteListHandlerStub{}
			pcf.interceptedDataVerifierFactory = &processmock.InterceptedDataVerifierFactoryMock{}
			newMapper := func() *networksharding.PeerShardMapper {
				peerCache, e := cache.NewLRUCache(16)
				require.NoError(t, e)
				pkShardCache, e := cache.NewLRUCache(16)
				require.NoError(t, e)
				pidShardCache, e := cache.NewLRUCache(16)
				require.NoError(t, e)
				mapper, e := networksharding.NewPeerShardMapper(networksharding.ArgPeerShardMapper{
					PeerIdPkCache: peerCache, FallbackPkShardCache: pkShardCache, FallbackPidShardCache: pidShardCache,
					NodesCoordinator: pcf.nodesCoordinator, PreferredPeersHolder: peers,
				})
				require.NoError(t, e)
				return mapper
			}
			epochStart := &testscommon.EpochStartTriggerStub{}
			headerSig := &consensusMocks.HeaderSigVerifierMock{}
			headerIntegrity := &factorymock.HeaderIntegrityVerifierStub{}
			attester := &processmock.ValidityAttesterStub{}
			request := &testscommon.RequestHandlerStub{}
			hardfork := &testscommon.HardforkTriggerStub{}
			var nativeFactory process.InterceptorsContainerFactory
			var blacklist process.TimeCacher
			if shard == core.MetachainShardId {
				nativeFactory, blacklist, err = pcf.newMetaInterceptorContainerFactory(headerSig, headerIntegrity, attester, epochStart, request, newMapper(), newMapper(), hardfork, common.NormalOperation)
			} else {
				nativeFactory, blacklist, err = pcf.newShardInterceptorContainerFactory(headerSig, headerIntegrity, attester, epochStart, request, newMapper(), newMapper(), hardfork, common.NormalOperation)
			}
			require.NoError(t, err)
			require.NotNil(t, nativeFactory)
			require.NotNil(t, blacklist)
			final := coreData.InternalMarshalizer()
			require.NotSame(t, originalMarshalizer, final)
			source := pcf.drwaNativeValidationSource
			require.NotNil(t, source)
			require.NoError(t, source.CheckCompleteForLeaseAuthentication())
			require.Same(t, final, source.ProtoMarshalizer)
			require.True(t, pools.Transactions().(interface{ NativeValidationReceiptEnabled() bool }).NativeValidationReceiptEnabled())

			if shard != core.MetachainShardId {
				forwarder := &processmock.IntermediateTransactionHandlerMock{}
				// The actual shard constructor repeats the existing exact-provider
				// identity gate. Inert collaborators are never invoked by this test.
				processor, e := nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{
					Accounts: store, Hasher: coreData.Hasher(), PubkeyConv: converter, Marshalizer: final,
					SignMarshalizer: coreData.TxMarshalizer(), ShardCoordinator: coordinator,
					ScProcessor: &testscommon.SCProcessorMock{}, TxFeeHandler: &processmock.FeeAccumulatorStub{},
					TxTypeHandler: &testscommon.TxTypeHandlerMock{}, EconomicsFee: coreData.EconomicsData(),
					ReceiptForwarder: forwarder, BadTxForwarder: forwarder, ArgsParser: smartContract.NewArgumentParser(),
					ScrForwarder: forwarder, EnableRoundsHandler: coreData.EnableRoundsHandler(),
					EnableEpochsHandler: coreData.EnableEpochsHandler(), GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{},
					TxVersionChecker: coreData.TxVersionChecker(), TxLogsProcessor: &processmock.TxLogsProcessorStub{}, DRWAOriginalSource: source,
				})
				require.NoError(t, e)
				require.NotNil(t, processor)
			}

			// Use the real native intercepted-data factory with the finalized
			// providers and the exact native receipt parser. A signed fixture
			// is only intercepted, never processed as a DRWA operation.
			dataFactory, err := interceptorFactory.NewInterceptedTxDataFactory(&interceptorFactory.ArgInterceptedDataFactory{
				CoreComponents: pcf.coreData, CryptoComponents: pcf.crypto, ShardCoordinator: coordinator,
				FeeHandler: coreData.EconomicsData(), WhiteListerVerifiedTxs: pcf.whiteListerVerifiedTxs,
				ArgsParser: source.ArgsParser, EpochStartTrigger: epochStart,
			})
			require.NoError(t, err)
			key, pub := crypto.TxKeyGen.GeneratePair()
			sender, err := pub.ToByteArray()
			require.NoError(t, err)
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: big.NewInt(0),
				GasPrice: 1000000000, GasLimit: 60000000, ChainID: []byte(source.ChainID), Version: 1,
				Data: []byte(vm.DRWAActivationFunction + "@46524553482d616263646566@01@02")}
			msg, err := tx.GetDataForSigning(converter, coreData.TxMarshalizer(), coreData.TxSignHasher())
			require.NoError(t, err)
			tx.Signature, err = crypto.TxSig.Sign(key, msg)
			require.NoError(t, err)
			raw, err := final.Marshal(tx)
			require.NoError(t, err)
			intercepted, err := dataFactory.Create(raw, "")
			require.NoError(t, err)
			require.NoError(t, intercepted.CheckValidity())
			native := intercepted.(*nativeValidation.InterceptedTransaction)
			receipt := native.NativeValidationReceipt()
			require.NotNil(t, receipt)
			readTx := native.Transaction().(*transaction.Transaction)
			require.NoError(t, nativeValidation.VerifyNativeValidationReceipt(*source, receipt, readTx, native.Hash()))
			pool := pools.Transactions().(interface {
				AddDataWithNativeValidationReceipt([]byte, interface{}, int, string, *nativeValidation.NativeValidationReceipt)
				NativeValidationReceiptFor([]byte, string, *transaction.Transaction) *nativeValidation.NativeValidationReceipt
			})
			route := process.ShardCacherIdentifier(coordinator.ComputeId(sender), core.MetachainShardId)
			pool.AddDataWithNativeValidationReceipt(native.Hash(), readTx, len(raw), route, receipt)
			require.Same(t, receipt, pool.NativeValidationReceiptFor(native.Hash(), route, readTx))

			// The native pool already holds its exact configured source.
			// A second factory construction must stop before returning
			// an interceptor owner rather than replace that binding.
			var second process.InterceptorsContainerFactory
			var secondBlacklist process.TimeCacher
			if shard == core.MetachainShardId {
				second, secondBlacklist, err = pcf.newMetaInterceptorContainerFactory(headerSig, headerIntegrity, attester, epochStart, request, newMapper(), newMapper(), hardfork, common.NormalOperation)
			} else {
				second, secondBlacklist, err = pcf.newShardInterceptorContainerFactory(headerSig, headerIntegrity, attester, epochStart, request, newMapper(), newMapper(), hardfork, common.NormalOperation)
			}
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Nil(t, second)
			require.Nil(t, secondBlacklist)
			require.Same(t, source, pcf.drwaNativeValidationSource)
		})
	}
}

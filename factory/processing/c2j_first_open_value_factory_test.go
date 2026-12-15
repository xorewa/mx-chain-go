package processing

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// c2jQuiescenceProbe is TEST ONLY. Its read is never used; successful
// attachment proves that construction left the shard's source unbound.
type c2jQuiescenceProbe struct{}

func (*c2jQuiescenceProbe) IsInterfaceNil() bool { return false }
func (*c2jQuiescenceProbe) OpenEffects([]byte) (uint64, []byte, error) {
	return 0, nil, nil
}

func TestC2JFactoryLeavesValueQuiescenceUnboundWithoutSource(t *testing.T) {
	ordinary, err := (&processComponentsFactory{}).newDRWANativeDirectHolderOwner(nil, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, ordinary, "an ordinary factory retains its original path")

	n := qualSP238SShardNode(t, true)
	require.NotNil(t, n.pcf.drwaSetupShard)
	pcf := n.pcf
	// TEST ONLY: the reduced shard factory omits the guarded-account
	// provider that the full native creator passes to its built-ins.
	pcf.bootstrapComponents = &qualCWBootstrap{coordinator: pcf.bootstrapComponents.ShardCoordinator()}
	// TEST ONLY native construction inputs from this factory's existing
	// core/crypto/economics providers. No holder original is executed.
	source := &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: pcf.coreData.InternalMarshalizer(), SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: pcf.coreData.Hasher(), TxSignHasher: keccak.NewKeccak(),
		KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: &ed25519sig.Ed25519Signer{},
		Converter: pcf.coreData.AddressPubKeyConverter(), VersionChecker: versioning.NewTxVersionChecker(1),
		Coordinator: pcf.bootstrapComponents.ShardCoordinator(), FeeHandler: pcf.coreData.EconomicsData(),
		VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(), ChainID: "inert-chain",
	}
	require.NoError(t, source.CheckCompleteForLeaseAuthentication())
	pcf.drwaNativeValidationSource = source
	require.NoError(t, pcf.bindDRWASetupShardTime(n.hook, n.store))
	pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{hex.EncodeToString(n.sender)}
	pcf.config.BuiltInFunctions.DNSV2Addresses = []string{hex.EncodeToString(n.another)}
	parser, err := parsers.NewESDTTransferParser(pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	before, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()
	owner, err := pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, n.builtIns, parser)
	require.NoError(t, err)
	require.NotNil(t, owner)
	require.NoError(t, n.pcf.drwaSetupShard.SetQuiescenceSource(&c2jQuiescenceProbe{}))
	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, n.store.JournalLen())
	// TEST ONLY: a retained but incomplete authentication source must fail
	// at the native owner rather than leave a partially constructed owner.
	source.ChainID = ""
	invalid, err := pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, n.builtIns, parser)
	require.Error(t, err)
	require.Nil(t, invalid)
}

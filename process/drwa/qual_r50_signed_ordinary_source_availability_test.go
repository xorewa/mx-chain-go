package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A legitimate ordinary signed transaction supplies the standard signature
// observation, not an installed native source-account observation. Use the
// real signer and parser with an ephemeral test-only key and no regulated
// record, receipt, funding or authority.
func TestQualR50SignedOrdinaryOriginalWithoutSourceOwner(t *testing.T) {
	store := qualContainmentStore(t)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	root, err := store.RootHash()
	require.NoError(t, err)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	coord, err = sharding.NewMultiShardCoordinator(2, coord.ComputeId(sender))
	require.NoError(t, err)
	dest := bytes.Repeat([]byte{4}, 32)
	dest[31] = byte(coord.SelfId())
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: blake2b.NewBlake2b(), TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
		Coordinator:    coord, FeeHandler: &economicsmocks.EconomicsHandlerMock{}, VerifiedTransactions: &testscommon.WhiteListHandlerStub{},
		ArgsParser: smartContract.NewArgumentParser(), EnableEpochsHandler: qualCandidateFlags(t, &config.EpochConfig{}, 0), ChainID: "T",
	}
	tx := &nativeTx.Transaction{SndAddr: sender, RcvAddr: dest, Value: new(big.Int), GasPrice: 1, GasLimit: 100000,
		Data: []byte("ESDTTransfer@4f52442d616263646566@01"), ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
	signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, signing)
	require.NoError(t, err)
	auth, err := nativeValidation.AuthenticateLeaseOriginal(source, tx)
	require.NoError(t, err)
	require.Nil(t, auth.NativeSourceAuthorization())
	f, args, err := source.ArgsParser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{Function: f, RecipientAddr: dest, VMInput: vmcommon.VMInput{
		CallerAddr: sender, Arguments: args, CallValue: new(big.Int), GasPrice: tx.GasPrice, GasProvided: 1000,
		CurrentTxHash: auth.Hash(), OriginalTxHash: auth.Hash(), PrevTxHash: auth.Hash(), AsyncArguments: &vmcommon.AsyncArguments{},
	}}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: &SetupShard{args: ArgsSetupShard{Accounts: store, Coordinator: coord}}, Source: source,
	}}
	out, err := owner.ExecuteOriginal(tx, auth, input)
	require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused)
	require.Nil(t, out)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}

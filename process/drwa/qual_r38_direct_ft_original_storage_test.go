package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The standing native transaction-unit fixture retains ordinary transaction
// bytes. No source effect, terminal membership or value permission is created.
func TestQualR38DirectFTOrdinaryOriginalRetention(t *testing.T) {
	store := qualSP224BlockInitStore()
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	codec := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	source := nativeValidation.NativeValidationSource{ProtoMarshalizer: codec, Hasher: hasher}
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
		Value: big.NewInt(0), Nonce: 7, GasPrice: 1_000_000_000, GasLimit: 100_000,
		ChainID: []byte("T"), Version: core.InitialVersionOfTransaction,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01")}
	// A local ordinary signed original, not a remote proof or an admission.
	key, public := qualNativeAccountKeyGen.GeneratePair()
	var err error
	tx.SndAddr, err = public.ToByteArray()
	require.NoError(t, err)
	msg, err := tx.GetDataForSigning(qualNativeHexConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = qualNativeSingleSigner.Sign(key, msg)
	require.NoError(t, err)
	raw, err := codec.Marshal(tx)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	const epoch = uint32(600)
	// An archive with no transaction unit cannot supply original bytes.
	empty := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, empty.CloseAll()) })
	got, err := readNativeDirectFTOriginalBytes(empty, source, epoch, hash, len(raw))
	require.Error(t, err)
	require.Nil(t, got)
	got, err = readNativeDirectFTOriginalBytes(store, source, epoch, hash, len(raw))
	require.Error(t, err)
	require.Nil(t, got)
	require.NoError(t, store.Put(dataRetriever.TransactionUnit, hash, raw))
	// Disabled archive budget is not permission to perform a read.
	got, err = readNativeDirectFTOriginalBytes(store, source, epoch, hash, 0)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, got)
	got, err = readNativeDirectFTOriginalBytes(store, source, epoch, hash, len(raw)-1)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, got)
	got, err = readNativeDirectFTOriginalBytes(store, source, epoch, hash, len(raw))
	require.NoError(t, err)
	encoded, err := codec.Marshal(got)
	require.NoError(t, err)
	require.Equal(t, raw, encoded)
	// Editing the returned ordinary object cannot edit its retained original.
	got.Data = []byte("ordinary detached edit")
	again, err := readNativeDirectFTOriginalBytes(store, source, epoch, hash, len(raw))
	require.NoError(t, err)
	encoded, err = codec.Marshal(again)
	require.NoError(t, err)
	require.Equal(t, raw, encoded)
}

// These are the two normal native input container shapes. Shape acceptance
// is only a format observation, never authorization or execution.
func TestQualR38DirectFTOriginalInputContainers(t *testing.T) {
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
		Value: new(big.Int), GasPrice: 10, GasLimit: 100}
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: tx.SndAddr,
		CallValue: new(big.Int), CallType: vmData.DirectCall, GasPrice: tx.GasPrice, GasProvided: 90, Arguments: [][]byte{[]byte("TOKEN-abcdef"), {1}}},
		RecipientAddr: tx.RcvAddr, Function: core.BuiltInFunctionESDTTransfer}
	require.NoError(t, checkDirectHolderOriginalShape(tx, input))
	require.ErrorIs(t, checkNativeValueOriginalShape(tx, input), errDirectHolderRoute)
	input.AsyncArguments = &vmcommon.AsyncArguments{}
	require.NoError(t, checkNativeValueOriginalShape(tx, input))
	// A native EGLD payment is an ordinary, different original shape.
	payment := *tx
	payment.Value = big.NewInt(1)
	paymentInput := *input
	paymentInput.CallValue = big.NewInt(1)
	require.ErrorIs(t, checkNativeValueOriginalShape(&payment, &paymentInput), errDirectHolderRoute)
}

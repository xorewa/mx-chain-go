package transaction_test

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38, owner decision 53, condition 2: a transaction that names the
// reserved manager identity as its sender is rejected by the node's real
// signature verification — the key generator and the single signer the node
// builds for transactions (factory/crypto/cryptoComponents.go:
// signing.NewKeyGenerator(ed25519.NewEd25519()) and singlesig.Ed25519Signer),
// inside the intercepted transaction's own validity check. The control is the
// same transaction from a real key, which passes; so the rejection is the
// signature's and nothing else's.
func TestQualSP238ReservedManagerCannotBeATransactionSender(t *testing.T) {
	keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	signer := &singlesig.Ed25519Signer{}
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	signMarshaller, signHasher := &marshal.JsonMarshalizer{}, keccak.NewKeccak()
	protoMarshaller := &mock.MarshalizerMock{}
	chainID := []byte("chain")

	check := func(tx *dataTransaction.Transaction) error {
		raw, marshalErr := protoMarshaller.Marshal(tx)
		require.NoError(t, marshalErr)
		intercepted, createErr := transaction.NewInterceptedTransaction(raw, protoMarshaller, signMarshaller, keccak.NewKeccak(), keyGen, signer,
			converter, mock.NewOneShardCoordinatorMock(), createFreeTxFeeHandler(), &testscommon.WhiteListHandlerStub{},
			&testscommon.ArgumentParserMock{}, chainID, false, signHasher, versioning.NewTxVersionChecker(1),
			enableEpochsHandlerMock.NewEnableEpochsHandlerStub())
		require.NoError(t, createErr)
		return intercepted.CheckValidity()
	}
	build := func(sender []byte) *dataTransaction.Transaction {
		return &dataTransaction.Transaction{Nonce: 1, Value: big.NewInt(0), Data: []byte("setSpecialRole@00"), GasLimit: 60000000, GasPrice: 1000000000,
			RcvAddr: bytes.Clone(vm.ESDTSCAddress), SndAddr: sender, ChainID: chainID, Version: 1}
	}
	sign := func(tx *dataTransaction.Transaction) []byte {
		private, _ := keyGen.GeneratePair()
		message, signErr := tx.GetDataForSigning(converter, signMarshaller, signHasher)
		require.NoError(t, signErr)
		signature, signErr := signer.Sign(private, message)
		require.NoError(t, signErr)
		return signature
	}

	// Control: a real key signs the same transaction and it is valid.
	private, public := keyGen.GeneratePair()
	real, err := public.ToByteArray()
	require.NoError(t, err)
	control := build(real)
	message, err := control.GetDataForSigning(converter, signMarshaller, signHasher)
	require.NoError(t, err)
	control.Signature, err = signer.Sign(private, message)
	require.NoError(t, err)
	require.NoError(t, check(control))

	// The reserved manager as sender: rejected whatever the signature is.
	forged := build(bytes.Clone(vm.DRWAManagerAddress))
	random := make([]byte, 64)
	_, err = rand.Read(random)
	require.NoError(t, err)
	// R = the identity point's encoding and S = 0: the degenerate signature
	// that small-order tricks rely on.
	degenerate := append(append([]byte{1}, make([]byte, 31)...), make([]byte, 32)...)
	for label, signature := range map[string][]byte{
		"the control's valid signature":   control.Signature,
		"a signature by an unrelated key": sign(forged),
		"random bytes":                    random,
		"all zero":                        make([]byte, 64),
		"identity point and zero scalar":  degenerate,
		"the address twice":               append(bytes.Clone(vm.DRWAManagerAddress), vm.DRWAManagerAddress...),
	} {
		forged.Signature = signature
		require.Error(t, check(forged), label)
	}
	// The verifier itself, without the transaction around it.
	key, keyErr := keyGen.PublicKeyFromByteArray(vm.DRWAManagerAddress)
	if keyErr == nil {
		require.Error(t, signer.Verify(key, message, control.Signature))
		require.Error(t, signer.Verify(key, message, degenerate))
	}
}

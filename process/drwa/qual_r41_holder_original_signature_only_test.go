package drwa

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// A normal local signature-only observation is not the original native
// processor's source authorization. Sign only a fresh ephemeral synthetic
// transaction; use existing inert certificate-format bytes. Nothing is
// submitted to a processor or network and the business authority is absent.
func TestQualR41HolderDecisionSignatureOnlyRefusal(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: w.a.codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: w.a.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: w.n.coord,
		FeeHandler: &economicsmocks.EconomicsHandlerMock{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "T",
	}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.a, NativeContainer: container, Source: source,
		EnforcedAt: func(uint32, uint64) bool { return true }}}
	_, vectors := f2HolderVectors(t)
	var shape []byte
	for _, v := range vectors {
		if v.Kind == "proof_shape" && v.Name == "certificate-proof-shape-only" {
			var err error
			shape, err = hex.DecodeString(v.Hex)
			require.NoError(t, err)
		}
	}
	require.Len(t, shape, 310)
	packet, err := w.a.codec.frame(shape)
	require.NoError(t, err)
	// Use ephemeral sender's own ordinary public key, with the
	// real shard classification. No unowned account is authenticated.
	key, pub := source.KeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	for attempt := 0; source.Coordinator.ComputeId(sender) != w.n.shard && attempt < 256; attempt++ {
		key, pub = source.KeyGen.GeneratePair()
		sender, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	require.Equal(t, w.n.shard, source.Coordinator.ComputeId(sender))
	codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.n.store)
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		name := NativeHolderEligibilityFunction
		if class == HolderFinancialCrimeDecision {
			name = NativeHolderFinancialCrimeFunction
		}
		req := w.request(1)
		req.Class = class
		body := f2ProfileDecisionBody(t, codec, req, 0, true)
		tx := &nativeTx.Transaction{SndAddr: sender, RcvAddr: w.holder, Value: big.NewInt(0), GasPrice: 1, GasLimit: 30000,
			ChainID: []byte(source.ChainID), Version: core.InitialVersionOfTransaction,
			Data: []byte(name + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(packet))}
		signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, err)
		tx.Signature, err = source.Signer.Sign(key, signing)
		require.NoError(t, err)
		auth, err := nativeValidation.AuthenticateLeaseOriginal(source, tx)
		require.NoError(t, err)
		require.Nil(t, auth.NativeSourceAuthorization())
		parsed, err := owner.parseHolderDecisionOriginal(tx)
		require.NoError(t, err)
		require.Equal(t, class, parsed.class)
		hash := auth.Hash()
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: sender, Arguments: [][]byte{body, packet}, AsyncArguments: &vmcommon.AsyncArguments{},
			CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
			OriginalTxHash: hash, CurrentTxHash: hash, PrevTxHash: hash}, RecipientAddr: w.holder, Function: name}
		output, err := owner.ExecuteHolderDecisionOriginal(tx, auth, input, func(*vmcommon.VMOutput, func() error) error {
			t.Fatal("signature-only observation must not reach terminal continuation")
			return ErrHolderDecisionAdmission
		})
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.Nil(t, output)
		after, at := qualSP224State(t, w.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
}

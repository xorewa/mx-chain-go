package transaction_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP223HVerified is a verified-transactions handler that says every
// transaction was verified before, and counts what is asked of it.
type qualSP223HVerified struct{ asked, added int }

func (v *qualSP223HVerified) Remove([][]byte)                            {}
func (v *qualSP223HVerified) Add([][]byte)                               { v.added++ }
func (v *qualSP223HVerified) IsWhiteListed(process.InterceptedData) bool { v.asked++; return true }
func (v *qualSP223HVerified) IsWhiteListedAtLeastOne([][]byte) bool      { v.asked++; return true }
func (v *qualSP223HVerified) IsInterfaceNil() bool                       { return v == nil }

type qualSP223HWorld struct {
	t        *testing.T
	source   transaction.NativeValidationSource
	signer   *qualNativeReceiptCountingSigner
	verified *qualSP223HVerified
	key      crypto.PrivateKey
	sender   []byte
}

func qualSP223HNew(t *testing.T) *qualSP223HWorld {
	t.Helper()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(len(core.ESDTSCAddress), "erd")
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	w := &qualSP223HWorld{t: t, signer: &qualNativeReceiptCountingSigner{SingleSigner: &singlesig.Ed25519Signer{}}, verified: &qualSP223HVerified{}}
	w.source = transaction.NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: blake2b.NewBlake2b(), TxSignHasher: blake2b.NewBlake2b(),
		KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: w.signer, Converter: converter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
		ChainID:        "sp2-23-inert", Coordinator: coordinator, FeeHandler: &economicsmocks.EconomicsHandlerMock{},
		VerifiedTransactions: w.verified, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
	}
	var public crypto.PublicKey
	w.key, public = w.source.KeyGen.GeneratePair()
	w.sender, err = public.ToByteArray()
	require.NoError(t, err)
	return w
}

// signed returns a signed transaction of the world's sender to receiver.
func (w *qualSP223HWorld) signed(receiver []byte, data string, change func(*dataTransaction.Transaction)) *dataTransaction.Transaction {
	w.t.Helper()
	tx := &dataTransaction.Transaction{Value: big.NewInt(0), SndAddr: w.sender, RcvAddr: receiver, Data: []byte(data),
		ChainID: []byte(w.source.ChainID), Version: core.InitialVersionOfTransaction}
	if change != nil {
		change(tx)
	}
	message, err := tx.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(w.t, err)
	tx.Signature, err = (&singlesig.Ed25519Signer{}).Sign(w.key, message)
	require.NoError(w.t, err)
	return tx
}

// intercept is what the node's interception does with the same bytes, with a
// verified cache that knows nothing: the reference for "identically".
func (w *qualSP223HWorld) intercept(tx *dataTransaction.Transaction) (*transaction.NativeValidationReceipt, error) {
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(w.t, err)
	in, err := transaction.NewInterceptedTransaction(encoded, w.source.ProtoMarshalizer, w.source.SignMarshalizer, w.source.Hasher,
		w.source.KeyGen, &singlesig.Ed25519Signer{}, w.source.Converter, w.source.Coordinator, w.source.FeeHandler, &qualSP223HNothingVerified{},
		w.source.ArgsParser, []byte(w.source.ChainID), false, w.source.TxSignHasher, w.source.VersionChecker, w.source.EnableEpochsHandler)
	if err != nil {
		return nil, err
	}
	if err = in.CheckValidity(); err != nil {
		return nil, err
	}
	return in.NativeValidationReceipt(), nil
}

type qualSP223HNothingVerified struct{}

func (*qualSP223HNothingVerified) Remove([][]byte)                            {}
func (*qualSP223HNothingVerified) Add([][]byte)                               {}
func (*qualSP223HNothingVerified) IsWhiteListed(process.InterceptedData) bool { return false }
func (*qualSP223HNothingVerified) IsWhiteListedAtLeastOne([][]byte) bool      { return false }
func (v *qualSP223HNothingVerified) IsInterfaceNil() bool                     { return v == nil }

// DEFECTS item 25: a pooled lease-bound original that carries no receipt (it
// arrived as the answer to the node's own request, after the interceptor had
// seen its hash). The executing node observes its native validation itself:
// the same cryptographic path on the object it holds, on the node's own
// providers, with the verified cache neither asked nor told — here a cache
// that would call everything verified — and exactly one signature check.
func TestQualSP223ObservationAtExecutionForALeaseBoundOriginalWithoutReceipt(t *testing.T) {
	w := qualSP223HNew(t)
	tx := w.signed(core.ESDTSCAddress, "DRWARegisterToken@00@01@02", nil)
	receipt, err := transaction.ObserveNativeValidation(w.source, tx)
	require.NoError(t, err)
	require.NotNil(t, receipt)
	require.EqualValues(t, 1, w.signer.checks.Load(), "one signature check for an unguarded original")
	require.Zero(t, w.verified.asked, "the verified cache is not consulted")
	require.Zero(t, w.verified.added, "and not updated")

	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	hash := w.source.Hasher.Compute(string(encoded))
	require.Equal(t, encoded, receipt.OriginalBytes(), "the observation is of exactly the pooled bytes")
	require.Equal(t, hash, receipt.Hash())
	require.Empty(t, receipt.InnerBytes())
	// It verifies as an observation at execution, and as nothing else.
	require.NoError(t, transaction.VerifyNativeValidationReceipt(transaction.ObservationSource(w.source), receipt, tx, hash))
	require.Error(t, transaction.VerifyNativeValidationReceipt(w.source, receipt, tx, hash),
		"an observation at execution is not an interception's receipt")
	// For another transaction, or another hash, it verifies for nothing.
	other := w.signed(core.ESDTSCAddress, "DRWARegisterToken@00@01@03", nil)
	require.Error(t, transaction.VerifyNativeValidationReceipt(transaction.ObservationSource(w.source), receipt, other, hash))
	require.Error(t, transaction.VerifyNativeValidationReceipt(transaction.ObservationSource(w.source), receipt, tx, w.source.Hasher.Compute("x")))
	// The same original observed again: the same answer, one more check.
	again, err := transaction.ObserveNativeValidation(w.source, tx)
	require.NoError(t, err)
	require.Equal(t, receipt.Hash(), again.Hash())
	require.EqualValues(t, 2, w.signer.checks.Load())
}

// A lease-bound original that does not pass native validation is refused at
// execution exactly where the interception refuses the same bytes: a wrong
// signature, bytes altered after signing, another chain, a relayed form
// without its relayer's signature. The refusal is ErrNativeValidationNotObserved.
func TestQualSP223ObservationAtExecutionRefusesWhatInterceptionRefuses(t *testing.T) {
	w := qualSP223HNew(t)
	_, otherPublic := w.source.KeyGen.GeneratePair()
	other, err := otherPublic.ToByteArray()
	require.NoError(t, err)
	good := func() *dataTransaction.Transaction {
		return w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", nil)
	}
	cases := map[string]func() *dataTransaction.Transaction{
		"a signature of another key": func() *dataTransaction.Transaction { tx := good(); tx.SndAddr = other; return tx },
		"data altered after signing": func() *dataTransaction.Transaction {
			tx := good()
			tx.Data = []byte("DRWAActivateProgram@00@01@03")
			return tx
		},
		"a nonce altered after signing": func() *dataTransaction.Transaction { tx := good(); tx.Nonce = 9; return tx },
		"gas altered after signing":     func() *dataTransaction.Transaction { tx := good(); tx.GasLimit = 77; return tx },
		"no signature":                  func() *dataTransaction.Transaction { tx := good(); tx.Signature = nil; return tx },
		"a signature cut short":         func() *dataTransaction.Transaction { tx := good(); tx.Signature = tx.Signature[:32]; return tx },
		"a relayer named without its signature": func() *dataTransaction.Transaction {
			return w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", func(tx *dataTransaction.Transaction) { tx.RelayerAddr = other })
		},
		"a guardian named without the guarded option": func() *dataTransaction.Transaction {
			return w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", func(tx *dataTransaction.Transaction) { tx.GuardianAddr = other })
		},
		"the guarded option without a guardian's signature": func() *dataTransaction.Transaction {
			return w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", func(tx *dataTransaction.Transaction) {
				tx.GuardianAddr, tx.Version, tx.Options = other, 2, dataTransaction.MaskGuardedTransaction
			})
		},
	}
	for label, build := range cases {
		tx := build()
		_, intercepted := w.intercept(tx)
		before := w.signer.checks.Load()
		receipt, observeErr := transaction.ObserveNativeValidation(w.source, tx)
		t.Logf("SP2-23_OBSERVE %-52s interception: %v | at execution: %v", label, intercepted, observeErr)
		require.Error(t, intercepted, "%s: the interception refuses these bytes", label)
		require.ErrorIs(t, observeErr, transaction.ErrNativeValidationNotObserved, label)
		require.Equal(t, transaction.ErrNativeValidationNotObserved.Error()+": "+intercepted.Error(), observeErr.Error(),
			"%s: refused for the interception's own reason", label)
		require.Nil(t, receipt, label)
		require.LessOrEqual(t, w.signer.checks.Load()-before, int64(2), label)
	}
	require.Zero(t, w.verified.asked)
	// The control: the unaltered original is observed.
	_, err = transaction.ObserveNativeValidation(w.source, good())
	require.NoError(t, err)

	// A guarded original with both signatures: observed, with two signature
	// checks — the sender's and the guardian's; with the guardian's signature
	// of another key it is refused as the interception refuses it.
	guardianKey, guardianPublic := w.source.KeyGen.GeneratePair()
	guardian, err := guardianPublic.ToByteArray()
	require.NoError(t, err)
	guarded := w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", func(tx *dataTransaction.Transaction) {
		tx.GuardianAddr, tx.Version, tx.Options = guardian, 2, dataTransaction.MaskGuardedTransaction
	})
	message, err := guarded.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(t, err)
	guarded.GuardianSignature, err = (&singlesig.Ed25519Signer{}).Sign(guardianKey, message)
	require.NoError(t, err)
	before := w.signer.checks.Load()
	receipt, err := transaction.ObserveNativeValidation(w.source, guarded)
	require.NoError(t, err)
	require.NotNil(t, receipt)
	require.EqualValues(t, 2, w.signer.checks.Load()-before, "two signature checks for a guarded original")
	wrongKey, _ := w.source.KeyGen.GeneratePair()
	guarded.GuardianSignature, err = (&singlesig.Ed25519Signer{}).Sign(wrongKey, message)
	require.NoError(t, err)
	_, intercepted := w.intercept(guarded)
	require.Error(t, intercepted)
	_, err = transaction.ObserveNativeValidation(w.source, guarded)
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
	require.Equal(t, transaction.ErrNativeValidationNotObserved.Error()+": "+intercepted.Error(), err.Error())
}

// Ordinary transactions are untouched: the observation at execution refuses
// everything that is not a lease-bound original of the ESDT system contract,
// before any marshalling or signature check.
func TestQualSP223ObservationAtExecutionServesLeaseBoundOriginalsOnly(t *testing.T) {
	w := qualSP223HNew(t)
	_, otherPublic := w.source.KeyGen.GeneratePair()
	receiver, err := otherPublic.ToByteArray()
	require.NoError(t, err)
	for label, tx := range map[string]*dataTransaction.Transaction{
		"a plain transfer":                             w.signed(receiver, "", nil),
		"a transfer with data":                         w.signed(receiver, "DRWARegisterToken@00", nil),
		"an ordinary call of the ESDT system contract": w.signed(core.ESDTSCAddress, "issue@00@01", nil),
		"a DRWA driver operation (not lease-bound)":    w.signed(core.ESDTSCAddress, "DRWAAcknowledgePhase@00", nil),
		"a lease-bound name sent to another address":   w.signed(receiver, "DRWAActivateProgram@00", nil),
		"a lease-bound name in lower case":             w.signed(core.ESDTSCAddress, "drwaactivateprogram@00", nil),
	} {
		require.False(t, transaction.RequiresDRWANativeValidationReceipt(tx), label)
		receipt, observeErr := transaction.ObserveNativeValidation(w.source, tx)
		require.ErrorIs(t, observeErr, transaction.ErrNativeValidationNotObserved, label)
		require.Nil(t, receipt, label)
	}
	receipt, err := transaction.ObserveNativeValidation(w.source, nil)
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
	require.Nil(t, receipt)
	require.Zero(t, w.signer.checks.Load(), "no signature check for anything that is not lease-bound")
	require.Zero(t, w.verified.asked)
	// A source without its providers observes nothing.
	_, err = transaction.ObserveNativeValidation(transaction.NativeValidationSource{}, w.signed(core.ESDTSCAddress, "DRWARegisterToken@00", nil))
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
	broken := w.source
	broken.Signer = nil
	_, err = transaction.ObserveNativeValidation(broken, w.signed(core.ESDTSCAddress, "DRWARegisterToken@00", nil))
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
}

type qualSP223HFailingMarshaller struct{ marshal.Marshalizer }

func (qualSP223HFailingMarshaller) Marshal(interface{}) ([]byte, error) {
	return nil, process.ErrNilMarshalizer
}

// The handler an observation runs with never calls anything verified and
// records nothing; and a source whose marshaller fails observes nothing.
func TestQualSP223ObservationSourceVerifiesNothingBeforehand(t *testing.T) {
	w := qualSP223HNew(t)
	never := transaction.ObservationSource(w.source).VerifiedTransactions
	require.False(t, never.IsInterfaceNil())
	require.False(t, never.IsWhiteListed(nil))
	require.False(t, never.IsWhiteListedAtLeastOne([][]byte{[]byte("hash")}))
	never.Add([][]byte{[]byte("hash")})
	never.Remove([][]byte{[]byte("hash")})
	require.False(t, never.IsWhiteListedAtLeastOne([][]byte{[]byte("hash")}), "nothing was recorded")
	require.Same(t, w.verified, w.source.VerifiedTransactions.(*qualSP223HVerified), "the node's own source keeps its handler")

	failing := w.source
	failing.ProtoMarshalizer = qualSP223HFailingMarshaller{w.source.ProtoMarshalizer}
	receipt, err := transaction.ObserveNativeValidation(failing, w.signed(core.ESDTSCAddress, "DRWARegisterToken@00", nil))
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
	require.ErrorIs(t, err, process.ErrNilMarshalizer)
	require.Nil(t, receipt)
	require.Zero(t, w.signer.checks.Load())
}

// FINDING, recorded as a run (DEFECTS item 25; not a property to keep). The
// native validation path the observation at execution runs is not only
// cryptography: its first step asks the node's fee handler whether the
// transaction's values are valid NOW. A validator that intercepted the
// original holds a receipt made when the answer was yes and asks nothing at
// execution; a validator that observes at execution, after the answer has
// changed (an activation epoch between the two), is refused. The same
// transaction, two answers, depending only on which validator holds a
// receipt.
func TestQualSP223FindingObservationAtExecutionCanDisagreeWithAnEarlierReceipt(t *testing.T) {
	w := qualSP223HNew(t)
	fees := &economicsmocks.EconomicsHandlerMock{}
	w.source.FeeHandler = fees
	tx := w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", nil)

	// The epoch of interception: the values are valid; the validator that
	// intercepts gets its receipt.
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	in, err := transaction.NewInterceptedTransaction(encoded, w.source.ProtoMarshalizer, w.source.SignMarshalizer, w.source.Hasher,
		w.source.KeyGen, w.source.Signer, w.source.Converter, w.source.Coordinator, w.source.FeeHandler, &qualSP223HNothingVerified{},
		w.source.ArgsParser, []byte(w.source.ChainID), false, w.source.TxSignHasher, w.source.VersionChecker, w.source.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, in.CheckValidity())
	earlier := in.NativeValidationReceipt()
	require.NotNil(t, earlier, "the intercepting validator holds a receipt")

	// The epoch of execution: the fee handler's answer for the same bytes
	// has changed.
	fees.CheckValidityTxValuesCalled = func(data.TransactionWithFeeHandler) error { return process.ErrInsufficientGasLimitInTx }
	observed, err := transaction.ObserveNativeValidation(w.source, tx)
	t.Logf("SP2-23_FINDING the receipt holder: a receipt from the earlier epoch; the observer at execution: %v", err)
	require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved)
	require.ErrorIs(t, err, process.ErrInsufficientGasLimitInTx)
	require.Nil(t, observed)
	// The receipt of the earlier epoch still names exactly this transaction.
	require.Equal(t, encoded, earlier.OriginalBytes())
}

// RELATED EDGE, recorded as a run (exists without the observation at
// execution; not a property to keep). A receipt names the value of
// EnableSignedTxWithHash under which the interception ran; the lease verifies
// it against a source whose value is the flag's AT EXECUTION. A receipt made
// before that flag's activation epoch and verified after it does not verify,
// although the transaction and its signature are the same: at the validators
// that hold a receipt this is the lease's refusal with vm.ErrDRWAExecution.
func TestQualSP223FindingAReceiptDoesNotVerifyAcrossTheSignedWithHashFlag(t *testing.T) {
	w := qualSP223HNew(t)
	nothing := &qualSP223HNothingVerified{}
	w.source.VerifiedTransactions = nothing
	tx := w.signed(core.ESDTSCAddress, "DRWAActivateProgram@00@01@02", nil)
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	// Interception before the flag's activation epoch.
	in, err := transaction.NewInterceptedTransaction(encoded, w.source.ProtoMarshalizer, w.source.SignMarshalizer, w.source.Hasher,
		w.source.KeyGen, w.source.Signer, w.source.Converter, w.source.Coordinator, w.source.FeeHandler, nothing, w.source.ArgsParser,
		[]byte(w.source.ChainID), false, w.source.TxSignHasher, w.source.VersionChecker, w.source.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, in.CheckValidity())
	receipt := in.NativeValidationReceipt()
	require.NotNil(t, receipt)
	hash := w.source.Hasher.Compute(string(encoded))
	before := w.source
	before.EnableSignedTxWithHash = false
	require.NoError(t, transaction.VerifyNativeValidationReceipt(before, receipt, tx, hash), "in the epoch of interception the receipt verifies")
	// Execution after the flag's activation epoch: the consumer sets the
	// source's value from the flag at execution.
	after := w.source
	after.EnableSignedTxWithHash = true
	err = transaction.VerifyNativeValidationReceipt(after, receipt, tx, hash)
	t.Logf("SP2-23_FINDING the same receipt after the flag's activation: %v", err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	// A validator that observes at execution under the flag's new value is
	// not refused for this transaction (its signature is over the plain
	// data, which the new flag still admits when the hash option is unset).
	observed, err := transaction.ObserveNativeValidation(after, tx)
	t.Logf("SP2-23_FINDING an observation at execution under the new flag value: receipt=%v err=%v", observed != nil, err)
}

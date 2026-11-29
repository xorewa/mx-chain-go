package transaction_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// PREPARATION (construction C of DEFECT25_CONSTRUCTIONS.md; consumed by
// nothing; discarded if the owner chooses another construction).

func (w *qualSP223HWorld) other() (crypto.PrivateKey, []byte) {
	w.t.Helper()
	key, public := w.source.KeyGen.GeneratePair()
	address, err := public.ToByteArray()
	require.NoError(w.t, err)
	return key, address
}

func (w *qualSP223HWorld) sign(key crypto.PrivateKey, tx *dataTransaction.Transaction) []byte {
	w.t.Helper()
	message, err := tx.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(w.t, err)
	signature, err := (&singlesig.Ed25519Signer{}).Sign(key, message)
	require.NoError(w.t, err)
	return signature
}

// The executing node authenticates a lease-bound original it holds by
// exactly three checks — the sender's signature, the guardian's co-signature,
// the relayed form — with no verified cache, and reports what it found.
func TestQualSP223LeaseOriginalIsAuthenticatedAtExecutionByItsSignaturesOnly(t *testing.T) {
	w := qualSP223HNew(t)
	const data = "DRWAActivateProgram@00@01@02"
	tx := w.signed(core.ESDTSCAddress, data, nil)
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)

	plain, err := transaction.AuthenticateLeaseOriginal(w.source, tx)
	require.NoError(t, err)
	require.Equal(t, w.source.Hasher.Compute(string(encoded)), plain.Hash(), "of exactly the held bytes")
	require.False(t, plain.Guarded())
	require.False(t, plain.Relayed())
	require.EqualValues(t, 1, w.signer.checks.Load(), "one signature check")
	require.Zero(t, w.verified.asked, "the verified cache is not consulted")
	require.Zero(t, w.verified.added)

	// Guarded: the co-signature is checked as well.
	guardianKey, guardian := w.other()
	guarded := w.signed(core.ESDTSCAddress, data, func(tx *dataTransaction.Transaction) {
		tx.GuardianAddr, tx.Version, tx.Options = guardian, 2, dataTransaction.MaskGuardedTransaction
	})
	guarded.GuardianSignature = w.sign(guardianKey, guarded)
	before := w.signer.checks.Load()
	result, err := transaction.AuthenticateLeaseOriginal(w.source, guarded)
	require.NoError(t, err)
	require.True(t, result.Guarded())
	require.False(t, result.Relayed())
	require.EqualValues(t, 2, w.signer.checks.Load()-before, "two signature checks")

	// Relayed (version 3): reported as relayed, the relayer's signature checked.
	relayerKey, relayer := w.other()
	relayed := w.signed(core.ESDTSCAddress, data, func(tx *dataTransaction.Transaction) { tx.RelayerAddr, tx.Version = relayer, 2 })
	relayed.RelayerSignature = w.sign(relayerKey, relayed)
	before = w.signer.checks.Load()
	result, err = transaction.AuthenticateLeaseOriginal(w.source, relayed)
	require.NoError(t, err)
	require.True(t, result.Relayed(), "the caller learns that the original is relayed")
	require.False(t, result.Guarded())
	require.EqualValues(t, 2, w.signer.checks.Load()-before)

	// Refusals: every one a property of the bytes.
	wrongKey, stranger := w.other()
	cases := map[string]func() *dataTransaction.Transaction{
		"a signature of another key":    func() *dataTransaction.Transaction { c := *tx; c.SndAddr = stranger; return &c },
		"data altered after signing":    func() *dataTransaction.Transaction { c := *tx; c.Data = []byte(data + "@03"); return &c },
		"a nonce altered after signing": func() *dataTransaction.Transaction { c := *tx; c.Nonce = 9; return &c },
		"gas altered after signing":     func() *dataTransaction.Transaction { c := *tx; c.GasLimit = 77; return &c },
		"no signature":                  func() *dataTransaction.Transaction { c := *tx; c.Signature = nil; return &c },
		"a signature cut short":         func() *dataTransaction.Transaction { c := *tx; c.Signature = c.Signature[:32]; return &c },
		"another chain": func() *dataTransaction.Transaction {
			return w.signed(core.ESDTSCAddress, data, func(tx *dataTransaction.Transaction) { tx.ChainID = []byte("another") })
		},
		"a guardian named without the guarded option": func() *dataTransaction.Transaction {
			return w.signed(core.ESDTSCAddress, data, func(tx *dataTransaction.Transaction) { tx.GuardianAddr = guardian })
		},
		"the guarded option without the guardian's signature": func() *dataTransaction.Transaction { c := *guarded; c.GuardianSignature = nil; return &c },
		"the guardian's signature of another key": func() *dataTransaction.Transaction {
			c := *guarded
			c.GuardianSignature = w.sign(wrongKey, guarded)
			return &c
		},
		"a relayer named without its signature": func() *dataTransaction.Transaction { c := *relayed; c.RelayerSignature = nil; return &c },
		"a relayer's signature without a relayer": func() *dataTransaction.Transaction {
			c := *tx
			c.RelayerSignature = w.sign(relayerKey, tx)
			return &c
		},
		"the relayer's signature of another key": func() *dataTransaction.Transaction {
			c := *relayed
			c.RelayerSignature = w.sign(wrongKey, relayed)
			return &c
		},
	}
	for label, build := range cases {
		result, err = transaction.AuthenticateLeaseOriginal(w.source, build())
		require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated, label)
		require.Nil(t, result, label)
	}
	require.Zero(t, w.verified.asked)

	// The function authenticates whatever original it is handed and says
	// whether it is lease-bound; which originals reach a lease is the caller's
	// decision (the metachain transaction processor's DRWA entry). The earlier
	// rows' guard tests hand the lease such originals as their controls.
	require.True(t, result == nil || !result.LeaseBound())
	_, receiver := w.other()
	for label, ordinary := range map[string]*dataTransaction.Transaction{
		"a plain transfer": w.signed(receiver, "", nil),
		"an ordinary call of the ESDT system contract": w.signed(core.ESDTSCAddress, "issue@00@01", nil),
		"a DRWA driver operation":                      w.signed(core.ESDTSCAddress, "DRWAAcknowledgePhase@00", nil),
		"a lease-bound name sent to another address":   w.signed(receiver, data, nil),
	} {
		authenticated, authErr := transaction.AuthenticateLeaseOriginal(w.source, ordinary)
		require.NoError(t, authErr, label)
		require.False(t, authenticated.LeaseBound(), label)
		// And it is authenticated, not waved through: the same bytes with
		// another key's signature are refused.
		forged := *ordinary
		forged.Signature = w.sign(wrongKey, ordinary)
		_, authErr = transaction.AuthenticateLeaseOriginal(w.source, &forged)
		require.ErrorIs(t, authErr, transaction.ErrLeaseOriginalNotAuthenticated, label)
	}
	leaseBound, err := transaction.AuthenticateLeaseOriginal(w.source, tx)
	require.NoError(t, err)
	require.True(t, leaseBound.LeaseBound())
	before = w.signer.checks.Load()
	_, err = transaction.AuthenticateLeaseOriginal(w.source, nil)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.Equal(t, before, w.signer.checks.Load(), "no signature check without a transaction")
	// A source without providers is a fault of the NODE, with its own error:
	// never a denial of the transaction. A nil result answers no.
	_, err = transaction.AuthenticateLeaseOriginal(transaction.NativeValidationSource{}, tx)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.NotErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	broken := w.source
	broken.VersionChecker = nil
	_, err = transaction.AuthenticateLeaseOriginal(broken, tx)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.NotErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.NoError(t, w.source.CheckCompleteForLeaseAuthentication())
	failing := w.source
	failing.ProtoMarshalizer = qualSP223HFailingMarshaller{w.source.ProtoMarshalizer}
	_, err = transaction.AuthenticateLeaseOriginal(failing, tx)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	var none *transaction.LeaseOriginalAuthentication
	require.Nil(t, none.Hash())
	require.False(t, none.Guarded())
	require.False(t, none.Relayed())
}

// The two findings of DEFECTS item 25, re-run against this construction.
// (1) A change of the fee rules between two epochs does NOT change the
// answer: the fee handler is not asked. Nor does any flag of the epoch that
// admits or refuses relayed transactions. (2) The one epoch-dependent input
// is whether a signature over the transaction's hash is admitted: the answer
// for the same bytes follows the value the caller gives for the epoch of
// execution — the same for every validator executing that block — and an
// original signed over its plain data is authenticated under both values.
func TestQualSP223LeaseOriginalAuthenticationAcrossEpochs(t *testing.T) {
	w := qualSP223HNew(t)
	const callData = "DRWAActivateProgram@00@01@02"
	tx := w.signed(core.ESDTSCAddress, callData, nil)
	first, err := transaction.AuthenticateLeaseOriginal(w.source, tx)
	require.NoError(t, err)

	// (1) the fee rules change; the flags of the epoch change.
	asked := 0
	later := w.source
	later.FeeHandler = &economicsmocks.EconomicsHandlerMock{
		CheckValidityTxValuesCalled:  func(data.TransactionWithFeeHandler) error { asked++; return process.ErrInsufficientGasLimitInTx },
		MaxGasPriceSetGuardianCalled: func() uint64 { asked++; return 0 },
	}
	second, err := transaction.AuthenticateLeaseOriginal(later, tx)
	require.NoError(t, err, "a changed fee rule does not change the answer")
	require.Equal(t, first.Hash(), second.Hash())
	require.Zero(t, asked, "the fee handler is not asked")
	_, observeErr := transaction.ObserveNativeValidation(later, tx)
	require.ErrorIs(t, observeErr, process.ErrInsufficientGasLimitInTx, "the whole-validation observation is refused by the same change")
	relayerKey, relayer := w.other()
	relayed := w.signed(core.ESDTSCAddress, callData, func(tx *dataTransaction.Transaction) { tx.RelayerAddr, tx.Version = relayer, 2 })
	relayed.RelayerSignature = w.sign(relayerKey, relayed)
	for label, flags := range map[string]common.EnableEpochsHandler{
		"no flag":                           enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		"relayed version 3 admitted":        enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.RelayedTransactionsV3Flag),
		"relayed versions 1 and 2 disabled": enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.RelayedTransactionsV1V2DisableFlag),
	} {
		epoch := w.source
		epoch.EnableEpochsHandler = flags
		result, flagErr := transaction.AuthenticateLeaseOriginal(epoch, relayed)
		require.NoError(t, flagErr, label)
		require.True(t, result.Relayed(), label)
		plain, flagErr := transaction.AuthenticateLeaseOriginal(epoch, tx)
		require.NoError(t, flagErr, label)
		require.Equal(t, first.Hash(), plain.Hash(), label)
	}

	// (2) signed over the hash: the answer follows the execution epoch's rule.
	hashed := w.signed(core.ESDTSCAddress, callData, func(tx *dataTransaction.Transaction) {
		tx.Version, tx.Options = 2, dataTransaction.MaskSignedWithHash
	})
	before, after := w.source, w.source
	before.EnableSignedTxWithHash, after.EnableSignedTxWithHash = false, true
	_, err = transaction.AuthenticateLeaseOriginal(before, hashed)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.ErrorIs(t, err, process.ErrTransactionSignedWithHashIsNotEnabled, "not admitted while the option is not enabled")
	admitted, err := transaction.AuthenticateLeaseOriginal(after, hashed)
	require.NoError(t, err, "admitted once it is")
	require.NotNil(t, admitted)
	for _, source := range []transaction.NativeValidationSource{before, after} {
		plain, plainErr := transaction.AuthenticateLeaseOriginal(source, tx)
		require.NoError(t, plainErr, "an original signed over its plain data is authenticated under both values")
		require.Equal(t, first.Hash(), plain.Hash())
	}
	// Every validator of one block gives the same value: the same answer.
	for i := 0; i < 3; i++ {
		_, err = transaction.AuthenticateLeaseOriginal(before, hashed)
		require.ErrorIs(t, err, process.ErrTransactionSignedWithHashIsNotEnabled)
		again, againErr := transaction.AuthenticateLeaseOriginal(after, hashed)
		require.NoError(t, againErr)
		require.Equal(t, admitted.Hash(), again.Hash())
	}
}

// Construction C keeps the parts of the native integrity check that no epoch
// changes (the integrity mapping of DEFECTS item 25): the version rule, the
// transaction's own integrity and the address lengths. Each alone, on an
// original whose signature is valid for exactly those bytes, is refused -
// and the interception's whole validation refuses the same bytes, for the
// same native error; the same original without the defect is authenticated.
// A fee handler that counts every question is asked nothing in any case.
func TestQualSP223LeaseOriginalAuthenticationKeepsTheEpochIndependentIntegrityChecks(t *testing.T) {
	w := qualSP223HNew(t)
	const call = "DRWAActivateProgram@00@01@02"
	exact := w.signed(core.ESDTSCAddress, call, nil)
	_, err := transaction.AuthenticateLeaseOriginal(w.source, exact)
	require.NoError(t, err)
	long := make([]byte, core.MaxUserNameLength+1)
	for label, defect := range map[string]struct {
		change func(tx *dataTransaction.Transaction)
		native error
	}{
		"a version below the node's minimum": {func(tx *dataTransaction.Transaction) { tx.Version = 0 }, core.ErrInvalidTransactionVersion},
		"the initial version with options":   {func(tx *dataTransaction.Transaction) { tx.Options = 1 << 7 }, core.ErrInvalidTransactionVersion},
		"a negative value":                   {func(tx *dataTransaction.Transaction) { tx.Value = big.NewInt(-1) }, data.ErrNegativeValue},
		"a receiver user name too long":      {func(tx *dataTransaction.Transaction) { tx.RcvUserName = long }, data.ErrInvalidUserNameLength},
		"a sender user name too long":        {func(tx *dataTransaction.Transaction) { tx.SndUserName = long }, data.ErrInvalidUserNameLength},
	} {
		tx := w.signed(core.ESDTSCAddress, call, defect.change)
		authentication, refused := transaction.AuthenticateLeaseOriginal(w.source, tx)
		require.ErrorIs(t, refused, transaction.ErrLeaseOriginalNotAuthenticated, label)
		require.ErrorIs(t, refused, defect.native, label)
		require.Nil(t, authentication, label)
		// The interception's whole validation refuses the same bytes.
		_, interceptErr := w.intercept(tx)
		require.ErrorIs(t, interceptErr, defect.native, label)
	}
	// Without a signature the original is not one a lease can bind.
	unsigned := w.signed(core.ESDTSCAddress, call, nil)
	unsigned.Signature = nil
	_, err = transaction.AuthenticateLeaseOriginal(w.source, unsigned)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.ErrorIs(t, err, data.ErrNilSignature)
	// A source without a version checker or a converter is the node's fault.
	bare := w.source
	bare.VersionChecker = nil
	_, err = transaction.AuthenticateLeaseOriginal(bare, exact)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	bare = w.source
	bare.Converter = nil
	_, err = transaction.AuthenticateLeaseOriginal(bare, exact)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	_, err = transaction.AuthenticateLeaseOriginal(w.source, exact)
	require.NoError(t, err)
}

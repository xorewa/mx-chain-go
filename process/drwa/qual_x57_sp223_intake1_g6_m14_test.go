package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The G6 owner cannot issue an M14 decision (owner 101(a)). This test-only
// native original uses a second, ephemeral synthetic issuer on the same store.
// The key is held only in memory and every original receives its own native
// validation receipt before the installed processor executes it.
func x57SP223Issuer(t *testing.T, w *closingLeaseWorld) (crypto.PrivateKey, []byte) {
	t.Helper()
	source := w.candidate.native.source
	for {
		key, pub := source.KeyGen.GeneratePair()
		issuer, err := pub.ToByteArray()
		require.NoError(t, err)
		if bytes.Equal(issuer, w.tx.SndAddr) || !source.Coordinator.SameShard(issuer, w.tx.SndAddr) {
			continue
		}
		account, err := w.store.LoadAccount(issuer)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1000000000000000000)))
		require.NoError(t, w.store.SaveAccount(account))
		return key, issuer
	}
}

func x57SP223OriginalAs(t *testing.T, w *closingLeaseWorld, key crypto.PrivateKey, issuer, callData []byte, nonce uint64) (vmcommon.ReturnCode, error) {
	t.Helper()
	source := w.candidate.native.source
	tx := &nativeTx.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: bytes.Clone(issuer),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: source.FeeHandler.MinGasPrice(), GasLimit: 60000000,
		Data: bytes.Clone(callData), ChainID: bytes.Clone(w.tx.ChainID), Version: core.InitialVersionOfTransaction}
	require.NoError(t, source.FeeHandler.CheckValidityTxValues(tx))
	signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, signing)
	require.NoError(t, err)
	raw, err := source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	checked, err := nativeValidation.NewInterceptedTransaction(raw, source.ProtoMarshalizer, source.SignMarshalizer,
		source.Hasher, source.KeyGen, source.Signer, source.Converter, source.Coordinator, source.FeeHandler,
		source.VerifiedTransactions, source.ArgsParser, tx.ChainID,
		source.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), source.TxSignHasher,
		versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), source.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, checked.CheckValidity())
	receipt := checked.NativeValidationReceipt()
	require.NotNil(t, receipt)
	native, ok := w.processor.(interface {
		ExecuteSmartContractTransactionWithDRWA(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler, any) (vmcommon.ReturnCode, error)
	})
	require.True(t, ok)
	w.confirmEpoch()
	return native.ExecuteSmartContractTransactionWithDRWA(checked.Transaction().(*nativeTx.Transaction), nil, w.target(t), receipt)
}

// SYNTHETIC — localnet/in-process only; does not satisfy any authentic-source
// requirement (entry 296). These exact synthetic G6 bytes and their test keys
// are the pre-existing SP2-38 fixture. The test joins original native writer
// calls on one store; it does not claim a real appointment or a token family.
func TestX57SP223INTAKE1NativeG6M14IssueAndWithdrawal(t *testing.T) {
	e := sp238EnrolNew(t, sp238EnrolOptions{})
	e.arm(3000000)
	code, err := e.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	for i, body := range [][]byte{e.appointment.admission, e.appointment.independent} {
		version := qualScopedHash("VERSION", e.scope, nil, body)
		require.Equal(t, qualRecordFrame(e.scope, version), e.heads()[i])
		require.Equal(t, qualRecordFrame(e.scope, nil, body), e.system(append([]byte(scopedAdmissionPrefix+"version@"), version...)))
	}
	require.Empty(t, e.system(append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope)...)),
		"native enrolment installs purpose heads, not the legacy scope-wide head")

	admitOperation, err := e.ingress.AdmissionOperation(3000000, 100)
	require.NoError(t, err)
	withdrawOperation, err := e.ingress.WithdrawalOperation(4000000, 100)
	require.NoError(t, err)
	e.w.candidate.operations.run[AdmissionDecisionFunctionName] = admitOperation
	e.w.candidate.operations.run[AdmissionWithdrawalFunctionName] = withdrawOperation
	set := qualA38Split(e.appointment.admission)
	members := qualA38Split(set[5])
	_, keys := qualA38Keys(0)
	issuerKey, issuer := x57SP223Issuer(t, e.w)
	ctx := &registrationApprovalContext{network: []byte(sp238Domain), scopeOwner: bytes.Clone(e.appointment.owner),
		programme: bytes.Clone(e.appointment.programme), issuer: bytes.Clone(issuer),
		admission: registrationApprovalAuthority{role: qualA38Split(set[6])[0], scope: bytes.Clone(e.scope),
			setID: bytes.Clone(set[1]), version: bytes.Clone(set[2]), body: bytes.Clone(e.appointment.admission),
			bodyHash: bytes.Clone(e.appointment.admissionHash), threshold: 3, members: members}}
	r := &sp238Registration{t: t, w: e.w, ctx: ctx}
	w := &sp238Withdrawal{sp238Registration: r, scope: bytes.Clone(e.scope)}
	a := &sp238Admission{sp238Withdrawal: w, version: []byte("decision-1"),
		commitment: []byte("SYNTHETIC native intake-1 decision"), validUntil: 5000}
	proof := w.signed(a.admissionRequest(), "admission", 0, 950, 1040, keys, 0, 2, 4)
	data := AdmissionDecisionFunctionName
	for _, argument := range [][]byte{e.appointment.owner, e.appointment.programme, a.version, a.commitment,
		qualA38U64(a.validUntil), proof} {
		data += "@" + hex.EncodeToString(argument)
	}
	code, err = x57SP223OriginalAs(t, e.w, issuerKey, issuer, []byte(data), 0)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	decisionKey := append([]byte(scopedAdmissionPrefix+"decision@"), a.id()...)
	require.Equal(t, a.body(), e.system(decisionKey))
	standingKey := append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", e.scope, ctx.issuer)...)
	require.Equal(t, make([]byte, 8), e.system(standingKey))

	w.id, w.decision, w.outer = a.id(), a.body(), a.outerAdmission()
	withdrawalProof := w.signed(w.request(), "withdrawal", binary.BigEndian.Uint64(set[2]), 950, 1040, keys, 0, 2, 4)
	withdrawData := AdmissionWithdrawalFunctionName
	for _, argument := range [][]byte{e.appointment.owner, e.appointment.programme, ctx.issuer, a.version, withdrawalProof} {
		withdrawData += "@" + hex.EncodeToString(argument)
	}
	withdraw := e.w.another(t, []byte(withdrawData), big.NewInt(0), 60000000)
	code, err = withdraw(e.w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, a.body(), e.system(append([]byte(scopedAdmissionPrefix+"withdrawn@"), a.id()...)))
	require.NotEqual(t, make([]byte, 8), e.system(standingKey))
	withdrawnStanding := bytes.Clone(e.system(standingKey))
	issuerAccount, err := e.w.store.LoadAccount(issuer)
	require.NoError(t, err)
	issuerNonce := issuerAccount.(state.UserAccountHandler).GetNonce()

	// Owner entries 102/133 retain strict withdrawal. The experimental
	// legacy M14 operation has no lawful re-admission owner: a new decision
	// version and a new signature cannot silently reset this standing.
	second := &sp238Admission{sp238Withdrawal: w, version: []byte("decision-2"),
		commitment: []byte("SYNTHETIC attempted post-withdrawal decision"), validUntil: 5000}
	secondProof := w.signed(second.admissionRequest(), "admission", 0, 950, 1040, keys, 0, 2, 4)
	secondData := AdmissionDecisionFunctionName
	for _, argument := range [][]byte{e.appointment.owner, e.appointment.programme, second.version, second.commitment,
		qualA38U64(second.validUntil), secondProof} {
		secondData += "@" + hex.EncodeToString(argument)
	}
	code, err = x57SP223OriginalAs(t, e.w, issuerKey, issuer, []byte(secondData), issuerNonce)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, e.system(append([]byte(scopedAdmissionPrefix+"decision@"), second.id()...)))
	require.Equal(t, withdrawnStanding, e.system(standingKey))
	require.Empty(t, e.system(append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope)...)),
		"a refused re-admission must not create a generic scope head")
}

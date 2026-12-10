package drwa

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeTransaction "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Component integration only: actual signed native ingress, native account
// persistence and proof reads; labelled synthetic canonical and stage owners.
// No production supplier is installed, and no appointment/funding/profile or
// positive route qualification is asserted by these experimental facts.
func TestQualR22SP230SignedConsentToCurrentStages(t *testing.T) {
	t.Run("unguarded", func(t *testing.T) { qualR22SP230SignedConsentToStages(t, false) })
	t.Run("guarded", func(t *testing.T) { qualR22SP230SignedConsentToStages(t, true) })
}

func qualR22SP230SignedConsentToStages(t *testing.T, useGuardian bool) {
	t.Helper()
	ctx := qualConsentContextConfig(t, config.EnableEpochs{AutoBalanceDataTriesEnableEpoch: math.MaxUint32})
	const epoch = uint32(3) // existing synthetic canonical fixture's execution epoch
	sk, pk := qualNativeAccountKeyGen.GeneratePair()
	address, err := pk.ToByteArray()
	require.NoError(t, err)
	a, err := ctx.Accounts.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(1000000000)))
	require.NoError(t, ctx.Accounts.SaveAccount(a))
	scope := qualConsentScope()
	scope.Address = bytes.Clone(address)
	guardianSK, guardianPK := qualNativeAccountKeyGen.GeneratePair()
	guardianAddress, err := guardianPK.ToByteArray()
	require.NoError(t, err)
	guarded := false

	signAndRead := func(data []byte) *transaction.Transaction {
		t.Helper()
		account, getErr := ctx.Accounts.GetExistingAccount(address)
		require.NoError(t, getErr)
		tx := qualNativeCreateTransaction(account.GetNonce(), big.NewInt(0), address, address, 1, 1000000, data)
		tx.ChainID, tx.Version = []byte("fixture-chain"), 2
		if guarded {
			tx.GuardianAddr = guardianAddress
			tx.Options = transaction.MaskGuardedTransaction
		}
		message, signErr := tx.GetDataForSigning(qualNativeAddressConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
		require.NoError(t, signErr)
		tx.Signature, signErr = qualNativeSingleSigner.Sign(sk, message)
		require.NoError(t, signErr)
		if guarded {
			tx.GuardianSignature, signErr = qualNativeSingleSigner.Sign(guardianSK, message)
			require.NoError(t, signErr)
		}
		raw, signErr := ctx.Marshalizer.Marshal(tx)
		require.NoError(t, signErr)
		intercepted, signErr := nativeTransaction.NewInterceptedTransaction(raw, ctx.Marshalizer, qualNativeTxSignMarshalizer, integrationtests.TestHasher,
			qualNativeAccountKeyGen, qualNativeSingleSigner, qualNativeAddressConverter, ctx.ShardCoordinator, ctx.EconomicsData,
			&testscommon.WhiteListHandlerStub{}, smartContract.NewArgumentParser(), tx.ChainID, false, qualNativeTxSignHasher, versioning.NewTxVersionChecker(1), ctx.EnableEpochsHandler)
		require.NoError(t, signErr)
		require.NoError(t, intercepted.CheckValidity())
		return intercepted.Transaction().(*transaction.Transaction)
	}
	if useGuardian {
		tx := signAndRead([]byte("SetGuardian@" + hex.EncodeToString(guardianAddress) + "@01"))
		code, guardErr := ctx.TxProcessor.ProcessTransaction(tx)
		require.NoError(t, guardErr)
		require.Equal(t, vmcommon.Ok, code)
	}
	ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: epoch})
	if useGuardian {
		code, guardErr := ctx.TxProcessor.ProcessTransaction(signAndRead([]byte("GuardAccount")))
		require.NoError(t, guardErr)
		require.Equal(t, vmcommon.Ok, code)
		guarded = true
		account, getErr := ctx.Accounts.GetExistingAccount(address)
		require.NoError(t, getErr)
		require.True(t, vmcommon.CodeMetadataFromBytes(account.(state.UserAccountHandler).GetCodeMetadata()).Guarded)
	}
	owner, containment := qualConsentInstall(t, ctx, epoch)
	consent := func() {
		t.Helper()
		tx := signAndRead(qualConsentData(scope))
		code, execErr := owner.ExecuteNativeTransaction(tx, ctx.TxProcessor, ctx.Marshalizer, integrationtests.TestHasher)
		require.NoError(t, execErr)
		require.Equal(t, vmcommon.Ok, code)
		_, out, execErr := containment.Commit()
		require.NoError(t, execErr)
		require.Len(t, out, 1)
		require.Equal(t, encodeExperimentalConsent(scope, tx.Nonce+1, epoch), qualConsentScopedValue(t, ctx.Accounts, scope))
	}
	consent()

	f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
	f.r.codec.hasher = integrationtests.TestHasher
	f.s = &pendingFinalTestStore{qualNativeStore: &qualNativeStore{AccountsAdapter: ctx.Accounts}}
	newReader := func() *canonicalResultReader {
		accounts := qualConsentReader(t, ctx)
		exclusions, readErr := common.NewRoundExclusionHandler(nil)
		require.NoError(t, readErr)
		r, readErr := newCanonicalResultReader(accounts, &canonicalTestValidator{marshaller: ctx.Marshalizer, hash: integrationtests.TestHasher.Compute},
			&canonicalTestProofVerifier{}, &canonicalTestIntegrity{}, exclusions)
		require.NoError(t, readErr)
		return r
	}
	f.reader = newReader()
	w := &qualSP230World{t: t, f: f, scope: scope,
		fixed: privilegedFixedTargetIdentity{scope.Domain, scope.Token, scope.Program, scope.Target, []byte("fixture-action"), []byte("fixture-plan")}}
	w.observe(true)
	_, err = f.reader.readBoundedContext(w.request.instant.committedB, w.request.instant.consumer, w.request.instant.producer, w.request.instant.origin, w.request.witness)
	require.NoError(t, err, "canonical header scaffold")
	require.NoError(t, owner.ReadEvidence(f.reader.accounts, f.hash(w.request.witness.Account.Header), 1, scope,
		PrivilegedConsentWitness{AccountItemWitness: w.request.witness.Account, EOAProof: w.request.eoaProof}, w.request.byteLimit), "account and consent proofs")
	producers := make(map[PrivilegedStage]PrivilegedStageProducers)
	for _, stage := range qualSP230AdmittedStages {
		producers[stage] = PrivilegedStageProducers{KeyControl: &qualSP230KeyControl{accept: []byte("fixture key proof")}, Governance: &qualSP230Governance{}}
	}
	gate, err := newPrivilegedStageGate(owner, f.reader, producers)
	require.NoError(t, err)
	clock := qualHeaderTimeOwner(t)
	source := qualClockSource(clock, ctx.Accounts)
	context := qualGovernedContext(t, clock, core.MetachainShardId, 110)
	driver := &qualSP230CurrentDriver{read: func(v privilegedStageCurrent) error {
		require.Equal(t, context, v.context)
		return nil
	}}
	readEveryStage := func(want error) {
		t.Helper()
		for _, stage := range qualSP230AdmittedStages {
			reader := &qualSP230CurrentReader{view: privilegedStageCurrent{
				stage: stage, context: context, instant: w.request.instant, fixed: w.fixed, selected: w.fixed}}
			before := w.root()
			journal := ctx.Accounts.JournalLen()
			value := bytes.Clone(qualConsentScopedValue(t, ctx.Accounts, scope))
			errRead := gate.admitCurrent(stage, source, context, reader, driver, qualSP230Evidence(w.request))
			if want == nil {
				require.NoError(t, errRead, "stage %d", stage)
			} else {
				require.ErrorIs(t, errRead, want, "stage %d", stage)
			}
			require.Equal(t, 1, reader.calls)
			require.Equal(t, before, w.root())
			require.Equal(t, journal, ctx.Accounts.JournalLen())
			require.Equal(t, value, qualConsentScopedValue(t, ctx.Accounts, scope))
		}
	}
	readEveryStage(nil)

	// A legitimate ordinary transaction changes the account's native nonce.
	// The unchanged experimental consent cannot describe the later account
	// facts. Its refreshed proof is still a proof of an outdated consent.
	oldRoot := w.root()
	ordinary := signAndRead([]byte("SaveKeyValue@01@02"))
	code, err := ctx.TxProcessor.ProcessTransaction(ordinary)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	w.observe(true)
	require.NotEqual(t, oldRoot, w.root())
	context = qualGovernedContext(t, clock, core.MetachainShardId, 111)
	readEveryStage(ErrPrivilegedConsent)

	// Native, signed renewal supplies the actual new record at the unchanged
	// target. Reconstructing the evidence reader must not lose that result.
	owner, containment = qualConsentInstall(t, ctx, epoch)
	consent()
	f.reader = newReader()
	gate, err = newPrivilegedStageGate(owner, f.reader, producers)
	require.NoError(t, err)
	w.observe(true)
	context = qualGovernedContext(t, clock, core.MetachainShardId, 112)
	readEveryStage(nil)
}

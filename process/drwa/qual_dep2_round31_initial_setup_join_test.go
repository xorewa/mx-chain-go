package drwa

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The physical structure is a labelled synthetic test supplier. Its test
// PA/SA rosters are detached from the CEB; they do not confer competence.
// Unlike the ordinary malformed payload fixture, the body names the actual
// selected CEB and initialized local origin.
func dep2InitialSetupPayload(t *testing.T, setup *SetupShard, ceb *sp238CEB, origin []byte, at HeaderMilliseconds) ([]byte, supplyActionBody) {
	t.Helper()
	limits := claudeF09P3Limits()
	codec, err := boundedInitialSupplyCodec(setup.codec, limits)
	require.NoError(t, err)
	body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: bytes.Clone(ceb.body.token), cebHash: bytes.Clone(ceb.hash), origin: bytes.Clone(origin),
		epoch: registrationGenesisEpoch, family: uint32(core.Fungible), quantity: big.NewInt(20),
		validFrom: at - 1, validUntil: at + 1, evidence: sp226Hash([]byte("TEST ONLY detached initial origin evidence"))}
	inner := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: bytes.Clone(origin),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(origin), CallValue: big.NewInt(0), CallType: vmData.DirectCall,
			Arguments: [][]byte{bytes.Clone(body.token), body.quantity.Bytes()}}}
	raw, err := encodeExactSupplyBody(codec, body, inner, limits.amountBytes)
	require.NoError(t, err)
	digest, err := certificateDigest(codec, raw)
	require.NoError(t, err)
	p := supplyActionPolicy{domain: []byte("TEST ONLY detached policy domain"), scope: []byte("TEST ONLY detached policy scope"), digest: digest}
	var frames [][]byte
	for _, role := range []string{scopedPA, scopedSA} {
		set, keys := qualF1SupplySet(t, role)
		cert := supplyActionCertificateBody(body, p, role, set)
		cert.notBefore, cert.until = body.validFrom, body.validUntil
		certRaw, e := encodeCertificateBody(codec, cert)
		require.NoError(t, e)
		certDigest, e := certificateDigest(codec, certRaw)
		require.NoError(t, e)
		var indices, signatures [][]byte
		for i := 0; i < 3; i++ {
			indices = append(indices, certificateNumber(uint64(i)))
			signatures = append(signatures, ed25519.Sign(keys[i], certDigest))
		}
		indexFrame, e := codec.frameBatch(true, indices...)
		require.NoError(t, e)
		signatureFrame, e := codec.frameBatch(true, signatures...)
		require.NoError(t, e)
		frame, e := codec.frameBatch(true, certRaw, indexFrame, signatureFrame)
		require.NoError(t, e)
		frames = append(frames, frame)
	}
	pair, err := codec.frameBatch(true, frames...)
	require.NoError(t, err)
	return []byte(fmt.Sprintf("%s@%x@%x", NativeInitialSupplyFunctionName, raw, pair)), body
}

// Real native SETUP initialization, followed by a real signed local supply
// original through the native processor. The missing independent current
// plane remains a refusal; no policy, issuance or OPEN is supplied.
func TestDep2Round31InitialSupplySelectedSetupStillNeedsIndependentPolicy(t *testing.T) {
	dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{})
}

// The existing real-writer and signed-original fixture also serves the
// other independent refusal specimens. The default retains its original
// assertions without any change.
type dep2SetupPartialNativeMode struct {
	differentOrigin   bool
	unavailableNative bool
	unavailableHeader bool
	rollbackFailed    bool
	// contentRefusal, when set, is the error the original's own content
	// produces inside the supply's resource read (BLOCKABORT).
	contentRefusal error
}

func dep2SelectedSetupSupplyRefusal(t *testing.T, mode dep2SetupPartialNativeMode) {
	t.Helper()
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	origin, err := pub.ToByteArray()
	require.NoError(t, err)
	for coord.ComputeId(origin) != coord.SelfId() || core.IsSmartContractAddress(origin) || core.IsSystemAccountAddress(origin) {
		key, pub = qualNativeAccountKeyGen.GeneratePair()
		origin, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	// Standing labelled activation replica fixture. The readiness and
	// initialized accounting records are written by the actual SetupShard.
	selectedOrigin := origin
	if mode.differentOrigin {
		// An independently generated TEST ONLY address; no authority or
		// native operation is supplied for this other origin.
		for {
			_, other := qualNativeAccountKeyGen.GeneratePair()
			selectedOrigin, err = other.ToByteArray()
			require.NoError(t, err)
			if !bytes.Equal(selectedOrigin, origin) && coord.ComputeId(selectedOrigin) == coord.SelfId() &&
				!core.IsSmartContractAddress(selectedOrigin) && !core.IsSystemAccountAddress(selectedOrigin) {
				break
			}
		}
	}
	meta, ceb, _ := sp238SMeta(t, "preserve-and-close", selectedOrigin)
	// Unlike the retained-read fixture, an executable classification
	// requires its actual member count. Write the real native registry
	// delta before the standing test supplier installs activation data.
	n := &sp238SNode{t: t, shard: coord.SelfId(), coord: coord, store: qualRegistrationStore(t, 0)}
	db := n.store.AccountsAdapter.(*state.AccountsDB)
	registry, err := NewShardRegistry(db, coord.SelfId())
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	member, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp222Delta(string(ceb.body.token), 0))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, member.ReturnCode)
	_, err = db.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	n.gate = sp238Gate(t, n.store)
	sp238SActivationReplica(t, n.store, n.gate, ceb, sp238SActivation(meta))
	_, err = n.store.Commit()
	require.NoError(t, err)
	n.boundary, err = NewRollbackContainment(n.store)
	require.NoError(t, err)
	n.hook, _ = qualT42Hook(t, n.store, n.shard, true)
	n.context, _ = qualT42Install(t, n.hook, n.shard, 1)
	n.build()
	ready := n.withSetup()
	output, err := ready.Function().ProcessBuiltinFunction(nil, nil,
		sp238SCall(n.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, ready.VerifySetupReadiness(ceb.body.token, 1))
	a, err := db.LoadAccount(origin)
	require.NoError(t, err)
	user := a.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(100000000)))
	require.NoError(t, db.SaveAccount(user))
	_, err = db.Commit()
	require.NoError(t, err)
	token := ceb.body.token
	beforeSupply := bytes.Clone(n.value(sp238SOuterKey(supplyStatePrefix, string(token))))
	beforePositions := bytes.Clone(n.value(sp238SOuterKey(positionTrackingPrefix, string(token))))
	require.NotEmpty(t, beforeSupply)
	require.NotEmpty(t, beforePositions)
	require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP"), n.value(sp238SLifecycleKey(string(token))))

	require.NoError(t, registry.BeginExecution())
	classifier := NewShardClassification(registry)
	classified, err := classifier.ClassifyToken(token)
	require.NoError(t, err)
	require.True(t, classified)
	marshaller, hasher := ready.args.Marshaller, ready.args.Hasher
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	notifier := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, notifier)
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(marshaller, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	locker, chain := &sync.RWMutex{}, &testscommon.ChainHandlerStub{}
	schedule := qualNativeCreateMockGasScheduleNotifier()
	vms, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPoolWithAdmissionAt(db,
		schedule, qualNativeCreateDefaultVMConfig(), coord, locker, notifier, flags, chain, guarded,
		NewBuiltInAdmission(classifier), nil, false, true)
	t.Cleanup(func() {
		require.NoError(t, vms.Close())
		require.NoError(t, hook.Close())
		require.NoError(t, pool.Close())
	})
	hdr := &block.HeaderV3{Epoch: ec.EnableEpochs.SupernovaEnableEpoch, Round: 30, Nonce: 20, ShardID: coord.SelfId(),
		TimestampMs: 1000, ChainID: []byte("T")}
	require.NoError(t, hook.SetEpochStartHeader(hdr))
	require.NoError(t, hook.SetCurrentHeader(hdr))
	notifier.CheckEpoch(hdr)
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(hdr)
	require.NoError(t, err)
	defer end()
	require.NoError(t, install(hdr))
	header, err := hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	at, err := header.Milliseconds()
	require.NoError(t, err)

	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: db, Marshaller: marshaller, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: marshaller, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: db, Marshaller: marshaller, Hasher: hasher, Coordinator: coord,
		RecordBytes: 4096, AmountBytes: 32, Dependencies: gate, Effects: effects})
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	hash, _, err := gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	require.Equal(t, ceb.hash, hash)

	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: db, Marshaller: marshaller, Hasher: hasher,
		Coordinator: coord, RecordBytes: 4096, Dependencies: gate, Setup: setup})
	require.NoError(t, err)
	require.NoError(t, holder.SetHeaderTimeSource(hook))
	require.NoError(t, holder.SetFence(gate))
	writer, err := NewHolderNativeWriter(holder)
	require.NoError(t, err)
	fi := newSP222Node(t, coord.SelfId(), true).imp.args
	fi.Accounts, fi.Marshaller, fi.Hasher, fi.Classes = db, marshaller, hasher, writer.FinalityClasses()
	fi.Activation = func(uint32, uint64) error { return ErrFinalityImport }
	fi.HolderPriorDomain = func() []byte { return hasher.Compute("TEST ONLY detached initial setup domain") }
	finality, err := NewFinalityImport(fi)
	require.NoError(t, err)
	require.NoError(t, holder.BindLocalFinalityAndNativeHolderPolicy(finality, writer, 0, 0))
	require.NoError(t, holder.BindNativeCurrentControl(setup))
	require.Nil(t, holder.inputs().plane)
	require.NoError(t, InstallNativeInitialSupplyOriginal(hook.GetBuiltinFunctionsContainer(), setup))
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	base := &f6UnavailableSupplyActionPolicy{}
	tx := &nativeTx.Transaction{SndAddr: bytes.Clone(origin), RcvAddr: bytes.Clone(origin), Value: big.NewInt(0),
		ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
	budget := &dep2FirstSupplyBudget{t: t, tx: tx, shard: coord.SelfId(), gas: 1}
	ingress.resources, ingress.policy, ingress.programme = budget, base, &f09ProgrammeOwner{}
	require.NoError(t, BindNativeInitialSupplyIngress(hook.GetBuiltinFunctionsContainer(), setup, ingress))
	observation := &dep2FirstSupplyReadback{nativeInitialSupplyIngress: ingress}
	fees := postprocess.NewFeeAccumulator()
	var source nativeValidation.NativeValidationSource
	var owner *NativeDirectHolderOwner
	execution, err := qualNativeCreateTxProcessorWithConfiguredVMs(db, vms, hook, fees, coord, ec.EnableEpochs,
		testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), chain, 0.5,
		func(sc *scrCommon.ArgsNewSmartContractProcessor, args *nativeValidation.ArgsNewTxProcessor) error {
			source = nativeValidation.NativeValidationSource{ProtoMarshalizer: args.Marshalizer, SignMarshalizer: qualNativeTxSignMarshalizer,
				Hasher: args.Hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen, Signer: qualNativeSingleSigner,
				Converter: args.PubkeyConv, VersionChecker: args.TxVersionChecker, Coordinator: args.ShardCoordinator,
				FeeHandler: args.EconomicsFee, VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: args.ArgsParser,
				EnableEpochsHandler: args.EnableEpochsHandler, ChainID: "T"}
			args.SignMarshalizer, args.DRWAOriginalSource = source.SignMarshalizer, &source
			builtins := routeBuiltinArgs(db, coord, origin)
			builtins.EnableEpochsHandler, builtins.GuardedAccountHandler = args.EnableEpochsHandler, guarded
			parser, e := parsers.NewESDTTransferParser(marshaller)
			if e != nil {
				return e
			}
			owner, e = NewNativeDirectHolderOwner(ArgsNativeDirectHolderOwner{Classifier: classifier, Setup: setup, Holder: holder,
				Builtins: builtins, NativeContainer: sc.BuiltInFunctions, TransferParser: parser, GasSchedule: schedule,
				Payable: hook, Source: source, EnforcedAt: func(uint32, uint64) bool { return true }}) // TEST ONLY enablement
			if e != nil {
				return e
			}
			owner.initialSupply = observation
			sc.DRWADirectHolderOwner = owner
			return nil
		}, true)
	require.NoError(t, err)
	notifier.CheckEpoch(hdr)
	data, body := dep2InitialSetupPayload(t, setup, ceb, origin, at)
	tx.Data, tx.GasPrice = data, 10*execution.EconomicsHandler.MinGasPrice()
	tx.GasLimit = execution.EconomicsHandler.ComputeGasLimit(tx) + 2*schedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
	signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, signing)
	require.NoError(t, err)
	require.True(t, owner.SelectOriginal(tx))
	readAccount := func(address []byte) state.UserAccountHandler {
		t.Helper()
		a, e := db.GetExistingAccount(address)
		require.NoError(t, e)
		return a.(state.UserAccountHandler)
	}
	beforeBalance := new(big.Int).Set(readAccount(origin).GetBalance())
	systemRoot := bytes.Clone(readAccount(core.SystemAccountAddress).GetRootHash())
	nonce := readAccount(origin).GetNonce()
	var rollbackFault *qualNativeStore
	var denied *dep2SetupRollbackResourceDenied
	if mode.rollbackFailed {
		// TEST ONLY unavailability at the private supply read/rollback
		// boundary. The actual outer processor and store remain intact.
		rollbackFault = &qualNativeStore{AccountsAdapter: db, revertErr: errDep2SetupRollbackUnavailable}
		setup.args.Accounts = rollbackFault
		denied = &dep2SetupRollbackResourceDenied{nativeInitialSupplyIngress: observation,
			t: t, original: tx, shard: coord.SelfId()}
		owner.initialSupply = denied
	}
	var content *blockAbortSupplyContentRefusal
	if mode.contentRefusal != nil {
		content = &blockAbortSupplyContentRefusal{nativeInitialSupplyIngress: observation, err: mode.contentRefusal}
		owner.initialSupply = content
	}
	var headerFault *dep2SetupPartialUnavailableHeader
	if mode.unavailableNative {
		// TEST ONLY absence of the native constructor's accounts owner.
		// This is not a replacement mint, and the independent policy must
		// never be invoked.
		owner.args.Builtins.Accounts = nil
	}
	if mode.unavailableHeader {
		// Both classifiers read the actual evaluated header. The separately
		// re-observed context then becomes unavailable at the original owner.
		headerFault = &dep2SetupPartialUnavailableHeader{HeaderTimeSource: setup.source}
		original := owner.args.EnforcedAt
		checks := 0
		owner.args.EnforcedAt = func(epoch uint32, round uint64) bool {
			checks++
			if checks == 2 {
				setup.source = headerFault
			}
			return original(epoch, round)
		}
	}
	rootBefore, journalBefore := qualSP224State(t, db)
	code, err := execution.TxProc.ProcessTransaction(tx)
	if mode.unavailableNative || mode.unavailableHeader || mode.rollbackFailed {
		cause := errRouteNativeGuard
		if mode.rollbackFailed {
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, errSupplyAccounting)
			cause = errDep2SetupRollbackUnavailable
			require.Equal(t, 1, denied.calls)
			require.Equal(t, 1, rollbackFault.reverts)
			require.Zero(t, budget.calls)
			require.Zero(t, observation.calls)
		} else if mode.unavailableHeader {
			cause = ErrUnavailableHeaderTime
			require.Equal(t, 1, headerFault.calls)
			require.Zero(t, budget.calls)
			require.Zero(t, observation.calls)
		} else {
			require.Equal(t, 1, budget.calls)
			require.Equal(t, 1, observation.calls)
			require.NoError(t, observation.err)
			require.Equal(t, body, observation.result.body)
		}
		require.ErrorIs(t, err, cause)
		if mode.rollbackFailed {
			// A poisoned rollback is fatal execution failure, distinct
			// from resolver unavailability (processV2.go:979-980).
			require.Equal(t, vmcommon.ExecutionFailed, code)
		} else {
			// The native convention for a resolver error is (Ok, err),
			// processV2.go:1016-1018; the non-nil error is fatal.
			require.Equal(t, vmcommon.Ok, code)
		}
		require.Zero(t, base.calls)
		require.Zero(t, fees.GetAccumulatedFees().Sign())
		require.Equal(t, systemRoot, readAccount(core.SystemAccountAddress).GetRootHash())
		require.Zero(t, f6MeasuredToken(t, db, origin, token, marshaller).Sign())
		// Fatal native failure leaves only the enclosing block journal's
		// rollback responsibility, not an accepted value or fee effect.
		require.NoError(t, db.RevertToSnapshot(journalBefore))
		rootAfter, journalAfter := qualSP224State(t, db)
		require.Equal(t, rootBefore, rootAfter)
		require.Equal(t, journalBefore, journalAfter)
		require.Equal(t, nonce, readAccount(origin).GetNonce())
		require.Equal(t, beforeBalance, readAccount(origin).GetBalance())
		require.Equal(t, beforeSupply, n.value(sp238SOuterKey(supplyStatePrefix, string(token))))
		require.Equal(t, beforePositions, n.value(sp238SOuterKey(positionTrackingPrefix, string(token))))
		return
	}
	require.ErrorIs(t, err, process.ErrFailedTransaction)
	require.Equal(t, vmcommon.UserError, code)
	if content != nil {
		require.Equal(t, 1, content.calls)
		require.Zero(t, observation.calls, "the content refusal comes first")
	} else {
		require.Equal(t, 1, budget.calls)
		require.Equal(t, 1, observation.calls)
		require.NoError(t, observation.err)
		require.Equal(t, body, observation.result.body)
	}
	require.Zero(t, base.calls, "independent competence was never established")
	require.Equal(t, nonce+1, readAccount(origin).GetNonce())
	require.Positive(t, fees.GetAccumulatedFees().Sign())
	require.Equal(t, fees.GetAccumulatedFees(), new(big.Int).Sub(beforeBalance, readAccount(origin).GetBalance()))
	require.Equal(t, systemRoot, readAccount(core.SystemAccountAddress).GetRootHash())
	require.Zero(t, f6MeasuredToken(t, db, origin, token, marshaller).Sign())
	_, err = db.Commit()
	require.NoError(t, err)
	require.Equal(t, beforeSupply, n.value(sp238SOuterKey(supplyStatePrefix, string(token))))
	require.Equal(t, beforePositions, n.value(sp238SOuterKey(positionTrackingPrefix, string(token))))
	require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP"), n.value(sp238SLifecycleKey(string(token))))
	require.Zero(t, f6MeasuredToken(t, db, origin, token, marshaller).Sign())
}

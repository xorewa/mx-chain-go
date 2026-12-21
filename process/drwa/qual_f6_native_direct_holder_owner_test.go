package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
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
	integrationtests "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The actual shard registry, original transaction, V2 processor proxy,
// native payment and new regulated owner are used. This is a refusal-only
// fixture: NO admitted CEB, holder decision, authority, position or price is
// created. The source's token balance is ordinary fixture state, not an
// issuance approval. The native result must be the selected owner refusal,
// not the previous public builtin denial or an ordinary fallback.
func TestQualF6NativeDirectHolderOwnerRefusesUnavailableCurrent(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueLocalFT)
}

// Exercise the same installed production owner with a genuinely guarded
// original. An active native guardian and its real co-signature do not
// provide a current regulated holder decision or bypass the refusal.
func TestQualF4SP244GuardedNativeDirectHolderRefusesUnavailableCurrent(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, false, qualValueLocalFT)
}

// A genuine guarded V3 original enters the same production value owner.
// Missing current policy/state still denies; the native relayer pays and the
// holder does not become the relayer. This is not positive relay admission.
func TestQualF4SP244GuardedRelayedOriginalRefusesUnavailableCurrent(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, true, qualValueLocalFT)
}

// These are normal signed native originals through the installed value owner.
// Authentication never substitutes for the outstanding current holder and CEB
// facts, with or without a native guardian or fee relayer.
func TestQualF4SP244UnguardedRelayedOriginalRefusesUnavailableCurrent(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, true, qualValueLocalFT)
}

func TestQualF4SP244GuardedRemoteSourceOriginalRefusesUnavailableCarrier(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, false, qualValueRemoteFTSource)
}

func TestQualF4SP244GuardedRelayedRemoteSourceOriginalRefusesUnavailableCarrier(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, true, qualValueRemoteFTSource)
}

func TestQualF4SP244GuardedRemoteDestinationOriginalNeedsCanonicalSource(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, false, qualValueRemoteFTDestination)
}

func TestQualF4SP244GuardedRelayedRemoteDestinationOriginalNeedsCanonicalSource(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, true, qualValueRemoteFTDestination)
}

// When the existing native guardian observation provider is unavailable,
// a valid guarded original cannot reach the installed value owner. This is
// not a guardian-storage fault or lifecycle transaction.
func TestQualF4SP244GuardianProviderUnavailableOriginal(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, false, qualValueLocalFT, true)
}

func TestQualF4SP244GuardianProviderUnavailableRelayedOriginal(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueLocalFT, true)
}

type qualF4UnavailableGuardianObservation struct {
	process.GuardianChecker
	cause    error
	requests int
}

func (g *qualF4UnavailableGuardianObservation) GetActiveGuardian(vmcommon.UserAccountHandler) ([]byte, error) {
	g.requests++
	return nil, g.cause
}

type qualNativeValueRoute uint8

const (
	qualValueLocalFT qualNativeValueRoute = iota
	qualValueLocalBatch
	qualValueRemoteFTSource
	qualValueRemoteFTDestination
	qualValueRemoteBatchSourceUnavailable
	qualValueInitialSupplyIngress
	qualValueInitialSupplyBeforeRound
	// The reserved supply name addressed to another local account: F09's
	// issuance cannot be a delivery (qual_sp238_f09_order_shown_test.go).
	qualValueInitialSupplyToAnotherAccount
	qualValueInitialSupplyClassifiedIngress
	qualValueInitialSupplyClassifiedWithoutOwners
)

// The reserved approved supply method reaches the actual V2 original
// transaction owner using signed native, guarded and V3 originals. The owner has
// not yet supplied a wire/authority verifier; no application body or
// permission is fabricated. The native envelope and reserved name are
// sufficient to test original selection, fee/nonce and unchanged state.
func TestQualF4NativeInitialSupplyOriginalIngress(t *testing.T) {
	for _, tc := range []struct {
		name            string
		guardian, relay bool
	}{
		{"native", false, false},
		{"guardian", true, false},
		{"relay-v3", false, true},
		{"guardian-and-relay-v3", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, tc.guardian, tc.relay, qualValueInitialSupplyIngress)
		})
	}
}

// Before the joint activation round the real native processor must reject
// the signed original as not enabled, not process an ordinary self payment.
func TestQualF4NativeInitialSupplyBeforeRoundOriginal(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, true, qualValueInitialSupplyBeforeRound)
}

// The actual classified ingress is installed exactly as in the node factory.
// The signed synthetic original still has no supply body or competent owners;
// authentication must not imply a mint or delivery.
func TestQualFresh19NativeClassifiedSupplyIngress(t *testing.T) {
	for _, tc := range []struct {
		name            string
		guardian, relay bool
	}{
		{"native", false, false},
		{"guarded-relayed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, tc.guardian, tc.relay, qualValueInitialSupplyClassifiedIngress)
		})
	}
}

// A syntactically complete request with explicitly non-authoritative test
// material must also refuse when the actual classified owner lacks its
// independent suppliers. Check the full native processor outcome.
func TestQualFresh19NativeClassifiedSupplyWithoutOwners(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners)
}

func TestQualF6NativeValueBatchRefusesUnavailableSourceOwner(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueLocalBatch)
}

// The actual selected source original reaches the per-original batch owner
// with the native role observation. This dependency fixture has no owner
// effect, carrier, current policy or successful admission.
func TestQualF6NativeValueRemoteBatchSourceObservationUnavailable(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, true, true, qualValueRemoteBatchSourceUnavailable)
}

type qualF6UnavailableBatchSource struct {
	requests int
	facts    nativeValidation.NativeOriginalSourceFacts
	observe  func(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization)
}

func (h *qualF6UnavailableBatchSource) IsInterfaceNil() bool { return h == nil }

func (h *qualF6UnavailableBatchSource) BindNativeSourceOriginal(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization) (orderedBatchSourceHost, error) {
	h.requests++
	if header != nil && auth != nil {
		h.facts = auth.Snapshot()
		if h.observe != nil {
			h.observe(header, auth)
		}
	}
	return nil, errOrderedBatch
}

func TestQualF6NativeValueRemoteSourceRefusesUnavailableCarrier(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueRemoteFTSource)
}

func TestQualF6NativeValueRemoteDestinationCannotInferSourceProof(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueRemoteFTDestination)
}

func qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t *testing.T, withGuardian, withRelay bool, route qualNativeValueRoute) {
	t.Helper()
	qualNativeDirectHolderOwnerRefusesUnavailable(t, withGuardian, withRelay, route, false)
}

func qualNativeDirectHolderOwnerRefusesUnavailable(t *testing.T, withGuardian, withRelay bool, route qualNativeValueRoute, guardianUnavailable bool, inspect ...func(*NativeDirectHolderOwner, *nativeTx.Transaction)) {
	t.Helper()
	classifiedSupply := route == qualValueInitialSupplyClassifiedIngress || route == qualValueInitialSupplyClassifiedWithoutOwners
	initialSupply := route == qualValueInitialSupplyIngress || route == qualValueInitialSupplyBeforeRound || classifiedSupply
	beforeActivation := route == qualValueInitialSupplyBeforeRound
	supplyToAnother := route == qualValueInitialSupplyToAnotherAccount
	store := qualContainmentStore(t)
	db := store.AccountsAdapter.(*state.AccountsDB)
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	key, public := qualNativeAccountKeyGen.GeneratePair()
	sender, err := public.ToByteArray()
	require.NoError(t, err)
	senderLocal := route != qualValueRemoteFTDestination
	for (coord.ComputeId(sender) == coord.SelfId()) != senderLocal {
		key, public = qualNativeAccountKeyGen.GeneratePair()
		sender, err = public.ToByteArray()
		require.NoError(t, err)
	}
	recipient := bytes.Repeat([]byte{0x32}, 32)
	recipientLocal := route != qualValueRemoteFTSource && route != qualValueRemoteBatchSourceUnavailable
	for (coord.ComputeId(recipient) == coord.SelfId()) != recipientLocal {
		recipient[31]++
	}
	if initialSupply {
		recipient = sender
	}
	token := []byte("TOKEN-abcdef")
	marshalizer := integrationtests.TestMarshalizer
	hasher := integrationtests.TestHasher
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	notifier := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, notifier)
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(marshalizer, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	var guardianKey crypto.PrivateKey
	var guardianAddress []byte
	if withGuardian {
		var guardianPublic crypto.PublicKey
		guardianKey, guardianPublic = qualNativeAccountKeyGen.GeneratePair()
		guardianAddress, err = guardianPublic.ToByteArray()
		require.NoError(t, err)
	}
	var relayerKey crypto.PrivateKey
	var relayerAddress []byte
	addresses := make([][]byte, 0, 3)
	if senderLocal {
		addresses = append(addresses, sender)
	}
	if recipientLocal && !initialSupply {
		addresses = append(addresses, recipient)
	}
	if withRelay {
		for {
			var relayerPublic crypto.PublicKey
			relayerKey, relayerPublic = qualNativeAccountKeyGen.GeneratePair()
			relayerAddress, err = relayerPublic.ToByteArray()
			require.NoError(t, err)
			if coord.ComputeId(relayerAddress) == coord.ComputeId(sender) && !core.IsSmartContractAddress(relayerAddress) &&
				!core.IsSystemAccountAddress(relayerAddress) && !bytes.Equal(relayerAddress, guardianAddress) &&
				!bytes.Equal(relayerAddress, sender) && !bytes.Equal(relayerAddress, recipient) {
				break
			}
		}
		if senderLocal {
			addresses = append(addresses, relayerAddress)
		}
	}
	for _, address := range addresses {
		acc, e := db.LoadAccount(address)
		require.NoError(t, e)
		user := acc.(state.UserAccountHandler)
		if bytes.Equal(address, sender) {
			require.NoError(t, user.AddToBalance(big.NewInt(100000000)))
			if !initialSupply {
				raw, e := marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(20)})
				require.NoError(t, e)
				require.NoError(t, user.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...), raw))
			}
			if withGuardian {
				// Legitimate native account fixture, not a DRWA holder marker.
				require.NoError(t, guarded.SetGuardian(user.(vmcommon.UserAccountHandler), guardianAddress, nil, []byte("fixture-service")))
				user.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
			}
		}
		if withRelay && bytes.Equal(address, relayerAddress) {
			require.NoError(t, user.AddToBalance(big.NewInt(100000000)))
		}
		require.NoError(t, db.SaveAccount(user))
	}
	registry, err := NewShardRegistry(db, coord.SelfId())
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	if !beforeActivation {
		out, e := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp222Delta(string(token), 0))
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
	}
	_, err = db.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	require.NoError(t, registry.BeginExecution())
	classifier := NewShardClassification(registry)
	present, err := classifier.ClassifyToken(token)
	require.NoError(t, err)
	if beforeActivation {
		require.False(t, present, "before enablement no regulated token has been authored")
	} else {
		require.True(t, present)
	}

	locker := &sync.RWMutex{}
	chain := &testscommon.ChainHandlerStub{}
	schedule := qualNativeCreateMockGasScheduleNotifier()
	var enforcedAt func(uint32, uint64) bool
	if beforeActivation {
		enforcedAt = func(epoch uint32, round uint64) bool {
			return epoch >= ec.EnableEpochs.SupernovaEnableEpoch && round >= 30
		}
	}
	vms, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPoolWithAdmissionAt(db,
		schedule, qualNativeCreateDefaultVMConfig(), coord, locker, notifier, flags, chain, guarded,
		NewBuiltInAdmission(classifier), enforcedAt, false, true)
	t.Cleanup(func() {
		require.NoError(t, vms.Close())
		require.NoError(t, hook.Close())
		require.NoError(t, pool.Close())
	})
	hdr := &block.HeaderV3{Epoch: ec.EnableEpochs.SupernovaEnableEpoch, Round: 30, Nonce: 20, ShardID: coord.SelfId(), TimestampMs: 1000, ChainID: []byte("T")}
	if beforeActivation {
		hdr.Round = 29
	}
	require.NoError(t, hook.SetEpochStartHeader(hdr))
	require.NoError(t, hook.SetCurrentHeader(hdr))
	notifier.CheckEpoch(hdr)
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(hdr)
	require.NoError(t, err)
	defer end()
	require.NoError(t, install(hdr))
	if beforeActivation {
		_, e := hook.EvaluatedHeaderTimeContext()
		require.ErrorIs(t, e, ErrHeaderTimeBeforeEnforcement)
	}

	dependencies, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: db, Marshaller: marshalizer, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, dependencies.InstallCEBDecoder())
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: marshalizer, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: db, Marshaller: marshalizer, Hasher: hasher,
		Coordinator: coord, RecordBytes: 4096, AmountBytes: 4096, Dependencies: dependencies, Effects: effects})
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	if initialSupply || supplyToAnother {
		require.NoError(t, InstallNativeInitialSupplyOriginal(hook.GetBuiltinFunctionsContainer(), setup))
		ingress, err := NativeInitialSupplyIngressOf(hook.GetBuiltinFunctionsContainer(), setup)
		require.NoError(t, err)
		require.Nil(t, ingress, "no actual supply wire and authority owner installed")
	}
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: db, Marshaller: marshalizer, Hasher: hasher,
		Coordinator: coord, RecordBytes: 4096, Dependencies: dependencies, Setup: setup})
	require.NoError(t, err)
	if classifiedSupply {
		ingress, e := NewClassifiedNativeInitialSupplyIngress(setup, holder)
		require.NoError(t, e)
		require.NoError(t, BindNativeInitialSupplyIngress(hook.GetBuiltinFunctionsContainer(), setup, ingress))
		installed, e := NativeInitialSupplyIngressOf(hook.GetBuiltinFunctionsContainer(), setup)
		require.NoError(t, e)
		require.Same(t, ingress, installed)
	}
	require.NoError(t, holder.SetHeaderTimeSource(hook))
	require.NoError(t, holder.SetFence(dependencies))
	// Bind the one real F1/F2 class pair to the original importer. The
	// normal fixture does not stage/promote any holder record or prove
	// current authority. The source remains unavailable by construction.
	writer, err := NewHolderNativeWriter(holder)
	require.NoError(t, err)
	finalityArgs := newSP222Node(t, coord.SelfId(), true).imp.args
	finalityArgs.Accounts, finalityArgs.Marshaller, finalityArgs.Hasher = db, marshalizer, hasher
	finalityArgs.Classes = writer.FinalityClasses()
	finalityArgs.MaxRecordBytes = 4096
	finalityArgs.SelfShardID = coord.SelfId()
	// No current importer execution is admitted in this refusal fixture.
	finalityArgs.Activation = func(uint32, uint64) error { return ErrFinalityImport }
	finality, err := NewFinalityImport(finalityArgs)
	require.NoError(t, err)
	require.NoError(t, holder.BindLocalFinalityAndNativeHolderPolicy(finality, writer, 0, 0))
	require.NotNil(t, holder.NativeHolderPolicy())

	fees := postprocess.NewFeeAccumulator()
	var source nativeValidation.NativeValidationSource
	var valueOwner *NativeDirectHolderOwner
	var enforcedEvaluations int
	var guardianObservation *qualF4UnavailableGuardianObservation
	var unavailableBatch *qualF6UnavailableBatchSource
	execution, err := qualNativeCreateTxProcessorWithConfiguredVMs(db, vms, hook, fees, coord, ec.EnableEpochs,
		testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), chain, 0.5,
		func(sc *scrCommon.ArgsNewSmartContractProcessor, args *nativeValidation.ArgsNewTxProcessor) error {
			source = nativeValidation.NativeValidationSource{ProtoMarshalizer: args.Marshalizer, SignMarshalizer: qualNativeTxSignMarshalizer,
				Hasher: args.Hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen, Signer: qualNativeSingleSigner,
				Converter: args.PubkeyConv, VersionChecker: args.TxVersionChecker, Coordinator: args.ShardCoordinator,
				FeeHandler: args.EconomicsFee, VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: args.ArgsParser,
				EnableEpochsHandler: args.EnableEpochsHandler, ChainID: "T"}
			args.SignMarshalizer = source.SignMarshalizer
			args.DRWAOriginalSource = &source
			if guardianUnavailable {
				guardianObservation = &qualF4UnavailableGuardianObservation{GuardianChecker: args.GuardianChecker, cause: errors.New("native guardian observation temporarily unavailable")}
				args.GuardianChecker = guardianObservation
			}
			builtins := routeBuiltinArgs(db, coord, sender)
			builtins.EnableEpochsHandler = args.EnableEpochsHandler
			builtins.GuardedAccountHandler = guarded
			transferParser, e := parsers.NewESDTTransferParser(marshalizer)
			if e != nil {
				return e
			}
			valueArgs := ArgsNativeDirectHolderOwner{
				Classifier: classifier, Setup: setup, Holder: holder, Builtins: builtins,
				NativeContainer: sc.BuiltInFunctions, TransferParser: transferParser,
				GasSchedule: schedule, Payable: hook, Source: source, EnforcedAt: func(epoch uint32, round uint64) bool {
					enforcedEvaluations++
					return enforcedAt == nil || enforcedAt(epoch, round)
				},
			}
			if route == qualValueRemoteBatchSourceUnavailable {
				unavailableBatch = &qualF6UnavailableBatchSource{}
				valueArgs.BatchSource = unavailableBatch
				// One-leg, 32-byte structural test bounds only, not an
				// admitted programme resource profile or price.
				valueArgs.BatchMaxLegs, valueArgs.BatchMaxAmountBytes = 1, 32
			}
			valueOwner, err = NewNativeDirectHolderOwner(valueArgs)
			if err != nil {
				return err
			}
			sc.DRWADirectHolderOwner = valueOwner
			if qualAR18RelaySeam != nil {
				sc.DRWADirectHolderOwner = &qualAR18RelayOwner{NativeDirectHolderOwner: valueOwner, hook: qualAR18RelaySeam}
			}
			return nil
		}, true)
	require.NoError(t, err)
	notifier.CheckEpoch(hdr)

	account := func(address []byte) state.UserAccountHandler {
		t.Helper()
		a, e := db.GetExistingAccount(address)
		require.NoError(t, e)
		return a.(state.UserAccountHandler)
	}
	if withGuardian && senderLocal {
		require.True(t, account(sender).IsGuarded())
		active, e := guarded.GetActiveGuardian(account(sender).(vmcommon.UserAccountHandler))
		require.NoError(t, e)
		require.Equal(t, guardianAddress, active)
	}
	var systemRoot []byte
	if beforeActivation {
		_, e := db.GetExistingAccount(core.SystemAccountAddress)
		require.ErrorIs(t, e, state.ErrAccNotFound)
	} else {
		systemRoot = bytes.Clone(account(core.SystemAccountAddress).GetRootHash())
	}
	assertSystemUnchanged := func() {
		t.Helper()
		if beforeActivation {
			_, e := db.GetExistingAccount(core.SystemAccountAddress)
			require.ErrorIs(t, e, state.ErrAccNotFound)
		} else {
			require.Equal(t, systemRoot, account(core.SystemAccountAddress).GetRootHash())
		}
	}
	var sourceRoot, destinationRoot []byte
	before := big.NewInt(0)
	var nonce uint64
	if senderLocal {
		sourceRoot = bytes.Clone(account(sender).GetRootHash())
		before.Set(account(sender).GetBalance())
		nonce = account(sender).GetNonce()
	}
	if recipientLocal {
		destinationRoot = bytes.Clone(account(recipient).GetRootHash())
	}
	var relayerBefore *big.Int
	if withRelay && senderLocal {
		relayerBefore = new(big.Int).Set(account(relayerAddress).GetBalance())
		require.False(t, account(relayerAddress).IsGuarded())
	}
	tx := &nativeTx.Transaction{SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(0),
		Nonce: nonce, GasPrice: 10 * execution.EconomicsHandler.MinGasPrice(),
		Data: []byte(fmt.Sprintf("ESDTTransfer@%x@04", token)), ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
	if route == qualValueLocalBatch || route == qualValueRemoteBatchSourceUnavailable {
		tx.RcvAddr = sender // original native multi self-call form
		tx.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%x@00@04", recipient, token))
	}
	if initialSupply || supplyToAnother {
		tx.Data = []byte(NativeInitialSupplyFunctionName)
	}
	if route == qualValueInitialSupplyClassifiedWithoutOwners {
		tx.Data = []byte(fmt.Sprintf("%s@%x@%x", NativeInitialSupplyFunctionName, []byte("TEST NO BODY"), []byte("TEST NO CERTIFICATE")))
	}
	if route == qualValueInitialSupplyClassifiedWithoutOwners && qualClassifiedInitialSupplyData != nil {
		tx.Data = qualClassifiedInitialSupplyData(setup, sender, token)
	}
	if withGuardian {
		tx.Version = core.InitialVersionOfTransaction + 1
		tx.Options = nativeTx.MaskGuardedTransaction
		tx.GuardianAddr = guardianAddress
	}
	if withRelay {
		tx.Version = core.InitialVersionOfTransaction + 1
		tx.RelayerAddr = relayerAddress
	}
	tx.GasLimit = execution.EconomicsHandler.ComputeGasLimit(tx) + 2*schedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
	signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, signing)
	require.NoError(t, err)
	if withGuardian {
		guardianSigning, e := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		tx.GuardianSignature, e = source.Signer.Sign(guardianKey, guardianSigning)
		require.NoError(t, e)
	}
	if withRelay {
		relayerSigning, e := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		tx.RelayerSignature, e = source.Signer.Sign(relayerKey, relayerSigning)
		require.NoError(t, e)
	}
	if beforeActivation {
		require.False(t, valueOwner.SelectOriginal(tx), "reservation must not enable the protected original")
	} else if supplyToAnother {
		qualF09SupplyToAnotherAccountRefused(t, valueOwner, tx, execution, db, fees, sender, recipient, token, nonce, before, systemRoot, destinationRoot)
		return
	} else {
		require.True(t, valueOwner.SelectOriginal(tx))
	}
	for _, checkSelection := range inspect {
		root, e := db.RootHash()
		require.NoError(t, e)
		journal := db.JournalLen()
		checkSelection(valueOwner, tx)
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after)
		require.Equal(t, journal, db.JournalLen())
		require.Zero(t, fees.GetAccumulatedFees().Sign())
	}
	if route == qualValueLocalBatch {
		// F09 census: the ordered-batch construction is held. The owner is
		// built with the node factory's arguments, which carry no SP2-47
		// BatchSource; the selected batch original is refused by
		// executeOriginalBatch with errOrderedBatch before any read or write.
		selected, e := valueOwner.selectedOriginal(tx)
		require.NoError(t, e)
		require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, selected.function)
		require.Nil(t, valueOwner.args.BatchSource)
		root, e := db.RootHash()
		require.NoError(t, e)
		root = bytes.Clone(root)
		journal := db.JournalLen()
		input := &vmcommon.ContractCallInput{Function: selected.function, RecipientAddr: bytes.Clone(tx.RcvAddr),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(selected.arguments),
				CallValue: big.NewInt(0), GasPrice: tx.GasPrice, GasProvided: tx.GasLimit}}
		out, e := valueOwner.executeOriginalBatch(tx, input, selected, &nativeValidation.NativeOriginalSourceAuthorization{})
		require.ErrorIs(t, e, errOrderedBatch)
		require.Nil(t, out)
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after)
		require.Equal(t, journal, db.JournalLen())
		require.Equal(t, big.NewInt(20), f6MeasuredToken(t, db, sender, token, marshalizer))
	}
	if initialSupply {
		// The real hook shares the native container, but generic dispatch
		// cannot apply initial supply even with a genuine local original.
		beforeJournal := db.JournalLen()
		root, e := db.RootHash()
		require.NoError(t, e)
		_, e = hook.ProcessBuiltInFunction(&vmcommon.ContractCallInput{
			VMInput:       vmcommon.VMInput{CallerAddr: sender, CallValue: big.NewInt(0), GasProvided: tx.GasLimit, GasPrice: tx.GasPrice},
			RecipientAddr: sender, Function: NativeInitialSupplyFunctionName,
		})
		if beforeActivation {
			require.ErrorIs(t, e, ErrHeaderTimeBeforeEnforcement)
			require.Equal(t, "DRWA not enabled", e.Error())
		} else {
			require.ErrorIs(t, e, errSupplyAccounting)
			require.Equal(t, "DRWA native operation refused", e.Error())
		}
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after)
		require.Equal(t, beforeJournal, db.JournalLen())
	}
	if withGuardian && withRelay && route == qualValueLocalFT && !guardianUnavailable {
		// The signed original is legitimate and its guardian is active,
		// but signature-only authentication is not the native source
		// account observation. The existing V2 entry must wait for the
		// actual original owner, before charging the native relay.
		signatures, e := nativeValidation.AuthenticateLeaseOriginal(source, tx)
		require.NoError(t, e)
		require.Nil(t, signatures.NativeSourceAuthorization())
		native, ok := execution.NativeSC.(interface {
			ExecuteDRWADirectHolderOriginal(*nativeTx.Transaction, state.UserAccountHandler, state.UserAccountHandler, *nativeValidation.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error)
		})
		require.True(t, ok)
		beforeRoot, e := db.RootHash()
		require.NoError(t, e)
		beforeJournal := db.JournalLen()
		code, e := native.ExecuteDRWADirectHolderOriginal(tx, account(sender), account(recipient), signatures)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.Zero(t, fees.GetAccumulatedFees().Sign())
		require.Equal(t, beforeJournal, db.JournalLen())
		afterRoot, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterRoot)
		require.Equal(t, nonce, account(sender).GetNonce())
		require.Equal(t, before, account(sender).GetBalance())
		require.Equal(t, relayerBefore, account(relayerAddress).GetBalance())
		require.Zero(t, account(relayerAddress).GetNonce())
		require.Empty(t, execution.IntermediateTxProc.(interface {
			GetIntermediateTransactions() []data.TransactionHandler
		}).GetIntermediateTransactions())
		// Continue below through the actual native transaction owner: it
		// supplies the local observation and reaches the installed value
		// consumer, which retains the ordinary paid failure outcome.
	}
	if guardianUnavailable {
		require.True(t, withGuardian && senderLocal && recipientLocal)
		require.NotNil(t, guardianObservation)
		beforeRoot, e := db.RootHash()
		require.NoError(t, e)
		beforeJournal, evaluationsBefore := db.JournalLen(), enforcedEvaluations
		code, e := execution.TxProc.ProcessTransaction(tx)
		require.Equal(t, vmcommon.UserError, code)
		require.ErrorIs(t, e, process.ErrTransactionNotExecutable)
		require.ErrorContains(t, e, guardianObservation.cause.Error())
		require.Equal(t, 1, guardianObservation.requests)
		require.Equal(t, evaluationsBefore, enforcedEvaluations, "existing native guardian refusal precedes regulated owner selection")
		require.Zero(t, fees.GetAccumulatedFees().Sign())
		require.Equal(t, beforeJournal, db.JournalLen())
		afterRoot, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterRoot)
		require.Equal(t, nonce, account(sender).GetNonce())
		require.Equal(t, before, account(sender).GetBalance())
		require.Equal(t, sourceRoot, account(sender).GetRootHash())
		require.Equal(t, destinationRoot, account(recipient).GetRootHash())
		if withRelay {
			require.Equal(t, relayerBefore, account(relayerAddress).GetBalance())
			require.Zero(t, account(relayerAddress).GetNonce())
		}
		require.Empty(t, execution.IntermediateTxProc.(interface {
			GetIntermediateTransactions() []data.TransactionHandler
		}).GetIntermediateTransactions())
		return
	}
	if route == qualValueRemoteFTDestination {
		beforeRoot, e := db.RootHash()
		require.NoError(t, e)
		beforeJournal := db.JournalLen()
		// The real signed fixture is also checked by the settlement
		// boundary itself. This fixture has no independently retained
		// source result; neither callback may publish an output.
		auth, e := nativeValidation.AuthenticateLeaseOriginal(source, tx)
		require.NoError(t, e)
		require.NotNil(t, auth)
		selected, e := valueOwner.selectedOriginal(tx)
		require.NoError(t, e)
		input := &vmcommon.ContractCallInput{Function: selected.function, RecipientAddr: bytes.Clone(tx.RcvAddr),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(selected.arguments),
				CallValue: big.NewInt(0), GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
				CurrentTxHash: auth.Hash(), OriginalTxHash: auth.Hash(), PrevTxHash: auth.Hash(),
				OriginalCallerAddr: bytes.Clone(tx.SndAddr), TxGuardian: bytes.Clone(tx.GuardianAddr),
				RelayerAddr: bytes.Clone(tx.RelayerAddr), AsyncArguments: &vmcommon.AsyncArguments{}},
		}
		out, e := valueOwner.ExecuteDestinationSettlement(tx, auth.Hash(), input, 1,
			func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
				t.Fatal("unavailable source must not create a destination result")
				return nil, vm.ErrDRWAExecution
			}, func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
				t.Fatal("unavailable source must not publish")
				return vm.ErrDRWAExecution
			})
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
		require.Nil(t, out)
		afterSettlement, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterSettlement)
		require.Equal(t, beforeJournal, db.JournalLen())
		evaluationsBefore := enforcedEvaluations
		code, e := execution.TxProc.ProcessTransaction(tx)
		require.GreaterOrEqual(t, enforcedEvaluations-evaluationsBefore, 2, "native selector and exact destination owner both classify this original")
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.Zero(t, fees.GetAccumulatedFees().Sign())
		require.Equal(t, beforeJournal, db.JournalLen())
		afterRoot, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterRoot)
		require.Equal(t, destinationRoot, account(recipient).GetRootHash())
		require.Zero(t, f6MeasuredToken(t, db, recipient, token, marshalizer).Sign())
		_, e = db.GetExistingAccount(sender)
		require.ErrorIs(t, e, state.ErrAccNotFound)
		if withRelay {
			_, e = db.GetExistingAccount(relayerAddress)
			require.ErrorIs(t, e, state.ErrAccNotFound)
		}
		if withGuardian || withRelay {
			// The remote source has not supplied canonical evidence. No result
			// or refund is created here; the existing unguarded destination
			// control separately exercises the ordinary delivery SCR boundary.
			require.Empty(t, execution.IntermediateTxProc.(interface {
				GetIntermediateTransactions() []data.TransactionHandler
			}).GetIntermediateTransactions())
			return
		}

		// The two owner215 reserved names stay with the actual incoming
		// native owner only for a result whose original has this shard's
		// source receipt (qual_claude_holder_cov_owner_test.go). Sweep S2
		// (18 Dec): these inert names carry no such original - the bytes a
		// contract or a relayed v1/v2 inner transaction can send - so they
		// take the ordinary path: no error, and still no fee, journal entry,
		// state change or result.
		for _, name := range []string{directFTSettlementResult, directFTRefundResult} {
			inert := &smartContractResult.SmartContractResult{Data: []byte(name), Value: new(big.Int),
				SndAddr: bytes.Clone(sender), RcvAddr: bytes.Clone(recipient)}
			code, e = execution.NativeSC.ProcessSmartContractResult(inert)
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, code)
			require.Zero(t, fees.GetAccumulatedFees().Sign())
			require.Equal(t, beforeJournal, db.JournalLen())
			after, e := db.RootHash()
			require.NoError(t, e)
			require.Equal(t, beforeRoot, after)
			require.Empty(t, execution.IntermediateTxProc.(interface {
				GetIntermediateTransactions() []data.TransactionHandler
			}).GetIntermediateTransactions())
		}

		// Exercise the actual incoming SCR processor with a normal native
		// output from a separate ordinary-token fixture. It is not an
		// admitted regulated source effect in this destination state.
		ordinaryCoordinator, e := sharding.NewMultiShardCoordinator(3, coord.ComputeId(sender))
		require.NoError(t, e)
		ordinary, e := qualNativeContext(ec.EnableEpochs, ordinaryCoordinator, 0.5)
		require.NoError(t, e)
		t.Cleanup(ordinary.Close)
		ordinary.EpochNotifier.CheckEpoch(&block.Header{Epoch: hdr.Epoch})
		ordinaryAccount, e := ordinary.Accounts.LoadAccount(sender)
		require.NoError(t, e)
		ordinaryHolder := ordinaryAccount.(state.UserAccountHandler)
		require.NoError(t, ordinaryHolder.AddToBalance(big.NewInt(100000000)))
		ordinaryBalance, e := marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(20)})
		require.NoError(t, e)
		require.NoError(t, ordinaryHolder.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...), ordinaryBalance))
		require.NoError(t, ordinary.Accounts.SaveAccount(ordinaryHolder))
		ordinaryTx := qualNativeCreateTransaction(0, big.NewInt(0), sender, sender, tx.GasPrice, tx.GasLimit,
			[]byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%x@00@04", recipient, token)))
		ordinaryTx.Version, ordinaryTx.ChainID = tx.Version, bytes.Clone(tx.ChainID)
		ordinaryTx.GasLimit = ordinary.EconomicsData.ComputeGasLimit(ordinaryTx) + 2*schedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
		ordinarySigning, e := ordinaryTx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		ordinaryTx.Signature, e = source.Signer.Sign(key, ordinarySigning)
		require.NoError(t, e)
		code, e = ordinary.TxProcessor.ProcessTransaction(ordinaryTx)
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		var delivery *smartContractResult.SmartContractResult
		for _, item := range ordinary.GetIntermediateTransactions(t) {
			if scr, ok := item.(*smartContractResult.SmartContractResult); ok && bytes.Equal(scr.RcvAddr, recipient) {
				require.Nil(t, delivery)
				delivery = scr
			}
		}
		require.NotNil(t, delivery)
		require.True(t, bytes.HasPrefix(delivery.Data, []byte(core.BuiltInFunctionMultiESDTNFTTransfer)))
		// BLOCKABORT L1: the regulated delivery stays pending in its
		// miniblock, unapplied, with a non-fatal error: the destination keeps
		// creating blocks (never vm.ErrDRWAExecution).
		code, e = execution.NativeSC.ProcessSmartContractResult(delivery)
		require.ErrorIs(t, e, vm.ErrDRWAValueCarrierPending)
		require.False(t, errors.Is(e, vm.ErrDRWAExecution))
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.Zero(t, fees.GetAccumulatedFees().Sign())
		require.Equal(t, beforeJournal, db.JournalLen())
		afterSCR, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterSCR)
		require.Zero(t, f6MeasuredToken(t, db, recipient, token, marshalizer).Sign())
		require.Empty(t, execution.IntermediateTxProc.(interface {
			GetIntermediateTransactions() []data.TransactionHandler
		}).GetIntermediateTransactions())

		// The classified destination must keep ordinary native delivery
		// unaffected. Generate a second, distinctly ordinary real SCR on
		// the source shard and let the deployed native processor credit it.
		ordinaryID := []byte("ORDINARY-abcdef")
		ordinaryAccount, e = ordinary.Accounts.GetExistingAccount(sender)
		require.NoError(t, e)
		ordinaryHolder = ordinaryAccount.(state.UserAccountHandler)
		require.NoError(t, ordinaryHolder.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), ordinaryID...), ordinaryBalance))
		require.NoError(t, ordinary.Accounts.SaveAccount(ordinaryHolder))
		ordinaryTx = qualNativeCreateTransaction(ordinaryHolder.GetNonce(), big.NewInt(0), sender, sender, tx.GasPrice, tx.GasLimit,
			[]byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%x@00@04", recipient, ordinaryID)))
		ordinaryTx.Version, ordinaryTx.ChainID = tx.Version, bytes.Clone(tx.ChainID)
		ordinaryTx.GasLimit = ordinary.EconomicsData.ComputeGasLimit(ordinaryTx) + 2*schedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
		ordinarySigning, e = ordinaryTx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		ordinaryTx.Signature, e = source.Signer.Sign(key, ordinarySigning)
		require.NoError(t, e)
		code, e = ordinary.TxProcessor.ProcessTransaction(ordinaryTx)
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		originalHash, e := core.CalculateHash(source.ProtoMarshalizer, source.Hasher, ordinaryTx)
		require.NoError(t, e)
		delivery = nil
		for _, item := range ordinary.GetIntermediateTransactions(t) {
			if scr, ok := item.(*smartContractResult.SmartContractResult); ok && bytes.Equal(scr.RcvAddr, recipient) && bytes.Equal(scr.OriginalTxHash, originalHash) {
				require.Nil(t, delivery)
				delivery = scr
			}
		}
		require.NotNil(t, delivery)
		deliveryHash, e := core.CalculateHash(source.ProtoMarshalizer, source.Hasher, delivery)
		require.NoError(t, e)
		incomingSelected, e := valueOwner.CheckIncomingValueSCR(delivery, deliveryHash)
		require.NoError(t, e)
		require.False(t, incomingSelected)
		// The actual ordinary result stays outside the regulated selector.
		// Unavailable classified registry state is not silently treated
		// as ordinary; no such observation is an admitted delivery.
		disabled := *valueOwner
		disabled.args.EnforcedAt = func(uint32, uint64) bool { return false }
		incomingSelected, e = disabled.CheckIncomingValueSCR(delivery, deliveryHash)
		require.NoError(t, e)
		require.False(t, incomingSelected)
		unavailable := *valueOwner
		unavailable.args.Classifier = NewShardClassification(nil)
		incomingSelected, e = unavailable.CheckIncomingValueSCR(delivery, deliveryHash)
		require.True(t, incomingSelected)
		require.ErrorIs(t, e, ErrClassificationUnresolved)
		afterCheck, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeRoot, afterCheck)
		require.Equal(t, beforeJournal, db.JournalLen())
		require.Zero(t, f6MeasuredToken(t, db, recipient, ordinaryID, marshalizer).Sign())
		code, e = execution.NativeSC.ProcessSmartContractResult(delivery)
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		require.Equal(t, big.NewInt(4), f6MeasuredToken(t, db, recipient, ordinaryID, marshalizer))
		require.Zero(t, f6MeasuredToken(t, db, recipient, token, marshalizer).Sign())
		return
	}
	require.NoError(t, execution.TxProc.VerifyTransaction(tx))
	if qualAR18RelaySeam != nil {
		require.True(t, withRelay && senderLocal && recipientLocal)
		qualAR18RelaySeam.run(t, &qualAR18RelayWorld{db: db, store: store, tx: tx, process: execution.TxProc.ProcessTransaction,
			fees: fees.GetAccumulatedFees, fee: execution.EconomicsHandler.ComputeTxFee(tx), account: account, token: token, marshalizer: marshalizer,
			sender: sender, recipient: recipient, relayer: relayerAddress, senderBalance: before, relayerBalance: relayerBefore, nonce: nonce,
			sourceRoot: sourceRoot, destinationRoot: destinationRoot, systemRoot: systemRoot,
			results: execution.IntermediateTxProc.(interface {
				GetIntermediateTransactions() []data.TransactionHandler
			}).GetIntermediateTransactions})
		return
	}

	evaluationsBefore := enforcedEvaluations
	code, err := execution.TxProc.ProcessTransaction(tx)
	if beforeActivation {
		require.Equal(t, evaluationsBefore, enforcedEvaluations, "no protected original owner selected before the evaluated activation")
	} else {
		require.GreaterOrEqual(t, enforcedEvaluations-evaluationsBefore, 2, "native selection and authenticated owner both classify the same normal original")
	}
	require.ErrorIs(t, err, process.ErrFailedTransaction)
	require.Equal(t, vmcommon.UserError, code)
	require.EqualValues(t, 1, account(sender).GetNonce())
	require.Equal(t, execution.EconomicsHandler.ComputeTxFee(tx), fees.GetAccumulatedFees())
	if withRelay {
		require.Equal(t, before, account(sender).GetBalance())
		require.Equal(t, fees.GetAccumulatedFees(), new(big.Int).Sub(relayerBefore, account(relayerAddress).GetBalance()))
		require.Zero(t, account(relayerAddress).GetNonce())
	} else {
		require.Equal(t, fees.GetAccumulatedFees(), new(big.Int).Sub(before, account(sender).GetBalance()))
	}
	require.Zero(t, fees.GetDeveloperFees().Sign())
	assertSystemUnchanged()
	require.Equal(t, sourceRoot, account(sender).GetRootHash())
	if recipientLocal {
		require.Equal(t, destinationRoot, account(recipient).GetRootHash())
	} else {
		_, e := db.GetExistingAccount(recipient)
		require.ErrorIs(t, e, state.ErrAccNotFound)
	}
	senderToken := big.NewInt(20)
	if initialSupply {
		senderToken = big.NewInt(0)
	}
	require.Equal(t, senderToken, f6MeasuredToken(t, db, sender, token, marshalizer))
	if recipientLocal && !initialSupply {
		require.Equal(t, big.NewInt(0), f6MeasuredToken(t, db, recipient, token, marshalizer))
	}

	hash, err := core.CalculateHash(source.ProtoMarshalizer, source.Hasher, tx)
	require.NoError(t, err)
	if route == qualValueRemoteBatchSourceUnavailable {
		require.NotNil(t, unavailableBatch)
		require.Equal(t, 1, unavailableBatch.requests)
		facts := unavailableBatch.facts
		require.Equal(t, hash, facts.OriginalHash)
		require.Equal(t, coord.SelfId(), facts.SourceShard)
		require.Equal(t, sender, facts.Sender)
		require.True(t, facts.Guarded)
		require.Equal(t, guardianAddress, facts.Guardian)
		require.True(t, facts.Relayed)
		require.Equal(t, relayerAddress, facts.Relayer)
		require.Equal(t, relayerAddress, facts.FeePayer)
	}
	log, err := execution.TxLogProc.GetLog(hash)
	require.NoError(t, err)
	found := false
	for _, event := range log.(*nativeTx.Log).Events {
		if bytes.Equal(event.Identifier, []byte(core.SignalErrorOperation)) {
			require.GreaterOrEqual(t, len(event.Topics), 2)
			if beforeActivation {
				require.Equal(t, "DRWA not enabled", string(event.Topics[1]))
			} else {
				require.Equal(t, vm.ErrDRWADirectHolderRefused.Error(), string(event.Topics[1]))
			}
			found = true
		}
	}
	require.True(t, found, "actual selected owner refusal, not previous public denial")
	results := execution.IntermediateTxProc.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	}).GetIntermediateTransactions()
	for _, result := range results {
		require.Zero(t, result.GetValue().Sign())
		require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetSndAddr()))
		if route == qualValueRemoteFTSource && coord.ComputeId(result.GetRcvAddr()) != coord.SelfId() {
			// The native failed-original owner records the unchanged bad
			// transaction, not an emitted SCR or a value carrier.
			bad, ok := result.(*nativeTx.Transaction)
			require.True(t, ok)
			badHash, e := core.CalculateHash(source.ProtoMarshalizer, source.Hasher, bad)
			require.NoError(t, e)
			require.Equal(t, hash, badHash)
		} else {
			require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetRcvAddr()))
		}
	}
	_, err = db.Commit()
	require.NoError(t, err)
	reopened := qualSP224Reopen(t, store)
	db = reopened.AccountsAdapter.(*state.AccountsDB)
	require.Zero(t, db.JournalLen())
	require.EqualValues(t, 1, account(sender).GetNonce())
	assertSystemUnchanged()
	require.Equal(t, sourceRoot, account(sender).GetRootHash())
	if recipientLocal {
		require.Equal(t, destinationRoot, account(recipient).GetRootHash())
	}
	if withRelay {
		require.Equal(t, before, account(sender).GetBalance())
		require.Equal(t, fees.GetAccumulatedFees(), new(big.Int).Sub(relayerBefore, account(relayerAddress).GetBalance()))
		require.Zero(t, account(relayerAddress).GetNonce())
	}
	if withGuardian {
		require.True(t, account(sender).IsGuarded())
		active, e := guarded.GetActiveGuardian(account(sender).(vmcommon.UserAccountHandler))
		require.NoError(t, e)
		require.Equal(t, guardianAddress, active)
	}
}

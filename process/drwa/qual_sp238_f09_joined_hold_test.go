package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// F09 while positive admission is closed (owner entry 204: "Positive remains
// closed until all actual native prerequisites independently qualified").
//
// One registered fungible token is driven through the F1 setup-through-OPEN
// world with its native registry delivery: the real shard readiness phase,
// the real seal and the real OPEN on the metachain and on every shard. The
// administrative, emergency and fence owners that the seal and OPEN need are
// that world's TEST ONLY owners (qual_f1_open_phases_test.go); no product
// owner exists for them yet. In SETUP after readiness, in SETUP_SEALED and in
// OPEN, each shard builds the direct holder owner from its own store with the
// node factory's arguments and dependencies
// (factory/processing/drwaDirectHolderOwner.go): the classified supply
// ingress bound to the reserved supply entry, and the classified position
// context. Both entry-204 operations refuse at their hold, before their
// protected operation is constructed and before any lifecycle guard:
//
//   - P3: the original is selected as the initial supply original, and its
//     supply ingress refuses (nativeInitialSupplyOwner.go L86, before the
//     SETUP check at L145 and the construction at L157);
//   - P1 holder route: the classified position context refuses the current
//     binding (directHolderNativeOwner.go L308, before the construction at
//     L323 and the OPEN guard reached at L336).
//
// Nothing is written: the store root and journal, the SupplyState and
// PositionTrackingState records, the issued, live and next-nonce counters and
// the supply origin's native balance are unchanged. No claim is made that a
// lifecycle guard is passed. The positive joined F09 order proof is a carry:
// see qual_sp238_f09_issuance_order_test.go.
func TestQualF09JoinedTokenHeldInEveryPhase(t *testing.T) {
	profile := f1PendingProfile(t)
	phases := map[string]int{}
	prepareRegistry := func(o *sp238SOps) {
		account, err := o.m.origin.codec.state.systemAccount()
		require.NoError(t, err)
		count, err := registrationCount(account)
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
		member, _, err := account.RetrieveValue(registryEntryKey(count - 1))
		require.NoError(t, err)
		require.Equal(t, o.i.token, member)
		gas, err := carrierLegGas(sp238ERegistryDeltaMaximum)
		require.NoError(t, err)
		output := &vmcommon.VMOutput{}
		require.NoError(t, emitRegistryDelta(output, member, count-1, 3, gas, sp238ERegistryDeltaMaximum.Destination))
		o.m.registryDeltas = sp232Transfers(output)
		require.Len(t, o.m.registryDeltas, 3)
		o.afterReadiness = func(o *sp238SOps, s *sp238SSetupShard) {
			phases["SETUP"]++
			if f09HeldAt(t, o, s, "SETUP", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
				phases["SETUP origin"]++
			}
		}
	}
	f1SetupThroughOpenWithRegistry(t, true, []byte("preserve-and-close"), prepareRegistry,
		func(o *sp238SOps, s *sp238SSetupShard) {
			phases["SETUP_SEALED"]++
			if f09HeldAt(t, o, s, "SETUP_SEALED", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
				phases["SETUP_SEALED origin"]++
			}
		}, func(o *sp238SOps, shards []*sp238SSetupShard) {
			require.NoError(t, o.m.origin.VerifyOpenControlCompletion(o.i.token, 1, o.m.ceb.hash))
			for _, s := range shards {
				phases["OPEN"]++
				if f09HeldAt(t, o, s, "OPEN", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
					phases["OPEN origin"]++
				}
			}
		})
	require.Equal(t, map[string]int{"SETUP": 3, "SETUP_SEALED": 3, "OPEN": 3, "SETUP origin": 1, "SETUP_SEALED origin": 1, "OPEN origin": 1},
		phases, "every shard in every phase, the supply origin's shard once in each")
}

func f09HeldAt(t *testing.T, o *sp238SOps, s *sp238SSetupShard, phase string, positiveAmountBytes, directHolderGas uint64) (originLocal bool) {
	t.Helper()
	n, ceb, token := s.node, o.m.ceb, o.i.token
	label := fmt.Sprintf("%s shard %d", phase, n.shard)
	require.Equal(t, sp238SLifecycle(string(token), ceb.body.epoch, phase), n.value(sp238SLifecycleKey(string(token))), label)
	registry, err := NewShardRegistry(n.store, n.shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	classifier := NewShardClassification(registry)
	registered, err := classifier.ClassifyToken(token)
	require.NoError(t, err)
	require.True(t, registered, label)

	// The owner and its dependencies, as the node factory builds them.
	setup := n.withSetup()
	if phase == "SETUP" {
		require.NoError(t, setup.VerifySetupReadiness(token, ceb.body.epoch), label)
	}
	codec := sp238SCodec(t, n.store)
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: codec.marshaller,
		Hasher: codec.hasher, Coordinator: n.coord, RecordBytes: codec.maxBytes, Dependencies: n.gate, Setup: setup})
	require.NoError(t, err)
	require.NoError(t, holder.SetHeaderTimeSource(n.hook))
	require.NoError(t, holder.SetFence(n.gate))
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, setup))
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	require.NoError(t, BindNativeInitialSupplyIngress(container, setup, ingress))
	current, err := NewNativeDirectPositionContext(setup, holder)
	require.NoError(t, err)
	origin := ceb.body.supplyOrigin
	transferParser, err := parsers.NewESDTTransferParser(codec.marshaller)
	require.NoError(t, err)
	source := nativeValidation.NativeValidationSource{ProtoMarshalizer: codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen, Signer: qualNativeSingleSigner,
		Converter: qualNativeHexConverter, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
		Coordinator: n.coord, FeeHandler: &economicsmocks.EconomicsHandlerMock{}, VerifiedTransactions: &testscommon.WhiteListHandlerStub{},
		ArgsParser: smartContract.NewArgumentParser(), EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), ChainID: "T"}
	owner, err := NewNativeDirectHolderOwner(ArgsNativeDirectHolderOwner{
		Classifier: classifier, Setup: setup, Holder: holder, Builtins: routeBuiltinArgs(n.store, n.coord, origin),
		NativeContainer: container, TransferParser: transferParser, GasSchedule: qualNativeCreateMockGasScheduleNotifier(),
		Payable: &routeOperationTestPayable{}, Source: source, EnforcedAt: func(uint32, uint64) bool { return true },
		PositiveAmountBytes: positiveAmountBytes, DirectHolderGas: directHolderGas, Current: current,
	})
	require.NoError(t, err)
	require.True(t, owner.initialSupply == nativeInitialSupplyIngress(ingress), "the owner's supply dependency is the bound ingress")

	root, journal := qualSP224State(t, n.store)
	supply, positions := o.m.sealRecords(s)
	supply, positions = bytes.Clone(supply), bytes.Clone(positions)
	require.NotEmpty(t, positions, label)
	originLocal = n.coord.ComputeId(origin) == n.shard
	if originLocal {
		require.NotEmpty(t, supply, label)
		f09SupplyCounters(t, setup, supply, label)
	} else {
		require.Empty(t, supply, "the SupplyState is the supply-origin shard's only")
	}
	balance := f09NativeBalance(t, n.store, origin, token, codec.marshaller)
	require.Zero(t, balance.Sign(), label)

	// P3: a self-addressed supply original of the origin is selected for the
	// initial supply owner on the origin's shard; its supply ingress holds.
	supplyTx := &nativeTx.Transaction{SndAddr: bytes.Clone(origin), RcvAddr: bytes.Clone(origin), Value: big.NewInt(0),
		Data: []byte(NativeInitialSupplyFunctionName + "@01@02")}
	require.Equal(t, originLocal, owner.SelectOriginal(supplyTx), label)
	require.True(t, ingress.belongsTo(setup), label)
	require.False(t, ingress.ready(setup), "%s: no resource, action-policy or programme owner", label)
	_, err = owner.initialSupply.InitialSupplyResources(n.context, &nativeValidation.NativeOriginalSourceAuthorization{}, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting, label)
	_, err = owner.initialSupply.VerifiedInitialSupply(n.context, supplyTx, &nativeValidation.NativeOriginalSourceAuthorization{},
		&vmcommon.ContractCallInput{Function: NativeInitialSupplyFunctionName}, initialSupplyPhysicalLimits{})
	require.ErrorIs(t, err, errSupplyAccounting, label)

	// P1 holder route: the classified position context refuses the current
	// binding. In this world it refuses at its first input check, the absent
	// native current control; its position-bounds owner is absent as well.
	require.Nil(t, current.bounds, label)
	require.Nil(t, holder.inputs().nativeCurrent, label)
	binding, err := current.CurrentDirectPositionBinding(n.context, bytes.Clone(token))
	require.ErrorIs(t, err, errDirectHolderRoute, label)
	require.Empty(t, binding.token, label)

	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after, label)
	require.Equal(t, journal, afterJournal, label)
	afterSupply, afterPositions := o.m.sealRecords(s)
	require.Equal(t, supply, afterSupply, label)
	require.Equal(t, positions, afterPositions, label)
	if originLocal {
		f09SupplyCounters(t, setup, afterSupply, label)
	}
	require.Equal(t, balance, f09NativeBalance(t, n.store, origin, token, codec.marshaller), label)
	require.Equal(t, sp238SLifecycle(string(token), ceb.body.epoch, phase), n.value(sp238SLifecycleKey(string(token))), label)
	return originLocal
}

// f09SupplyCounters checks that nothing has been issued: issued, live and the
// next supply nonce are all zero.
func f09SupplyCounters(t *testing.T, setup *SetupShard, raw []byte, label string) {
	t.Helper()
	record, err := setup.records.decodeSupplyRecord(raw)
	require.NoError(t, err, label)
	require.Zero(t, record.accounting.cumulativeIssued.Sign(), label)
	require.Zero(t, record.accounting.liveSupply.Sign(), label)
	require.Zero(t, record.accounting.nextSupplyNonce, label)
}

// f09NativeBalance is the account's native ESDT balance of the token; an
// account that does not exist holds none.
func f09NativeBalance(t *testing.T, store state.AccountsAdapter, address, token []byte, codec interface {
	Unmarshal(interface{}, []byte) error
}) *big.Int {
	t.Helper()
	_, err := store.GetExistingAccount(address)
	if errors.Is(err, state.ErrAccNotFound) {
		return big.NewInt(0)
	}
	require.NoError(t, err)
	return f6MeasuredToken(t, store, address, token, codec)
}

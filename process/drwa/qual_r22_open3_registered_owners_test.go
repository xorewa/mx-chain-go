package drwa

import (
	"bytes"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Construct the same owner attachments as the shard factory, using the
// existing qualification world's genuine signed native original and setup.
// The labelled registry classification selects the route only; no source,
// recipient, resource or competent policy owner is substituted.
func r22RegisteredNativeOriginalOwner(t *testing.T, w *claudeDirectFTSourceWorld) *NativeDirectHolderOwner {
	t.Helper()
	builtins := routeBuiltinArgs(w.store, w.source.Coordinator, w.sender)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	container := creator.BuiltInFunctionContainer()
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, w.setup))
	ingress, err := NewClassifiedNativeInitialSupplyIngress(w.setup, w.c.a)
	require.NoError(t, err)
	require.NoError(t, BindNativeInitialSupplyIngress(container, w.setup, ingress))
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	parser, err := parsers.NewESDTTransferParser(w.codec.marshaller)
	require.NoError(t, err)
	owner, err := NewNativeDirectHolderOwner(ArgsNativeDirectHolderOwner{
		Classifier: NewShardClassification(claudeDirectFTRegistry{regulated: bytes.Clone(w.token)}),
		Setup:      w.setup, Holder: w.c.a, Current: current, Builtins: builtins,
		NativeContainer: container, TransferParser: parser, Source: w.source,
		GasSchedule: qualNativeCreateMockGasScheduleNotifier(), Payable: claudeDirectFTPayable{},
		EnforcedAt:          func(uint32, uint64) bool { return true }, // labelled fixture enforcement
		PositiveAmountBytes: 32, DirectHolderGas: 10,                   // labelled fixture bounds, not resource grants
	})
	require.NoError(t, err)
	require.Same(t, ingress, owner.initialSupply)
	require.Same(t, current, owner.args.Current)
	require.False(t, ingress.ready(w.setup))
	return owner
}

func TestQualR22Open3RegisteredRemoteSourceRefusesWithoutIndependentOwner(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	require.True(t, w.auth.MatchesOriginal(w.tx, w.setup.args.Coordinator.SelfId()))
	_, identity := w.identity(t)
	root, journal := qualSP224State(t, w.store)
	owner := r22RegisteredNativeOriginalOwner(t, w)
	require.True(t, owner.SelectOriginal(w.tx))
	input := w.originalInput(t, owner)
	out, err := owner.ExecuteOriginal(w.tx, w.lease, input)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)
	w.absent(t, identity)
	count, _, err := w.effects.Read(w.token)
	require.NoError(t, err)
	require.Zero(t, count)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR22Open3RegisteredSupplyOriginalRefusesWithoutIndependentOwners(t *testing.T) {
	shape := &claudeDirectFTSupplyShape{}
	w := newClaudeDirectFTSourceWorldShaped(t, shape.shape(t))
	require.True(t, w.auth.MatchesOriginal(w.tx, w.setup.args.Coordinator.SelfId()))
	root, journal := qualSP224State(t, w.store)
	owner := r22RegisteredNativeOriginalOwner(t, w)
	require.True(t, owner.selectInitialSetupSupply(w.tx))
	name, args, err := w.source.ArgsParser.ParseCallData(string(w.tx.Data))
	require.NoError(t, err)
	require.Equal(t, NativeInitialSupplyFunctionName, name)
	require.Len(t, args, 2)
	hash := w.lease.Hash()
	input := &vmcommon.ContractCallInput{Function: name, RecipientAddr: bytes.Clone(w.tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.tx.SndAddr), Arguments: args, CallValue: big.NewInt(0),
			GasPrice: w.tx.GasPrice, GasProvided: w.tx.GasLimit, CurrentTxHash: hash, OriginalTxHash: hash, PrevTxHash: hash,
			AsyncArguments: &vmcommon.AsyncArguments{}}}
	out, err := owner.ExecuteOriginal(w.tx, w.lease, input)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, out)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Unlike the signed-original specimen above, this fixture remains in the
// actual initialized SETUP lifecycle. The native setup writer runs before
// the parent is committed and reopened. Read the retained zero records,
// then register the real ingress: readiness is still independently denied.
func TestQualR22Open3RetainedSetupDoesNotInstallSupplyOwners(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			root, journal := qualSP224State(t, a.args.Accounts)
			retained, err := readNativeRetainedSetupState(h, setup, a.inputs().finality.holderPrior, view, binding)
			require.NoError(t, err)
			require.Equal(t, binding.PredecessorRoot, retained.prior.root)
			require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
			require.NoError(t, setup.VerifySetupReadiness(ceb.token, ceb.epoch))
			container := nativeBuiltins.NewBuiltInFunctionContainer()
			require.NoError(t, InstallNativeInitialSupplyOriginal(container, setup))
			ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, a)
			require.NoError(t, err)
			require.NoError(t, BindNativeInitialSupplyIngress(container, setup, ingress))
			registered, err := NativeInitialSupplyIngressOf(container, setup)
			require.NoError(t, err)
			require.Same(t, ingress, registered)
			require.True(t, ingress.belongsTo(setup))
			require.False(t, ingress.ready(setup))
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

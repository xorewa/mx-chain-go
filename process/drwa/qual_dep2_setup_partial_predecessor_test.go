package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The setup owner creates the initialized records. A labelled TEST ONLY
// inconsistent retained specimen then has the accounting nonce advanced,
// but no issuance or authority; its actual committed trie is re-opened by
// the native selected-parent reader. The read consumer must refuse it
// even though the genuine readiness marker remains present.
func TestDep2SetupPartialNonInitialRetainedPredecessorRefused(t *testing.T) {
	ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	node := sp238SShard(t, ceb.body.supplyOriginShard, ceb, activation)
	setup := node.withSetup()
	out, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(node.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.NoError(t, setup.VerifySetupReadiness(ceb.body.token, 1))
	key, err := setup.records.outerKey(supplyStatePrefix, ceb.body.token)
	require.NoError(t, err)
	initial := bytes.Clone(node.value(key))
	decoded, err := setup.records.decodeSupplyRecord(initial)
	require.NoError(t, err)
	require.Zero(t, decoded.accounting.nextSupplyNonce)
	require.Zero(t, decoded.accounting.liveSupply.Sign())
	// Synthetic bad-history input only: this is not a native value operation.
	decoded.accounting.nextSupplyNonce = 1
	nonInitial, err := setup.records.encodeSupplyRecord(decoded)
	require.NoError(t, err)
	require.NotEqual(t, initial, nonInitial)
	node.put(key, nonInitial)
	root, err := node.store.Commit()
	require.NoError(t, err)

	setupArgs := setup.args
	node.store = qualSP224Reopen(t, node.store)
	node.gate = sp238Gate(t, node.store)
	setupArgs.Accounts, setupArgs.Dependencies = node.store, node.gate
	setupArgs.Effects = sp238SEffects2(t, node.store)
	setup, err = NewSetupShard(setupArgs)
	require.NoError(t, err)
	require.NoError(t, setup.VerifySetupReadiness(ceb.body.token, 1))
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	source := qualClockSource(clock, node.store)
	require.NoError(t, setup.SetHeaderTimeSource(source))
	args := ArgsHolderDecisionAdmission{Accounts: node.store, Coordinator: node.coord, RecordBytes: 4096,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Dependencies: node.gate, Setup: setup}
	a, err := NewHolderDecisionAdmission(args)
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(source))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	n := newSP222Node(t, node.shard, true)
	n.store = node.store
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	im := n.imp.args
	im.Accounts, im.Marshaller, im.Hasher = node.store, args.Marshaller, args.Hasher
	im.Activation = func(uint32, uint64) error { return nil } // TEST ONLY selected-parent data fixture
	im.HolderPriorChain, im.HolderPriorFlags, im.Classes = chain, flags, writer.FinalityClasses()
	im.RecipientProofTrieDepth = 5
	meta := newSP222Node(t, core.MetachainShardId, true)
	metaRoot, err := meta.store.Commit()
	require.NoError(t, err)
	deployment := f2InitialDeploymentFixture(t, im, &block.MetaBlock{RootHash: metaRoot}, []byte("TEST ONLY non-initial predecessor"))
	im.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	im.HolderPriorDomain = func() []byte { return deployment.Domain() }
	n.imp, err = NewFinalityImport(im)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	require.NoError(t, a.BindNativeCurrentControl(setup))
	require.Nil(t, a.inputs().plane)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer func() { clock.End(ctx); n.imp.EndBlock(false); require.NoError(t, node.store.RevertToSnapshot(0)) }()

	cebHash, dependencyHash, err := node.gate.VerifyCurrentEpoch(ceb.body.token, 1)
	require.NoError(t, err)
	current, err := node.gate.current.resolve(ceb.body.token, 1, cebHash)
	require.NoError(t, err)
	in := a.inputs()
	binding, err := a.nativeCurrentBinding(in, ctx, current, dependencyHash)
	require.NoError(t, err)
	require.Equal(t, root, binding.PredecessorRoot)
	view := lifecycleReadView{token: ceb.body.token, cebEpoch: 1, cebHash: cebHash,
		activation: "Active", lifecycle: "SETUP", tokenType: ceb.body.tokenType, supplyOrigin: ceb.body.supplyOrigin,
		supplyOriginShard: ceb.body.supplyOriginShard, closurePlan: ceb.body.closurePlan}
	before, journal := qualSP224State(t, node.store)
	retained, err := readNativeRetainedSetupState(ctx, setup, in.finality.holderPrior, view, binding)
	require.NoError(t, err)
	require.Equal(t, nonInitial, retained.supply)
	require.ErrorIs(t, verifyNativeFirstSupplyPredecessor(setup, view, retained), errSupplyAccounting)
	plane := &dep2PlaneReadbackSupplier{t: t, header: ctx, want: binding.clone()}
	// Detached TEST ONLY SP2-58 observation for this read consumer. No
	// original execution, native authorization or positive policy installed.
	readOnly := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source,
		finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
	base := &f6UnavailableSupplyActionPolicy{}
	reader := &nativeInitialSupplyCurrentPolicy{admission: readOnly, setup: setup, base: base}
	policy, err := reader.ReadSupplyAction(ctx, view, cebHash)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	require.Equal(t, 1, plane.calls)
	require.Zero(t, base.calls)
	after, afterJournal := qualSP224State(t, node.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, nonInitial, node.value(key))
}

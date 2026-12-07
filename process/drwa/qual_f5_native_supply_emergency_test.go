package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// The replica reader is unavailable; it must never return positive authority
// or authenticate a synthetic evidence value in this construction test.
type f5UnavailableEmergencyReplica struct{}

func (*f5UnavailableEmergencyReplica) IsInterfaceNil() bool { return false }
func (*f5UnavailableEmergencyReplica) VerifyEmergencyReplica(EmergencyHead, string, uint64, []byte, []byte) error {
	return ErrEmergencyHead
}

func TestQualF5NativeSupplyEmergencyReplicaBinding(t *testing.T) {
	n := newSP222Node(t, 1, true)
	args := n.imp.args
	coord := sp238SCoordinator(t, n.self)
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
		Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes,
	})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	effects, err := NewOpenEffects(ArgsOpenEffects{
		Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes,
	})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{
		Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes, AmountBytes: 32,
		Coordinator: coord, Dependencies: gate, Effects: effects,
	})
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()
	require.NoError(t, n.imp.BindNativeShardEmergency(setup), "no registered replica, no synthesized head")
	require.ErrorIs(t, n.imp.BindNativeShardEmergency(nil), ErrEmergencyHead)

	owner, err := NewEmergencyHeadOwner(ArgsEmergencyHeadOwner{
		Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, Coordinator: coord,
		RecordBytes: args.MaxRecordBytes, Domain: []byte("binding-only"),
		Policy: &f1EmergencyPolicy{denied: true}, ReplicaAuthority: &f5UnavailableEmergencyReplica{},
	})
	require.NoError(t, err)
	args.Classes = map[string]FinalityRecordClass{EmergencyHeadKeyPrefix: owner}
	importer, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, importer.BindNativeShardEmergency(setup))
	require.NoError(t, importer.BindNativeShardEmergency(setup))
	require.Same(t, importer, owner.importer)
	head, err := owner.CurrentHead(EmergencyHeadSubject{Token: []byte("TOKEN-abcdef"), Subject: []byte("TOKEN-abcdef"), Scope: EmergencyTokenScope})
	require.NoError(t, err)
	require.Nil(t, head, "binding creates no local FINAL")
	clock, _ := qualHeaderTimeOwnerAndFlags(t)
	header := qualGovernedContext(t, clock, n.self, 10)
	defer clock.End(header)
	ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	view := lifecycleReadView{token: ceb.body.token, cebHash: ceb.hash, cebEpoch: 1, activation: "Active", lifecycle: "SETUP",
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType, closurePlan: ceb.body.closurePlan}
	require.ErrorIs(t, owner.verifyRetainedSupplyEmergency(header, view, HolderAppliedPlaneBinding{}), ErrEmergencyHead,
		"registered class without its original selected-parent service is not clearance")
	other, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.ErrorIs(t, other.BindNativeShardEmergency(setup), ErrEmergencyHead, "no different original importer")
	meta := newSP222Node(t, core.MetachainShardId, true)
	require.ErrorIs(t, meta.imp.BindNativeShardEmergency(setup), ErrEmergencyHead)
	require.Equal(t, journal, n.store.JournalLen())
	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}

func TestQualF5NativeSupplyEmergencySelectedMapping(t *testing.T) {
	p := EmergencyHeadProfile{FirstVersion: 1, TokenBits: 0x3f, HolderBits: 0x1c0}
	require.True(t, localnetEmergencyProfileMatches(p))
	require.EqualValues(t, 0x04, localnetSupplyIncreaseMask)
	p.FirstVersion = 2
	require.False(t, localnetEmergencyProfileMatches(p))
	p.FirstVersion = 1
	p.TokenBits = 0
	require.False(t, localnetEmergencyProfileMatches(p))
	p.TokenBits = 0x3f
	p.HolderBits = 0
	require.False(t, localnetEmergencyProfileMatches(p))
}

// The existing local CEB DATA fixture runs the real setup readiness owner,
// then the genuine local selected-parent reader. This is a controlled
// refusal: neither a registered class alone nor valid local setup state
// creates a token emergency FINAL. It does not claim applied-plane proof.
func TestQualF5NativeSupplyEmergencyRetainedHeadRequired(t *testing.T) {
	for _, registered := range []bool{false, true} {
		name := "noClass"
		if registered {
			name = "noFinal"
		}
		t.Run(name, func(t *testing.T) {
			ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
			activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
			node := sp238SShard(t, ceb.body.supplyOriginShard, ceb, activation)
			sp238SMadeReady(t, node, ceb)
			setupArgs := node.withSetup().args
			root, err := node.store.Commit()
			require.NoError(t, err)
			node.store = qualSP224Reopen(t, node.store)
			node.gate = sp238Gate(t, node.store)
			setupArgs.Accounts, setupArgs.Dependencies = node.store, node.gate
			setupArgs.Effects = sp238SEffects2(t, node.store)
			setup, err := NewSetupShard(setupArgs)
			require.NoError(t, err)
			clock, flags := qualHeaderTimeOwnerAndFlags(t)
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
			source := qualClockSource(clock, node.store)
			require.NoError(t, setup.SetHeaderTimeSource(source))
			admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: node.store, Coordinator: node.coord, RecordBytes: setup.args.RecordBytes,
				Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Dependencies: node.gate, Setup: setup,
			})
			require.NoError(t, err)
			require.NoError(t, admission.SetHeaderTimeSource(source))
			writer, err := NewHolderNativeWriter(admission)
			require.NoError(t, err)
			n := newSP222Node(t, node.shard, true)
			n.store = node.store
			chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
			require.NoError(t, err)
			chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
				HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
			}})
			im := n.imp.args
			im.Accounts, im.Marshaller, im.Hasher = node.store, setup.args.Marshaller, setup.args.Hasher
			im.Activation = func(uint32, uint64) error { return nil }
			im.HolderPriorChain, im.HolderPriorFlags, im.Classes = chain, flags, writer.FinalityClasses()
			im.RecipientProofTrieDepth = 5
			meta := newSP222Node(t, core.MetachainShardId, true)
			metaRoot, err := meta.store.Commit()
			require.NoError(t, err)
			deployment := f2InitialDeploymentFixture(t, im, &block.MetaBlock{RootHash: metaRoot}, []byte("fixture deployment"))
			im.HolderPriorDomain = deployment.Domain
			if registered {
				owner, e := NewEmergencyHeadOwner(ArgsEmergencyHeadOwner{
					Accounts: node.store, Marshaller: im.Marshaller, Hasher: im.Hasher, Coordinator: node.coord,
					RecordBytes: im.MaxRecordBytes, Domain: deployment.Domain(),
					Policy: &f1EmergencyPolicy{denied: true}, ReplicaAuthority: &f5UnavailableEmergencyReplica{},
				})
				require.NoError(t, e)
				im.Classes[EmergencyHeadKeyPrefix] = owner
			}
			n.imp, err = NewFinalityImport(im)
			require.NoError(t, err)
			require.NoError(t, admission.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
			require.NoError(t, admission.BindNativeCurrentControl(setup))
			require.NoError(t, n.imp.BindNativeShardEmergency(setup))
			h := n.next(false)
			require.NoError(t, h.SetTimeStamp(20))
			require.NoError(t, n.begin(h))
			ctx, err := clock.Begin(h)
			require.NoError(t, err)
			defer func() {
				clock.End(ctx)
				n.imp.EndBlock(false)
				require.NoError(t, node.store.RevertToSnapshot(0))
			}()
			cebHash, dependencyHash, err := node.gate.VerifyCurrentEpoch(ceb.body.token, 1)
			require.NoError(t, err)
			current, err := node.gate.current.resolve(ceb.body.token, 1, cebHash)
			require.NoError(t, err)
			binding, err := admission.nativeCurrentBinding(admission.inputs(), ctx, current, dependencyHash)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.body.token, cebHash: cebHash, cebEpoch: 1, activation: "Active", lifecycle: "SETUP",
				supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType, closurePlan: ceb.body.closurePlan}
			before, journal := qualSP224State(t, node.store)
			// Same actual local view, but no installed current-control
			// owner: the new unbound admission cannot supply clearance.
			unbound, err := NewHolderDecisionAdmission(admission.args)
			require.NoError(t, err)
			require.ErrorIs(t, unbound.verifyNativeTokenSupplyIncreaseClearance(ctx, view, current, binding), ErrEmergencyHead)
			require.ErrorIs(t, (*HolderDecisionAdmission)(nil).verifyNativeTokenSupplyIncreaseClearance(ctx, view, current, binding), ErrEmergencyHead)
			require.ErrorIs(t, admission.verifyNativeTokenSupplyIncreaseClearance(ctx, view, current, binding), ErrEmergencyHead)
			// The same actual selected-parent data cannot establish a
			// destination token restriction decision without its FINAL head.
			require.ErrorIs(t, admission.verifyNativeRecipientTokenForward(ctx, admission.inputs(), binding), ErrEmergencyHead)
			after, afterJournal := qualSP224State(t, node.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

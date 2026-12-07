package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38 holderNativeWriterAuthorityPolicy availability only. No authority
// appointment, certificate evidence, or successful policy interpretation.
type r41Round25UnavailablePolicy struct {
	f1NativeHolderPolicyUnavailable
}

func (*r41Round25UnavailablePolicy) WriterAuthorityPolicy(*HeaderTimeContext, HolderDecisionView, HolderAppliedPlaneBinding, []byte, *authorityBody, *authorityBody) (holderWriterAuthorityPolicy, error) {
	return holderWriterAuthorityPolicy{}, errF2PriorUnavailable
}

func (*r41Round25UnavailablePolicy) VerifyHolderDecisionEvidence(*HeaderTimeContext, HolderDecisionView, holderDecisionRecord) error {
	return errF2PriorUnavailable
}

func TestQualR41Round25WriterAuthorityRetainedSetupRefusals(t *testing.T) {
	ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	node := sp238SShard(t, 0, ceb, activation)
	setup := node.withSetup()
	_, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(node.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.NoError(t, setup.VerifySetupReadiness(ceb.body.token, 1))
	holder := sp241SHolder(t, node.shard)
	account, err := node.store.LoadAccount(holder)
	require.NoError(t, err)
	require.NoError(t, node.store.SaveAccount(account))
	root, err := node.store.Commit()
	require.NoError(t, err)

	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	source := qualClockSource(clock, node.store)
	setup, err = NewSetupShard(setup.args)
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(source))
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: node.store, Coordinator: node.coord, RecordBytes: 4096,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
		Dependencies: node.gate, Setup: setup,
	})
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(source))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.NoError(t, a.SetAuthority(writer))
	plane := &f2UnavailableAppliedPlane{}
	require.NoError(t, a.SetPlane(plane))

	n := newSP222Node(t, node.shard, true)
	n.store = node.store
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	// SP2-22/23 NativeHolderHistorySource: labelled component first
	// inventory, paired with the actual retained native parent; no origin
	// authority, successful association, or terminal result.
	history := &f1NativeHolderHistoryFixture{first: make(map[string]bool), predecessor: bytes.Clone(n.tipHash), root: bytes.Clone(root)}
	hs := &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}
	require.NoError(t, writer.BindNativeRecordOwners(hs, nil, &r41Round25UnavailablePolicy{}))
	im := n.imp.args
	im.Accounts, im.Marshaller, im.Hasher = node.store, a.args.Marshaller, a.args.Hasher
	im.HolderPriorChain, im.HolderPriorFlags, im.Classes, im.Source = chain, flags, writer.FinalityClasses(), hs
	im.RecipientProofTrieDepth = 5
	im.Activation = func(uint32, uint64) error { return nil } // existing component activation premise, no holder authority
	meta := newSP222Node(t, core.MetachainShardId, true)
	metaRoot, err := meta.store.Commit()
	require.NoError(t, err)
	deployment := f2InitialDeploymentFixture(t, im, &block.MetaBlock{RootHash: metaRoot}, []byte("fixture deployment"))
	im.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	im.HolderPriorDomain = deployment.Domain
	n.imp, err = NewFinalityImport(im)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	require.NoError(t, a.BindNativeCurrentControl(setup))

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
	cebHash, deps, err := node.gate.VerifyCurrentEpoch(ceb.body.token, 1)
	require.NoError(t, err)
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	before, journal := qualSP224State(t, node.store)
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			req := HolderDecisionRequest{Class: class, Token: ceb.body.token, Holder: holder, CEBEpoch: 1, Version: 1}
			// Inert decision DATA only; no certificate or authority is supplied.
			body := f2ProfileDecisionBody(t, codec, req, 0, false)
			key, e := HolderDecisionKey(class, req.Token, req.Holder)
			require.NoError(t, e)
			view := HolderDecisionView{Class: class, Token: req.Token, Holder: req.Holder, Key: key, CEBEpoch: 1, Version: 1, CEBHash: cebHash, DependencyHash: deps}
			refuse := func(v HolderDecisionView, b []byte, expected error) {
				t.Helper()
				require.ErrorIs(t, writer.VerifyHolderDecisionAuthority(v, b, nil), expected)
				after, at := qualSP224State(t, node.store)
				require.Equal(t, before, after)
				require.Equal(t, journal, at)
			}
			calls := plane.calls
			// Independent first-ever inventory absent, then present; the
			// refusal must change to the independent applied-plane error.
			refuse(view, body, ErrHolderDecisionAdmission)
			history.first[string(key)] = true
			for _, change := range []func(*HolderDecisionView){
				func(v *HolderDecisionView) { v.Key = []byte("other logical key") },
				func(v *HolderDecisionView) { v.Version++ },
				func(v *HolderDecisionView) { v.Predecessor = sp226Hash([]byte("unexpected predecessor")) },
				func(v *HolderDecisionView) { v.CEBHash = sp226Hash([]byte("other CEB")) },
				func(v *HolderDecisionView) { v.DependencyHash = sp226Hash([]byte("other dependencies")) },
			} {
				wrong := view.clone()
				change(&wrong)
				refuse(wrong, body, ErrHolderDecisionAdmission)
			}
			refuse(view, []byte("malformed"), ErrHolderDecisionAdmission)
			successor := view.clone()
			successor.Version = 2
			successor.Predecessor = sp226Hash([]byte("missing retained predecessor"))
			req.Version = 2
			refuse(successor, f2ProfileDecisionBody(t, codec, req, 0, false), ErrHolderDecisionAdmission)
			require.Equal(t, calls, plane.calls)
			refuse(view, body, f2PlaneUnavailable)
			require.Equal(t, calls+1, plane.calls)
			require.Same(t, ctx, plane.header)
			require.Equal(t, root, plane.binding.PredecessorRoot)
			require.Equal(t, n.tipHash, plane.binding.Predecessor)
			require.Equal(t, deployment.Domain(), plane.binding.NetworkDomain)
			require.Equal(t, deps, plane.binding.DependencyHash)
		})
	}
}

func TestQualR41Round25HolderTerminalWithoutFinalityRollsBack(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	writer, err := NewHolderNativeWriter(w.a)
	require.NoError(t, err)
	w.commit()
	boundary, err := NewRollbackContainment(w.n.store)
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.n.store)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		// Ordinary preparatory journal write; no holder permit or draft.
		require.NoError(t, op.withWrite(boundary, w.n.store, func() error {
			account, e := w.n.store.LoadAccount(w.holder)
			if e != nil {
				return e
			}
			account.IncreaseNonce(1)
			return w.n.store.SaveAccount(account)
		}))
		require.Greater(t, w.n.store.JournalLen(), journal)
		return nil, op.completeHolderSuccess(writer)
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, at := qualSP224State(t, w.n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
}

func TestQualR41Round25ComponentChargeFailureRollsBack(t *testing.T) {
	// Existing component seams: no native writer authority, success
	// association or original terminal approval. Exercise only rollback of
	// the real staged profile/decision pair when the component charge fails.
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	base, in := w.admission(false)
	args := base.args
	args.Marshaller, args.Hasher = w.setup.args.Marshaller, w.setup.args.Hasher
	a, err := NewHolderDecisionAdmission(args)
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, w.n.store)))
	require.NoError(t, a.SetAuthority(in)) // existing component certificate premise
	require.NoError(t, a.SetPlane(in))
	require.NoError(t, a.SetFence(in))
	n := newSP222Node(t, w.n.shard, true)
	n.store = w.n.store
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	history := &f1NativeHolderHistoryFixture{first: make(map[string]bool), predecessor: bytes.Clone(n.tipHash), root: bytes.Clone(root)}
	hs := &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}
	resources := &f1NativeHolderResourceFixture{gas: n.class.gas}
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.NoError(t, writer.BindNativeRecordOwners(hs, resources, &f1NativeHolderPolicyUnavailable{}))
	require.NoError(t, a.SetAccount(writer))
	im := n.imp.args
	im.Accounts, im.Marshaller, im.Hasher = n.store, args.Marshaller, args.Hasher
	im.Classes, im.Source, im.HolderPriorChain, im.HolderPriorFlags = writer.FinalityClasses(), hs, chain, flags
	im.RecipientProofTrieDepth = 5
	im.HolderPriorDomain = func() []byte { return a.codec.hasher.Compute("labelled component deployment identity") }
	im.Activation = func(uint32, uint64) error { return nil }
	n.imp, err = NewFinalityImport(im)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req := w.request(1)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, false)
	pk, err := codec.profileKey(req.Holder)
	require.NoError(t, err)
	dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	history.first[string(pk)], history.first[string(dk)] = true, true
	boundary, err := NewRollbackContainment(n.store)
	require.NoError(t, err)
	fail := errors.New("component charge unavailable")
	stage := func(r HolderDecisionRequest, selected *HolderNativeWriter, charge func(uint64) error) error {
		return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return stageNativeHolderProfileDecision(op, a, n.imp, r, charge, selected)
		})
	}
	before, journal := qualSP224State(t, n.store)
	noCharge := func(uint64) error { t.Fatal("precondition failure charged"); return fail }
	require.Error(t, stage(req, writer, noCharge)) // no executing block
	after, at := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	require.Error(t, stage(req, writer, noCharge)) // no header lease
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer func() {
		clock.End(ctx)
		n.imp.EndBlock(false)
		require.NoError(t, n.store.RevertToSnapshot(0))
	}()
	origin, _ := ctx.HeaderIdentity()
	before, journal = qualSP224State(t, n.store)
	other, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.ErrorIs(t, stage(req, other, noCharge), ErrHolderDecisionAdmission)
	wrong := req
	wrong.Class = HolderDecisionClass("unregistered")
	require.ErrorIs(t, stage(wrong, writer, noCharge), ErrHolderDecisionAdmission)
	// Restrictive-only inception is not selected; use the existing
	// component first-profile input for the two charge-fault cases.
	require.ErrorIs(t, stage(req, writer, noCharge), ErrHolderDecisionAdmission)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	for _, failAt := range []int{1, 2} {
		calls := 0
		err = stage(req, writer, func(gas uint64) error {
			require.Equal(t, n.class.gas, gas)
			calls++
			if calls == failAt {
				return fail
			}
			return nil
		})
		require.ErrorIs(t, err, fail)
		require.Equal(t, failAt, calls)
		items, e := n.imp.records.originItems(origin)
		require.NoError(t, e)
		require.Empty(t, items)
		for _, key := range [][]byte{pk, dk} {
			pending, e := n.imp.records.key("pending", key)
			require.NoError(t, e)
			value, e := n.imp.records.read(pending)
			require.NoError(t, e)
			require.Empty(t, value)
		}
		after, at := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, at)
		require.Nil(t, n.imp.charge)
	}
	// A decoded candidate alone is insufficient; no private verified
	// observation or terminal permit is manufactured for this test.
	host := &nativeHolderProfileHost{finalityHost: (*finalityHost)(n.imp), writer: writer, profile: writer.profile, proof: writer.decision}
	candidate, err := n.imp.records.encode(pendingFinalCandidate{key: dk, version: 1, body: req.Body, origin: origin})
	require.NoError(t, err)
	require.ErrorIs(t, host.Admit(candidate), ErrHolderDecisionAdmission)
	// Use the actual component composition to obtain the read-only ordered
	// plan, never a fabricated verified native authority. A different writer,
	// repeat composition, out-of-order candidate and storage error refuse.
	view, err := a.Admit(req)
	require.NoError(t, err)
	wrongHost := &nativeHolderProfileHost{finalityHost: (*finalityHost)(n.imp), writer: other, profile: writer.profile, proof: writer.decision}
	require.ErrorIs(t, wrongHost.VerifyHolderProfileComposition(view, origin, nil, nil, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	require.Empty(t, wrongHost.items)
	require.NoError(t, host.VerifyHolderProfileComposition(view, origin, nil, nil, req.Body, req.Certificate))
	require.Len(t, host.items, 2)
	require.Nil(t, host.verifiedAuthority)
	require.ErrorIs(t, host.VerifyHolderProfileComposition(view, origin, nil, nil, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	require.ErrorIs(t, host.Admit(candidate), ErrHolderDecisionAdmission)
	profileCandidate, err := n.imp.records.encode(host.items[0])
	require.NoError(t, err)
	original := w.n.store.AccountsAdapter
	w.n.store.AccountsAdapter = &closingUnreadableAccounts{AccountsAdapter: original, account: errF2PriorUnavailable}
	err = host.Admit(profileCandidate)
	w.n.store.AccountsAdapter = original
	require.ErrorIs(t, err, errF2PriorUnavailable)
	require.Zero(t, host.next)
	draft, err := host.prepareSuccessAssociation(holderNativeOriginalIdentity{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, draft)
	after, at = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
}

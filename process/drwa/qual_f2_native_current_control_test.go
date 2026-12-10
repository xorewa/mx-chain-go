package drwa

import (
	"errors"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Ordinary availability interruption of the existing detached content-
// addressed storage. All successful reads are delegated byte-for-byte.
type r41SequentialHistoryStorage struct {
	common.StorageManager
	reads, failAt int
}

func (s *r41SequentialHistoryStorage) Get(key []byte) ([]byte, error) {
	s.reads++
	if s.reads == s.failAt {
		return nil, errF2PriorUnavailable
	}
	return s.StorageManager.Get(key)
}

type r41SequentialHistoryTrie struct {
	common.Trie
	fault *r41SequentialHistoryStorage
}

func (t *r41SequentialHistoryTrie) GetStorageManager() common.StorageManager {
	t.fault.StorageManager = t.Trie.GetStorageManager()
	return t.fault
}

type r41SequentialHistoryAccounts struct {
	state.AccountsAdapter
	fault *r41SequentialHistoryStorage
}

func (a *r41SequentialHistoryAccounts) GetTrie(root []byte) (common.Trie, error) {
	tr, err := a.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &r41SequentialHistoryTrie{Trie: tr, fault: a.fault}, nil
}

// Test-scoped NativeInitialOwnShardApplicabilitySource solely reports
// availability failure. It does not select a root or invoke a proof callback.
type r41InitialOwnShardUnavailable struct {
	*r41InitialSelectedStateUnavailable
	calls int
}

func (s *r41InitialOwnShardUnavailable) VerifyNativeInitialOwnShardApplicability(_ *HeaderTimeContext, _ NativeInitialPlaneBinding, _ func([]byte, bool) error) error {
	s.calls++
	return errF2PriorUnavailable
}

// This test-only P12 participant only records the bound consumer request and
// refuses unavailable applied-plane evidence. It never returns a positive
// plane, competent appointment, holder fact or authorization.
type f2UnavailableAppliedPlane struct {
	header  *HeaderTimeContext
	binding HolderAppliedPlaneBinding
	calls   int
}

func (p *f2UnavailableAppliedPlane) IsInterfaceNil() bool { return p == nil }
func (p *f2UnavailableAppliedPlane) VerifyHolderDecisionPlane([]byte, uint64) error {
	return ErrHolderDecisionAdmission
}

var f2PlaneUnavailable = errors.New("native applied plane source unavailable")

func (p *f2UnavailableAppliedPlane) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	p.header, p.binding = header, binding
	p.calls++
	return f2PlaneUnavailable
}

// Test-scoped SP2-58 NativeHolderAppliedPlaneOwner: a labelled synthetic
// read-only premise for the already committed setup fixture. It recognizes
// only the independently expected binding and does not admit any operation.
type r41CoverageAppliedPlane struct {
	expected  HolderAppliedPlaneBinding
	header    *HeaderTimeContext
	afterRead func()
}

func (p *r41CoverageAppliedPlane) IsInterfaceNil() bool { return p == nil }
func (p *r41CoverageAppliedPlane) VerifyHolderDecisionPlane([]byte, uint64) error {
	return ErrHolderDecisionAdmission
}
func (p *r41CoverageAppliedPlane) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	if header != p.header || !reflect.DeepEqual(binding, p.expected) {
		return ErrHolderDecisionAdmission
	}
	if p.afterRead != nil {
		p.afterRead()
	}
	return nil
}

// Ordinary native root service fault only; it never returns a supplied root.
type f2CurrentControlRootFault struct {
	state.AccountsAdapter
	reads, failAt int
}

func (f *f2CurrentControlRootFault) RootHash() ([]byte, error) {
	f.reads++
	if f.failAt != 0 && f.reads == f.failAt {
		return nil, errF2PriorUnavailable
	}
	return f.AccountsAdapter.RootHash()
}

func TestQualF2NativeHolderCurrentControlRetainedSetup(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false)
}

func TestQualF6NativeSupplyCurrentOriginAppliedPlane(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true)
}

func qualF2NativeHolderCurrentControlRetainedSetup(t *testing.T, supplyOrigin bool,
	readOnlyChecks ...func(*HolderDecisionAdmission, *HeaderTimeContext, *currentLocalView, HolderAppliedPlaneBinding)) {
	qualF2NativeHolderCurrentControlRetainedSetupWith(t, supplyOrigin,
		sp238SCEB(t, "preserve-and-close", qualContainmentAddress), nil, readOnlyChecks...)
}

func qualF2NativeHolderCurrentControlRetainedSetupWith(t *testing.T, supplyOrigin bool, ceb *sp238CEB,
	prepare func(*sp238SNode, *SetupShard),
	readOnlyChecks ...func(*HolderDecisionAdmission, *HeaderTimeContext, *currentLocalView, HolderAppliedPlaneBinding)) {
	// The existing labelled ordinary CEB/activation DATA fixture is not
	// enrolled authority. Its setup readiness is produced by the real native
	// setup owner, in the original shard journal, before committing the parent.
	activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	shard := uint32(0)
	if supplyOrigin {
		shard = ceb.body.supplyOriginShard
	}
	node := sp238SShard(t, shard, ceb, activation)
	setup := node.withSetup()
	ready := sp238SReady(t, ceb)
	rootBefore, journalBefore := qualSP224State(t, node.store)
	output, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(node.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", ready))
	require.NoError(t, err)
	require.Equal(t, uint64(777)-sp238SPrices[SetupPhaseCarrierClass].Destination, output.GasRemaining)
	rootReady, journalReady := qualSP224State(t, node.store)
	require.NotEqual(t, rootBefore, rootReady)
	require.Greater(t, journalReady, journalBefore)
	require.NoError(t, setup.VerifySetupReadiness(ceb.body.token, 1))
	if prepare != nil {
		prepare(node, setup)
	}
	root, err := node.store.Commit()
	require.NoError(t, err)

	// Reconstruct the actual setup and F07 owners on the committed store;
	// their current binding is not a cache or identity regenerated on restart.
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
	args := ArgsHolderDecisionAdmission{
		Accounts: node.store, Coordinator: node.coord, RecordBytes: 4096,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
		Dependencies: node.gate, Setup: setup,
	}
	a, err := NewHolderDecisionAdmission(args)
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(source))
	require.ErrorIs(t, a.BindNativeCurrentControl(setup), ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.BindNativeCurrentControl(nil), ErrHolderDecisionAdmission)

	n := newSP222Node(t, node.shard, true)
	n.store = node.store
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	im := n.imp.args
	im.Accounts, im.Marshaller, im.Hasher = node.store, args.Marshaller, args.Hasher
	im.Activation = func(uint32, uint64) error { return nil }
	im.HolderPriorChain, im.HolderPriorFlags, im.Classes = chain, flags, writer.FinalityClasses()
	im.RecipientProofTrieDepth = 5
	// The local deployment metadata refers to a separate ordinary native
	// metachain genesis fixture, not this shard's account root. It provides
	// no actual network accepted genesis/current applicability proof.
	meta := newSP222Node(t, core.MetachainShardId, true)
	metaRoot, err := meta.store.Commit()
	require.NoError(t, err)
	deployment := f2InitialDeploymentFixture(t, im, &block.MetaBlock{RootHash: metaRoot}, []byte("fixture deployment"))
	domain := deployment.Domain()
	im.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	domainSource := append([]byte(nil), domain...)
	domainReads, expireDomainAt := 0, 0
	im.HolderPriorDomain = func() []byte {
		domainReads++
		if expireDomainAt != 0 && domainReads >= expireDomainAt {
			return nil
		}
		return domainSource
	}
	n.imp, err = NewFinalityImport(im)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	other, err := NewSetupShard(setup.args)
	require.NoError(t, err)
	require.ErrorIs(t, a.BindNativeCurrentControl(other), ErrHolderDecisionAdmission)
	require.NoError(t, a.BindNativeCurrentControl(setup))
	require.ErrorIs(t, a.BindNativeCurrentControl(setup), ErrHolderDecisionAdmission)
	require.Nil(t, a.inputs().plane)

	// Separate ordinary owner-construction specimen uses the same real
	// native store, setup and selected-chain service; no operation or
	// positive holder fact. This tests the actual classified F07 installer.
	ownerAdmission, err := NewHolderDecisionAdmission(args)
	require.NoError(t, err)
	ownerWriter, err := NewHolderNativeWriter(ownerAdmission)
	require.NoError(t, err)
	ownerArgs := im
	ownerArgs.Classes = ownerWriter.FinalityClasses()
	owner, err := NewFinalityImport(ownerArgs)
	require.NoError(t, err)
	require.ErrorIs(t, ownerAdmission.BindNativeInitialPlane(owner), ErrHolderDecisionAdmission)
	require.NoError(t, ownerAdmission.BindLocalFinalityAndNativeHolderPolicy(owner, ownerWriter, 0, 0))
	require.NoError(t, ownerAdmission.BindNativeCurrentControl(setup))
	require.ErrorIs(t, ownerAdmission.BindNativeInitialPlane(n.imp), ErrHolderDecisionAdmission)
	require.NoError(t, ownerAdmission.BindNativeInitialPlane(owner))
	require.Same(t, owner, ownerAdmission.inputs().plane.(*nativeInitialHolderPlane).finality)
	require.ErrorIs(t, ownerAdmission.BindNativeInitialPlane(owner), ErrHolderDecisionAdmission)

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
	before, journal := qualSP224State(t, node.store)
	// Same reserved runtime location, but this is the own-shard selected
	// execution root. Absence is local DATA, never meta authority or INIT.
	runtime, err := n.imp.observePriorNativePlaneHead(ctx)
	require.NoError(t, err)
	require.Equal(t, root, runtime.root)
	require.Equal(t, n.tipHash, runtime.predecessor)
	require.Empty(t, runtime.encoded)
	require.Empty(t, runtime.commitment)
	binding, err := a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	require.Equal(t, ceb.body.token, binding.Token)
	require.Equal(t, domain, binding.NetworkDomain)
	require.Equal(t, sp226Hash([]byte("intent")), binding.ActivationIntent)
	require.Equal(t, "Active", binding.ActivationState)
	require.Equal(t, sp226Hash([]byte("readiness")), binding.ActivationCommitment)
	// This is an exact native current DATA recheck only, not a plane or
	// enrolled authority. All independently selected coordinates still match.
	require.NoError(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current))
	require.ErrorIs(t, a.recheckNativeHolderBinding(a.inputs(), nil, binding, current), ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, nil), ErrHolderDecisionAdmission)
	for _, mismatch := range []func(*HolderAppliedPlaneBinding){
		func(b *HolderAppliedPlaneBinding) { b.CEBEpoch++ },
		func(b *HolderAppliedPlaneBinding) { b.CEBHash = sp226Hash([]byte("different ordinary CEB")) },
		func(b *HolderAppliedPlaneBinding) { b.NetworkDomain = sp226Hash([]byte("different ordinary domain")) },
		func(b *HolderAppliedPlaneBinding) {
			b.DependencyHash = sp226Hash([]byte("different ordinary dependencies"))
		},
	} {
		b := binding.clone()
		mismatch(&b)
		require.Error(t, a.recheckNativeHolderBinding(a.inputs(), ctx, b, current))
	}
	activationKey := append([]byte(registrationActivationPrefix), ceb.body.token...)
	// The actual activation parent must be the same in the live state and
	// the original committed execution parent. No new authorization follows.
	for _, changed := range [][]byte{nil, qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("BootstrapDeny")),
		qualRecordFrame(ceb.body.token, sp226Hash([]byte("different intent")), []byte("Active"), sp226Hash([]byte("readiness"))),
		qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("different readiness")))} {
		node.put(activationKey, changed)
		_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
		require.Error(t, err)
		require.Error(t, a.inputs().nativeCurrent.activationUnchanged(binding))
		require.Error(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current))
		require.NoError(t, node.store.RevertToSnapshot(journal))
	}
	require.NoError(t, a.inputs().nativeCurrent.activationUnchanged(binding))
	domainSource = nil
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current), ErrHolderDecisionAdmission)
	domainSource = append([]byte(nil), domain...)
	domainSource[0] ^= 1
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	domainSource = append([]byte(nil), domain...)
	// A retained identity which closes during the read does not authorize
	// the completed binding even though every other native item is intact.
	expireDomainAt = domainReads + 2
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	expireDomainAt = 0

	require.EqualValues(t, 1, binding.CEBEpoch)
	require.Equal(t, node.shard, binding.Shard)
	require.Equal(t, cebHash, binding.CEBHash)
	require.Equal(t, dependencyHash, binding.DependencyHash)
	require.Equal(t, n.tipHash, binding.Predecessor)
	require.Equal(t, root, binding.PredecessorRoot)
	for _, readOnlyCheck := range readOnlyChecks {
		readOnlyCheck(a, ctx, current, binding)
	}

	// SYNTHETIC local setup data does not itself supply applied-plane
	// evidence. On this same retained parent, the data binding is available
	// but the actual plane owner is absent. The consumer returns no binding
	// and neither that read nor the preceding successful data read writes.
	currentRoot, currentJournal := qualSP224State(t, node.store)
	require.Nil(t, a.inputs().plane)
	dataBinding, err := a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	require.Equal(t, binding, dataBinding)
	gotDataRoot, gotDataJournal := qualSP224State(t, node.store)
	require.Equal(t, currentRoot, gotDataRoot)
	require.Equal(t, currentJournal, gotDataJournal)
	noPlane, err := a.verifyNativeHolderPlane(a.inputs(), ctx, ceb.body.token, 1, cebHash, dependencyHash, current)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, HolderAppliedPlaneBinding{}, noPlane)
	gotDataRoot, gotDataJournal = qualSP224State(t, node.store)
	require.Equal(t, currentRoot, gotDataRoot)
	require.Equal(t, currentJournal, gotDataJournal)

	// Exercise the real read-only plane consumer with the labelled SP2-58
	// supplier. The expected values are independently observed from the
	// retained setup above; a changed domain service before recheck refuses.
	availablePlane := &r41CoverageAppliedPlane{expected: binding.clone(), header: ctx}
	planeInputs := a.inputs()
	planeInputs.plane = availablePlane
	verified, err := a.verifyNativeHolderPlane(planeInputs, ctx, ceb.body.token, 1, cebHash, dependencyHash, current)
	require.NoError(t, err)
	require.Equal(t, binding, verified)
	availablePlane.afterRead = func() { domainSource = nil }
	_, err = a.verifyNativeHolderPlane(planeInputs, ctx, ceb.body.token, 1, cebHash, dependencyHash, current)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	domainSource = append([]byte(nil), domain...)
	availablePlane.afterRead = nil
	gotRoot, gotJournal := qualSP224State(t, node.store)
	require.Equal(t, before, gotRoot)
	require.Equal(t, journal, gotJournal)

	// Read the exact genuine retained SupplyState and PositionTrackingState
	// at the selected native parent. This is accounting data, not INITIAL
	// applicability or policy. Compare to the actual initialized shard
	// records and prove the read does not mutate native state.
	accountingView := lifecycleReadView{token: ceb.body.token, cebHash: cebHash, cebEpoch: 1,
		activation: "Active", lifecycle: "SETUP", tokenType: ceb.body.tokenType,
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard,
		closurePlan: ceb.body.closurePlan}
	accountingRoot, accountingJournal := qualSP224State(t, node.store)
	retained, err := readNativeRetainedSetupState(ctx, setup, n.imp.holderPrior, accountingView, binding)
	require.NoError(t, err)
	require.Equal(t, binding.PredecessorRoot, retained.prior.root)
	require.Equal(t, binding.Predecessor, retained.prior.predecessor)
	require.Equal(t, node.value(sp238SOuterKey(supplyStatePrefix, sp238SToken)), retained.supply)
	require.Equal(t, node.value(sp238SOuterKey(positionTrackingPrefix, sp238SToken)), retained.positions)
	if node.shard == ceb.body.supplyOriginShard {
		require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, accountingView, retained))
		// The owner211 first-mint C1/C3/C4/D1 consumer must look to the
		// registered F07 pair, not infer holder facts from real retained
		// readiness and initial supply/position records. No current
		// eligibility/clearance is installed in this data-only fixture.
		require.Error(t, verifyNativeFirstSupplyHolderFactors(a, ctx, accountingView))
		// The actual selected-parent data alone cannot establish C-N3:
		// this installed F07 registry lacks the independent emergency
		// replica class. No plane approval or replacement head is created.
		require.ErrorIs(t, a.verifyNativeTokenSupplyIncreaseClearance(ctx, accountingView, current, binding), ErrEmergencyHead)
	} else {
		require.Empty(t, retained.supply, "native non-origin must not have a SupplyState")
		require.ErrorIs(t, verifyNativeFirstSupplyPredecessor(setup, accountingView, retained), errSupplyAccounting)
		require.ErrorIs(t, verifyNativeFirstSupplyHolderFactors(a, ctx, accountingView), errSupplyAccounting)
	}
	accountingAfter, accountingAfterJournal := qualSP224State(t, node.store)
	require.Equal(t, accountingRoot, accountingAfter)
	require.Equal(t, accountingJournal, accountingAfterJournal)

	// The actual shard INITIAL candidate remains local DATA. No metachain
	// genesis or applicability is invented from this native shard fixture.
	initial, err := n.imp.nativeInitialCandidate(ctx)
	require.NoError(t, err)
	require.Equal(t, node.shard, initial.Shard)
	require.Equal(t, domain, initial.Domain)
	require.Equal(t, root, initial.Root)
	require.Equal(t, n.tipHash, initial.Predecessor)
	require.Empty(t, initial.GenesisHash)
	require.Empty(t, initial.GenesisRoot)
	require.Empty(t, initial.InitialCommitment)
	linked, err := n.imp.bindInitialDeployment(initial)
	require.NoError(t, err)
	require.Equal(t, deployment.GenesisHash(), linked.GenesisHash)
	require.Equal(t, metaRoot, linked.GenesisRoot)
	require.Empty(t, linked.InitialCommitment)
	// The selected-state data reader is not the independent local-shard
	// applicability owner. Both a missing interface and an unavailable
	// original typed supplier refuse; no root is substituted.
	originalSource := n.imp.args.Source
	selectedOnly := &r41InitialSelectedStateUnavailable{
		f2InitialHistoryUnavailable: &f2InitialHistoryUnavailable{FinalityEvidenceSource: originalSource},
	}
	n.imp.args.Source = selectedOnly
	require.ErrorIs(t, n.imp.verifyNativeInitialSelectedState(ctx, linked), ErrFinalityImport)
	require.Zero(t, selectedOnly.reads)
	unavailableOwnShard := &r41InitialOwnShardUnavailable{r41InitialSelectedStateUnavailable: selectedOnly}
	n.imp.args.Source = unavailableOwnShard
	require.ErrorIs(t, n.imp.verifyNativeInitialSelectedState(ctx, linked), errF2PriorUnavailable)
	require.Equal(t, 1, unavailableOwnShard.calls)
	require.Zero(t, selectedOnly.reads)
	n.imp.args.Source = originalSource
	// Entry 276 does not substitute locally authenticated genesis data for
	// the independently unavailable authoritative history.
	profileReader := n.imp.NativeInitialActiveProfileReader(originalSource)
	require.Nil(t, profileReader)
	profile, profileErr := n.imp.readNativeInitialActiveProfile(ctx)
	require.ErrorIs(t, profileErr, ErrFinalityImport)
	require.Zero(t, profile)
	require.ErrorIs(t, n.imp.VerifyNativeShardInitialPlane(ctx, binding), ErrFinalityImport)
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), ErrFinalityImport)
	// Exercise the same concrete native F07 INITIAL-only consumer used by
	// the classified factory, with no independent proof source installed.
	initialOwner := &nativeInitialHolderPlane{finality: n.imp}
	require.ErrorIs(t, initialOwner.VerifyHolderDecisionPlane(binding.Token, binding.CEBEpoch), ErrHolderDecisionAdmission)
	require.ErrorIs(t, initialOwner.VerifyNativeHolderAppliedPlane(ctx, binding), ErrFinalityImport)
	require.ErrorIs(t, (*nativeInitialHolderPlane)(nil).VerifyNativeHolderAppliedPlane(ctx, binding), ErrHolderDecisionAdmission)
	require.ErrorIs(t, (&nativeInitialHolderPlane{}).VerifyNativeHolderAppliedPlane(ctx, binding), ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.BindNativeInitialPlane(nil), ErrHolderDecisionAdmission)
	otherBinding := binding.clone()
	otherBinding.Shard++
	require.ErrorIs(t, n.imp.VerifyNativeShardInitialPlane(ctx, otherBinding), ErrFinalityImport)
	_, err = meta.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	originalDomain := n.imp.args.HolderPriorDomain
	n.imp.args.HolderPriorDomain = nil
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	n.imp.args.HolderPriorDomain = originalDomain
	domainSource = nil
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, n.imp.VerifyNativeShardInitialPlane(ctx, binding), ErrFinalityImport)
	domainSource = append([]byte(nil), domain...)
	// Repoint the actual native execution-chain owner to an independently
	// computed ordinary replacement tip; the old opened block must refuse.
	replaced := n.tip.ShallowClone()
	require.NoError(t, replaced.SetTimeStamp(17))
	replacedHash := n.hash(replaced)
	chain.SetLastExecutionInfo(replaced, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: replacedHash, HeaderNonce: replaced.GetNonce(), HeaderRound: replaced.GetRound(),
		HeaderEpoch: replaced.GetEpoch(), RootHash: root,
	}})
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current), ErrFinalityImport)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	require.NoError(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current))
	require.ErrorIs(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 1, cebHash, dependencyHash, current), ErrHolderDecisionAdmission)
	initialIn := a.inputs()
	initialIn.plane = initialOwner
	require.ErrorIs(t, a.verifyHolderPlane(initialIn, ctx, ceb.body.token, 1, cebHash, dependencyHash, current), ErrFinalityImport)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, nil)
	require.Error(t, err)
	_, err = a.nativeCurrentBinding(a.inputs(), nil, current, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, nil, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)

	// Another evaluated lease is not this original native control source.
	otherClock, otherFlags := qualHeaderTimeOwnerAndFlags(t)
	otherFlags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	otherHeader, err := otherClock.Begin(h)
	require.NoError(t, err)
	_, err = a.nativeCurrentBinding(a.inputs(), otherHeader, current, dependencyHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.recheckNativeHolderBinding(a.inputs(), otherHeader, binding, current), ErrHolderDecisionAdmission)
	otherClock.End(otherHeader)
	_, err = n.imp.holderPrior.retainedCEB(ctx, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	identity, err := setup.codec.frame(ceb.body.token)
	require.NoError(t, err)
	readinessKey := append([]byte(setupInitializedPrefix), identity...)
	_, err = n.imp.holderPrior.retainedCEB(ctx, current, readinessKey, nil, append([]byte(registrationActivationPrefix), ceb.body.token...), activation)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Error(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 2, cebHash, dependencyHash, nil))
	require.ErrorIs(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 2, cebHash, dependencyHash, current), ErrHolderDecisionAdmission)

	// The historical service is genuinely unavailable for the normal current
	// view. Restore it before continuing; no substitute observation is used.
	nativeStore := node.store.AccountsAdapter
	node.store.AccountsAdapter = &f2PriorReadFault{AccountsAdapter: nativeStore, at: "main unavailable"}
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, errF2PriorUnavailable)
	node.store.AccountsAdapter = &f2PriorReadFault{AccountsAdapter: nativeStore, at: "child read unavailable"}
	_, err = n.imp.observePriorNativePlaneHead(ctx)
	require.ErrorIs(t, err, errF2PriorUnavailable)
	beforeUnavailable, journalUnavailable := qualSP224State(t, node.store)
	unavailableBinding, err := a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	// The authenticated traversal preserves the native content-addressed
	// unavailable-node diagnostic, rather than returning the ordinary API's
	// direct sentinel. No alternate root or observation is accepted.
	require.ErrorContains(t, err, "getNodeFromDB error: "+errF2PriorUnavailable.Error()+" for key ")
	require.Empty(t, unavailableBinding)
	afterUnavailable, afterJournalUnavailable := qualSP224State(t, node.store)
	require.Equal(t, beforeUnavailable, afterUnavailable)
	require.Equal(t, journalUnavailable, afterJournalUnavailable)
	node.store.AccountsAdapter = nativeStore

	// The complete actual retained CEB read uses several stored native
	// nodes after opening both tries. Interrupt each ordinary read in turn,
	// including those made while reading selected material, activation and
	// readiness. No history-record data or root is substituted.
	_, readiness, err := setup.item(readinessKey)
	require.NoError(t, err)
	require.NotEmpty(t, readiness)
	faultedHistory := &r41SequentialHistoryStorage{}
	node.store.AccountsAdapter = &r41SequentialHistoryAccounts{AccountsAdapter: nativeStore, fault: faultedHistory}
	retainedObservation, err := n.imp.holderPrior.retainedCEB(ctx, current, readinessKey, readiness, activationKey, activation)
	node.store.AccountsAdapter = nativeStore
	require.NoError(t, err)
	require.Equal(t, root, retainedObservation.root)
	readCount := faultedHistory.reads
	require.Positive(t, readCount)
	require.Less(t, readCount, 512)
	for at := 1; at <= readCount; at++ {
		fault := &r41SequentialHistoryStorage{failAt: at}
		node.store.AccountsAdapter = &r41SequentialHistoryAccounts{AccountsAdapter: nativeStore, fault: fault}
		failed, e := n.imp.holderPrior.retainedCEB(ctx, current, readinessKey, readiness, activationKey, activation)
		node.store.AccountsAdapter = nativeStore
		require.Error(t, e, "native storage read %d", at)
		require.Empty(t, failed)
		require.GreaterOrEqual(t, fault.reads, at)
		unchanged, unchangedJournal := qualSP224State(t, node.store)
		require.Equal(t, beforeUnavailable, unchanged)
		require.Equal(t, journalUnavailable, unchangedJournal)
	}

	// A live setup-readiness service read can also fail: select the final
	// live account-trie read of the unchanged actual owner (the readiness
	// item, after VerifySetupReadiness). No material bytes are substituted.
	fault, restore := sp238Faulted(node.store, errF2PriorUnavailable)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	lastRead := fault.reads
	require.Positive(t, lastRead)
	restore()
	fault, restore = sp238Faulted(node.store, errF2PriorUnavailable)
	fault.failRead = lastRead
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, errF2PriorUnavailable)
	restore()

	// The last actual native root read is also mandatory (post-read current
	// state recheck). No positive predicate if that service is unavailable.
	rootFault := &f2CurrentControlRootFault{AccountsAdapter: nativeStore}
	node.store.AccountsAdapter = rootFault
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	finalRead := rootFault.reads
	require.Positive(t, finalRead)
	rootFault = &f2CurrentControlRootFault{AccountsAdapter: nativeStore, failAt: finalRead}
	node.store.AccountsAdapter = rootFault
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.ErrorIs(t, err, errF2PriorUnavailable)
	node.store.AccountsAdapter = nativeStore

	// A locally missing readiness marker is ordinary unavailable setup.
	node.put(readinessKey, nil)
	missingRoot, missingJournal := qualSP224State(t, node.store)
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.Error(t, err)
	checkRoot, checkJournal := qualSP224State(t, node.store)
	require.Equal(t, missingRoot, checkRoot)
	require.Equal(t, missingJournal, checkJournal)
	require.NoError(t, node.store.RevertToSnapshot(journal))
	_, err = a.nativeCurrentBinding(a.inputs(), ctx, current, dependencyHash)
	require.NoError(t, err)
	// The earlier ordinary component plane cannot qualify the stronger
	// installed native control contract. Its fixture callback is never used.
	component := &sp241SInputs{}
	componentIn := a.inputs()
	componentIn.plane = component
	require.ErrorIs(t, a.verifyHolderPlane(componentIn, ctx, ceb.body.token, 1, cebHash, dependencyHash, current), ErrHolderDecisionAdmission)
	require.Empty(t, component.calls)
	// The actual typed boundary propagates source unavailability and receives
	// precisely the native owner-selected binding, not an external root.
	plane := &f2UnavailableAppliedPlane{}
	require.NoError(t, a.SetPlane(plane))
	require.ErrorIs(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 1, cebHash, dependencyHash, nil), f2PlaneUnavailable)
	require.Equal(t, 1, plane.calls)
	require.Same(t, ctx, plane.header)
	require.Equal(t, binding, plane.binding)
	// The observer gets detached fields, not the reader's retained identity.
	plane.binding.ActivationIntent[0] ^= 1
	plane.binding.NetworkDomain[0] ^= 1
	require.Equal(t, sp226Hash([]byte("intent")), binding.ActivationIntent)
	require.Equal(t, domain, binding.NetworkDomain)
	require.NoError(t, a.inputs().nativeCurrent.activationUnchanged(binding))
	after, afterJournal := qualSP224State(t, node.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// A normally shaped next CEB in the active journal is not the retained
	// CEB. The independent currentization source must qualify it; the P12
	// participant is not called to infer applied status from current bytes.
	next := sp238NewCEB(t, string(ceb.body.token), 2, "preserve-and-close", nil)
	next.install(t, node.gate, -1)
	require.Error(t, a.recheckNativeHolderBinding(a.inputs(), ctx, binding, current))
	nextHash, nextDependencyHash, err := node.gate.VerifyCurrentEpoch(ceb.body.token, 2)
	require.NoError(t, err)
	preRead, preReadJournal := qualSP224State(t, node.store)
	require.ErrorIs(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 2, nextHash, nextDependencyHash, nil), ErrHolderDecisionAdmission)
	require.Equal(t, 1, plane.calls)
	postRead, postReadJournal := qualSP224State(t, node.store)
	require.Equal(t, preRead, postRead)
	require.Equal(t, preReadJournal, postReadJournal)
	require.NoError(t, node.store.RevertToSnapshot(journal))
	require.ErrorIs(t, a.verifyHolderPlane(a.inputs(), ctx, ceb.body.token, 1, cebHash, dependencyHash, nil), f2PlaneUnavailable)
	require.Equal(t, 2, plane.calls)
	after, afterJournal = qualSP224State(t, node.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// The real native supply consumer uses the exact same current and native
	// applied-plane boundary before consulting a separate supply policy.
	// The dependency only reports unavailable; neither the public CEB data
	// nor the digest test label can grant authority.
	unavailable := &f6UnavailableSupplyActionPolicy{}
	supply := &nativeInitialSupplyCurrentPolicy{admission: a, setup: setup, base: unavailable}
	view := lifecycleReadView{token: ceb.body.token, cebHash: cebHash, cebEpoch: 1,
		activation: "Active", lifecycle: "SETUP", tokenType: ceb.body.tokenType,
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard,
		closurePlan: ceb.body.closurePlan}
	_, err = supply.ReadSupplyAction(ctx, view, cebHash)
	require.ErrorIs(t, err, errSupplyAccounting)
	if node.shard == ceb.body.supplyOriginShard {
		require.Equal(t, 3, plane.calls)
		require.Equal(t, binding, plane.binding)
	} else {
		require.Equal(t, 2, plane.calls, "non-origin supply must not reach the native plane")
	}
	require.Zero(t, unavailable.calls)
	if node.shard == ceb.body.supplyOriginShard {
		// Query only the genuine retained registry. A not-yet-current epoch
		// and a different closure plan cannot produce even a partial policy.
		// No writer, credential or applied-plane permission is supplied.
		missing := view
		missing.cebEpoch++
		policy, e := supply.ReadSupplyAction(ctx, missing, cebHash)
		require.ErrorIs(t, e, errSupplyAccounting)
		require.Equal(t, supplyActionPolicy{}, policy)
		different := view
		different.closurePlan = []byte("burn-and-retire")
		policy, e = supply.ReadSupplyAction(ctx, different, cebHash)
		require.ErrorIs(t, e, errSupplyAccounting)
		require.Equal(t, supplyActionPolicy{}, policy)
		require.Equal(t, 3, plane.calls)
		require.Zero(t, unavailable.calls)
	}
	after, afterJournal = qualSP224State(t, node.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

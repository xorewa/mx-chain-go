package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This is a labelled synthetic local-data fixture. The original enrollment,
// dependency and readiness writers and the native selected-parent reader are
// real; neither the test activation replica nor its recorder is an admitted
// canonical SP2-23 transition, appointment or positive-route qualification.
func qualFresh19D01Native(t *testing.T, lateEnrollment bool, physicalFixture ...bool) (*nativeD01CurrentizationSource, *qualClaudeR31D01World, d01CurrentizationRequest) {
	t.Helper()
	return qualFresh19D01NativeForProgramme(t, "synthetic-sp2-03-programme-1", 0, lateEnrollment, physicalFixture...)
}

func qualFresh19D01NativeForProgramme(t *testing.T, programme string, shard uint32, lateEnrollment bool, physicalFixture ...bool) (*nativeD01CurrentizationSource, *qualClaudeR31D01World, d01CurrentizationRequest) {
	t.Helper()
	return qualFresh19D01NativeForProgrammeWithWorkset(t, programme, shard, lateEnrollment, false, physicalFixture...)
}

func qualFresh19D01NativeForProgrammeWithWorkset(t *testing.T, programme string, shard uint32, lateEnrollment, occupiedWorkset bool, physicalFixture ...bool) (*nativeD01CurrentizationSource, *qualClaudeR31D01World, d01CurrentizationRequest) {
	t.Helper()
	return qualFresh19D01NativeWithHistory(t, programme, shard, lateEnrollment, occupiedWorkset, nil, physicalFixture...)
}

func qualFresh19D01NativeWithHistory(t *testing.T, programme string, shard uint32, lateEnrollment, occupiedWorkset bool,
	history *qualR24S03HistoryFixture, physicalFixture ...bool) (*nativeD01CurrentizationSource, *qualClaudeR31D01World, d01CurrentizationRequest) {
	return qualFresh19D01NativeWithHistoryDecoder(t, programme, shard, lateEnrollment, occupiedWorkset, history, false, physicalFixture...)
}

func qualFresh19D01NativeWithHistoryDecoder(t *testing.T, programme string, shard uint32, lateEnrollment, occupiedWorkset bool,
	history *qualR24S03HistoryFixture, hostileDecoder bool, physicalFixture ...bool) (*nativeD01CurrentizationSource, *qualClaudeR31D01World, d01CurrentizationRequest) {
	t.Helper()
	w := qualClaudeR31D01NewWorld(t, programme)
	var decoder *sp226Decoder
	if hostileDecoder {
		// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
		// Use the public one-decoder constructor seam, before any CEB is installed.
		decoder = &sp226Decoder{known: make(map[string][]LocalDependencyReference)}
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
			Accounts: w.store, Marshaller: w.c.marshaller, Hasher: w.c.hasher, RecordBytes: 4096,
		})
		require.NoError(t, err)
		require.NoError(t, gate.SetDecoder(decoder))
		w.gate, w.c = gate, gate.codec
		w.owner, err = newD01EnrollmentAssessmentOwner(w.gate, w.time, w.domain, w.bounds, w.source, w.current)
		require.NoError(t, err)
		w.producer, err = newD01EnrollmentProducer(w.gate, w.boundary, w.time, w.owner, w.domain, w.bounds,
			RegistrationResourceLimits{100, 1 << 20, 100})
		require.NoError(t, err)
	}
	if len(physicalFixture) == 1 && physicalFixture[0] {
		// The retained enrollment must precede the SP2-22 shard parent
		// (epoch 3), including the permanent retained-budget rate epoch.
		w.clock.End(w.ctx)
		clock, flags := qualHeaderTimeOwnerAndFlags(t)
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
		w.clock, w.time = clock, qualClockSource(clock, w.store)
		w.producer.time, w.owner.reader.time = w.time, w.time
		var err error
		w.ctx, err = clock.Begin(&block.MetaBlockV3{Epoch: 3, TimestampMs: 100})
		require.NoError(t, err)
	}
	body, cda, fca := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
	retainEnrollment := func() {
		require.NoError(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, w.producer.retainEnrollment(op, w.ctx, cda, fca, proof, pc, pf)
		}))
	}
	if !lateEnrollment {
		retainEnrollment()
		_, _, err = w.boundary.Commit()
		require.NoError(t, err)
	}
	w.clock.End(w.ctx)

	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.programID = []byte(programme)
		b.authorities = append(b.authorities, holderEnrollmentReference(body.cda), holderEnrollmentReference(body.fca))
		b.holderFactorProfile = []byte("labelled synthetic profile")
		b.eligibilityPolicy = []byte("labelled synthetic eligibility")
		b.financialCrimePolicy = []byte("labelled synthetic crime")
		b.travelRule = []byte("labelled synthetic travel")
		b.tokenType = uint32(core.Fungible)
	})
	for i, ref := range ceb.references {
		switch string(ref.Kind) {
		case cebAuthorityKind + scopedCDA:
			ceb.materials[i] = qualRecordFrame([]byte(authorityBodyHashTag), cda)
		case cebAuthorityKind + scopedFCA:
			ceb.materials[i] = qualRecordFrame([]byte(authorityBodyHashTag), fca)
		}
	}
	if hostileDecoder {
		decoder.known[string(ceb.raw)] = ceb.references
	}
	node := &sp238SNode{t: t, shard: shard, store: w.store, gate: w.gate}
	node.coord, err = sharding.NewMultiShardCoordinator(3, node.shard)
	require.NoError(t, err)
	node.hook, _ = qualT42Hook(t, w.store, node.shard, true)
	node.context, _ = qualT42Install(t, node.hook, node.shard, 1)
	activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("labelled synthetic intent")),
		[]byte("Active"), sp226Hash([]byte("labelled synthetic readiness")))
	if history != nil {
		history.before = qualSP224Root(t, node.store)
	}
	sp238SActivationReplica(t, node.store, node.gate, ceb, activation)
	activationRoot, err := node.store.Commit()
	require.NoError(t, err)
	if history != nil {
		history.activation = bytes.Clone(activationRoot)
	}
	setup := node.withSetup()
	output, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(node.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, setup.VerifySetupReadiness(ceb.body.token, 1))
	var hostileBody []byte
	if hostileDecoder {
		// The host accepts a bounded, hash-bound epoch-2 body with the same
		// installed references. It is deliberately not a CEB of the format.
		hostileBody = []byte("SYNTHETIC malformed epoch-2 CEB")
		decoder.known[string(hostileBody)] = ceb.references
		hash, e := w.gate.installBody(ceb.body.token, 2, hostileBody)
		require.NoError(t, e)
		require.NoError(t, w.gate.installCurrent(ceb.body.token, 2, hash))
	}
	root, err := w.store.Commit()
	require.NoError(t, err)
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(t, err)
	w.producer.boundary = w.boundary

	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	w.clock = clock
	w.time = qualClockSource(clock, w.store)
	w.producer.time = w.time
	w.owner.reader.time = w.time
	setupArgs := setup.args
	if len(physicalFixture) == 1 && physicalFixture[0] {
		// All owners must share the exact codec instances, not merely the
		// same hash algorithm; both existing native binding guards stay.
		setupArgs.Marshaller, setupArgs.Hasher = w.c.marshaller, w.c.hasher
	}
	setup, err = NewSetupShard(setupArgs)
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(w.time))
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: w.store, Coordinator: node.coord, RecordBytes: 4096,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Dependencies: w.gate, Setup: setup,
		AuthorityMaterialLimits: &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10},
	})
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(w.time))
	n := newSP222Node(t, node.shard, true)
	n.store = w.store
	if history != nil {
		history.build(t, n, root)
	}
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	im := n.imp.args
	im.Accounts, im.Marshaller, im.Hasher = w.store, setup.args.Marshaller, setup.args.Hasher
	im.Activation = func(uint32, uint64) error { return nil } // labelled synthetic local test
	im.HolderPriorChain, im.HolderPriorFlags, im.Classes = chain, flags, writer.FinalityClasses()
	// A caller of this test-only helper may exercise the physical D01
	// adapter using the existing SP2-22 fixture tariff, never a product source.
	if len(physicalFixture) == 1 && physicalFixture[0] {
		im.Classes[d01HolderCurrentizationClass] = n.class
		im.Classes[d01HolderEnrollmentClass] = n.class
	}
	if occupiedWorkset {
		// Register the unrelated existing fixture class before constructing
		// the native importer, so its immutable prefix inventory is intact.
		im.Classes["class/"] = &sp222Class{gas: n.class.gas}
	}
	im.RecipientProofTrieDepth = 5
	im.HolderPriorDomain = func() []byte { return bytes.Clone(w.domain) }
	n.imp, err = NewFinalityImport(im)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	require.NoError(t, a.BindNativeCurrentControl(setup))
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	w.ctx, err = clock.Begin(h)
	require.NoError(t, err)
	if lateEnrollment {
		// Live journal state is not a previously committed enrollment.
		retainEnrollment()
		require.Positive(t, w.store.JournalLen())
	}
	t.Cleanup(func() {
		clock.End(w.ctx)
		n.imp.EndBlock(false)
		require.NoError(t, w.store.RevertToSnapshot(0))
	})
	epoch := uint64(1)
	if hostileDecoder {
		epoch = 2
	}
	current, dependencies, err := w.gate.verifiedCurrentEpoch(ceb.body.token, epoch)
	require.NoError(t, err)
	if hostileDecoder {
		require.Equal(t, hostileBody, current.body)
	}
	binding, err := a.nativeCurrentBinding(a.inputs(), w.ctx, current, dependencies)
	require.NoError(t, err)
	require.Equal(t, n.tipHash, binding.Predecessor)
	require.Equal(t, root, binding.PredecessorRoot)
	if hostileDecoder {
		request := d01CurrentizationRequest{Binding: binding, EnrollmentHash: make([]byte, w.c.hasher.Size()),
			Evidence: []byte("SYNTHETIC hostile component evidence")}
		return &nativeD01CurrentizationSource{finality: n.imp, admission: a, reader: w.producer}, w, request
	}
	scope, err := a.currentEnrollmentBinding(binding, current, ceb.body)
	require.NoError(t, err)
	_, statement, err := w.producer.currentStatement(scope)
	require.NoError(t, err)
	_, enrollmentHash, err := w.producer.readEnrollment(scope.scope)
	require.NoError(t, err)
	request := d01CurrentizationRequest{Binding: binding, Scope: scope.scope, EnrollmentHash: enrollmentHash,
		Statement: statement, Evidence: []byte("labelled synthetic opaque SP2-23 interface input")}
	return &nativeD01CurrentizationSource{finality: n.imp, admission: a, reader: w.producer}, w, request
}

func TestQualFresh19D01NativeCurrentizationLocalBinding(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	root, journal := qualSP224State(t, w.store)
	unchanged := func() {
		got, entries := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, entries)
	}
	require.False(t, s.IsInterfaceNil())
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request), "local-data control only")
	unchanged()
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment, "authentic transition unavailable")
	unchanged()

	// The independently unavailable supplier must refuse unchanged.
	refusal := &qualD01CanonicalRefusal{}
	s.canonical = refusal
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	unchanged()
	require.Equal(t, request, refusal.request)
	require.Same(t, w.ctx, refusal.context)
	require.Equal(t, 1, refusal.calls)
	unchanged()

	// The existing test-only interface recorder proves exact forwarding, not
	// accreditation of an actual canonical transition.
	s.canonical = w.current
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	require.Equal(t, request, w.current.request)
	require.Equal(t, 1, w.current.calls)
	unchanged()

	for _, tc := range []struct {
		name string
		edit func(*d01CurrentizationRequest)
	}{
		{"other-shard", func(r *d01CurrentizationRequest) { r.Binding.Shard++ }},
		{"other-epoch", func(r *d01CurrentizationRequest) { r.Binding.CEBEpoch++ }},
		{"other-token", func(r *d01CurrentizationRequest) { r.Binding.Token = []byte("OTHER-abcdef") }},
		{"other-ceb", func(r *d01CurrentizationRequest) { r.Binding.CEBHash = sp226Hash([]byte("other")) }},
		{"other-activation-intent", func(r *d01CurrentizationRequest) { r.Binding.ActivationIntent = sp226Hash([]byte("other")) }},
		{"other-activation-commitment", func(r *d01CurrentizationRequest) { r.Binding.ActivationCommitment = sp226Hash([]byte("other")) }},
		{"other-deployment", func(r *d01CurrentizationRequest) { r.Binding.NetworkDomain = sp226Hash([]byte("other")) }},
		{"other-local-dependency", func(r *d01CurrentizationRequest) { r.Binding.DependencyHash = sp226Hash([]byte("other")) }},
		{"other-activation-state", func(r *d01CurrentizationRequest) { r.Binding.ActivationState = "WindDownDeny" }},
		{"other-parent", func(r *d01CurrentizationRequest) { r.Binding.Predecessor = sp226Hash([]byte("other")) }},
		{"other-root", func(r *d01CurrentizationRequest) { r.Binding.PredecessorRoot = sp226Hash([]byte("other")) }},
		{"other-statement", func(r *d01CurrentizationRequest) { r.Statement = []byte("other") }},
		{"other-scope", func(r *d01CurrentizationRequest) { r.Scope = []byte("other") }},
		{"other-enrollment", func(r *d01CurrentizationRequest) { r.EnrollmentHash = sp226Hash([]byte("other")) }},
		{"absent-evidence", func(r *d01CurrentizationRequest) { r.Evidence = nil }},
		{"over-bound-evidence", func(r *d01CurrentizationRequest) { r.Evidence = make([]byte, w.c.maxBytes+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := request
			tc.edit(&bad)
			require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, bad), errD01Enrollment)
			unchanged()
			require.Equal(t, 1, w.current.calls, "refusal before canonical interface")
			unchanged()
		})
	}
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(nil, request), errD01Enrollment)
	unchanged()
	var absent *nativeD01CurrentizationSource
	require.True(t, absent.IsInterfaceNil())
	require.ErrorIs(t, absent.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	unchanged()
	foreign := *s
	foreign.admission = nil
	require.ErrorIs(t, foreign.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	unchanged()
	// A second native owner may have the same store but is not bound to
	// this finality and time owner. Its constructor is valid; use refuses.
	unattached, err := NewHolderDecisionAdmission(s.admission.args)
	require.NoError(t, err)
	foreign = *s
	foreign.admission = unattached
	require.ErrorIs(t, foreign.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	unchanged()
	require.Equal(t, 1, w.current.calls)
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	require.Equal(t, 2, w.current.calls)
	unchanged()

	// Join to the genuine D01 read-side owner. The boundary remains a
	// labelled test recorder; there is no canonical source in product.
	w.owner.current = s
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, request.Binding, request.Statement, request.Evidence))
	require.Equal(t, 3, w.current.calls)
	unchanged()
	s.canonical = nil
	require.ErrorIs(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, request.Binding, request.Statement, request.Evidence), errD01Enrollment)
	unchanged()
	require.Equal(t, 3, w.current.calls)
	unchanged()
	s.canonical = w.current
	w.current.during = func() { w.clock.End(w.ctx) }
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	unchanged()
	require.Equal(t, 4, w.current.calls, "native context was invalidated after the independent call")
	unchanged()
}

func TestQualX57D01HostileDecoderSecondDecodeRefusesUnchanged(t *testing.T) {
	// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
	s, w, request := qualFresh19D01NativeWithHistoryDecoder(t, "synthetic-sp2-03-programme-1", 0, false, false, nil, true)
	root, journal := qualSP224State(t, w.store)
	s.canonical = w.current

	// The hostile component's decoder and the selected native parent accept
	// the exact hash-bound epoch-2 bytes. The independent CEB decode must still
	// reject them before the currentization recorder can run.
	current, dependencies, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, 2)
	require.NoError(t, err)
	require.Equal(t, request.Binding.CEBHash, current.hash)
	binding, err := s.admission.nativeCurrentBinding(s.admission.inputs(), w.ctx, current, dependencies)
	require.NoError(t, err)
	require.True(t, sameD01NativeBinding(request.Binding, binding))
	require.ErrorIs(t, s.checkRetainedCurrentization(w.ctx, request), errD01Enrollment)
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	require.Zero(t, w.current.calls, "no currentization recorded")
	gotRoot, gotJournal := qualSP224State(t, w.store)
	require.Equal(t, root, gotRoot, "native state unchanged")
	require.Equal(t, journal, gotJournal, "journal unchanged")
}

func TestQualFresh19D01NativeCurrentizationRequiresRetainedEnrollment(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, true)
	s.canonical = w.current
	_, digest, err := w.producer.readEnrollment(request.Scope)
	require.NoError(t, err)
	require.Equal(t, request.EnrollmentHash, digest, "the genuine writer created a live enrollment")
	root, journal := qualSP224State(t, w.store)
	require.Positive(t, journal)
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	got, entries := qualSP224State(t, w.store)
	require.Equal(t, root, got)
	require.Equal(t, journal, entries)
	require.Zero(t, w.current.calls, "the enrollment is not in the committed execution parent")
}

// A labelled read-side fault makes the same activation source unavailable
// during the final retained-parent recheck. The original owner answers the
// earlier reads and no protected state or canonical supply is changed.
func TestQualFresh19D01NativeCurrentizationFinalRecheckRefusal(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	unchanged := func() {
		t.Helper()
		got, entries := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, entries)
	}
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	unchanged()
	prior := s.finality.holderPrior
	original := prior.activation
	calls := 0
	prior.activation = func(epoch uint32, round uint64) error {
		calls++
		if calls == 4 {
			return ErrHolderDecisionAdmission
		}
		return original(epoch, round)
	}
	t.Cleanup(func() { prior.activation = original })
	// REVIEW_RECHECK R-5 (lane I): the final recheck repeats the activation
	// check made at capture in this invocation, so its failure is this
	// node's context changing: node-local (S3), no longer the D01 refusal.
	err := s.VerifyCanonicalD01Currentization(w.ctx, request)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	unchanged()
	require.Equal(t, 4, calls)
	require.Zero(t, w.current.calls, "the final retained-state recheck must precede the external evidence owner")
	prior.activation = original
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	unchanged()
}

// A detached dependency/clock composition is not an appointment. Exercise
// ordinary constructor-created incomplete components with all product guards
// intact, and ensure the independent consumer is never invoked on refusal.
func TestQualFresh19D01NativeCurrentizationRejectsIncompleteComposition(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		got, entries := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, entries)
	}
	refusalUnchanged := func(t *testing.T) {
		t.Helper()
		unchanged(t)
		require.Zero(t, w.current.calls)
	}
	accepted := func(t *testing.T) {
		t.Helper()
		require.Zero(t, w.current.calls)
		require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
		unchanged(t)
		require.Equal(t, 1, w.current.calls, "the intact public method reaches the labelled recorder")
		require.Equal(t, request, w.current.request)
		// Reset only the test recorder for the next independently observed call.
		w.current.calls = 0
	}
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	refusalUnchanged(t)
	accepted(t)

	args := s.admission.args
	detachedGate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
		Accounts: args.Accounts, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: args.RecordBytes,
	})
	require.NoError(t, err)
	require.NotSame(t, args.Dependencies, detachedGate)
	// A detached test view of the already-bound reader: the only difference
	// is its identity. It is not installed anywhere in the native owners.
	*detachedGate = *args.Dependencies
	require.Same(t, args.Dependencies.current, detachedGate.current)
	require.Same(t, args.Dependencies.codec, detachedGate.codec)
	args.Dependencies = detachedGate
	dependencyOwner, err := NewHolderDecisionAdmission(args)
	require.NoError(t, err)
	refusalUnchanged(t)

	clockOwner, err := NewHolderDecisionAdmission(s.admission.args)
	require.NoError(t, err)
	require.NoError(t, clockOwner.SetHeaderTimeSource(qualClockSource(w.clock, w.store)))
	refusalUnchanged(t)

	// Compare read-side identities against the original fully installed admission
	// owner. The constructor-created alternatives donate only the mismatched
	// coordinate; their incomplete admission objects are not used for the call.
	dependencyReader := *s.reader
	dependencyReader.gate = dependencyOwner.args.Dependencies
	require.NotSame(t, s.reader.gate, dependencyReader.gate)
	require.Same(t, s.reader.gate.codec.state.accounts, dependencyReader.gate.codec.state.accounts)
	clockReader := *s.reader
	clockReader.time = clockOwner.inputs().source
	require.NotSame(t, s.reader.time, clockReader.time)
	require.Same(t, w.store, clockReader.time.GetAccountsAdapter())
	// Both test wrappers observe the same evaluated header; only their
	// source identity differs.
	clockContext, err := clockReader.time.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.Same(t, w.ctx, clockContext)
	refusalUnchanged(t)

	noTimeReader := *s.reader
	noTimeReader.time = nil
	noGateReader := *s.reader
	noGateReader.gate = nil
	for _, tc := range []struct {
		name    string
		prepare func(*nativeD01CurrentizationSource)
	}{
		{"missing-finality", func(v *nativeD01CurrentizationSource) { v.finality = nil }},
		{"missing-reader", func(v *nativeD01CurrentizationSource) { v.reader = nil }},
		{"missing-reader-gate", func(v *nativeD01CurrentizationSource) { v.reader = &noGateReader }},
		{"missing-reader-time", func(v *nativeD01CurrentizationSource) { v.reader = &noTimeReader }},
		{"detached-dependency-owner", func(v *nativeD01CurrentizationSource) { v.reader = &dependencyReader }},
		{"detached-clock-owner", func(v *nativeD01CurrentizationSource) { v.reader = &clockReader }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accepted(t)
			incomplete := *s
			boundInputs := s.admission.inputs()
			require.Same(t, s.finality, boundInputs.finality)
			require.Equal(t, s.reader.time, boundInputs.source)
			require.NotNil(t, boundInputs.nativeCurrent)
			tc.prepare(&incomplete)
			require.Same(t, s.admission, incomplete.admission)
			require.Equal(t, boundInputs, incomplete.admission.inputs())
			require.ErrorIs(t, incomplete.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
			refusalUnchanged(t)
			accepted(t)
		})
	}
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	refusalUnchanged(t)
	accepted(t)
}

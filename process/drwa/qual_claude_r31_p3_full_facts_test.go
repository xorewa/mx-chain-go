package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// newClaudeR31P3EmergencyHolderWorld is newClaudeHolderWorldWithOrigin
// (qual_claude_holder_synthetic_test.go) unchanged except that the same
// finality import also registers one emergency head owner built from the
// given labelled synthetic f1 owner arguments. It supplies no production
// owner, interface or authority.
func newClaudeR31P3EmergencyHolderWorld(t *testing.T, shard uint32, writerAuthority bool, origin []byte,
	emergency ArgsEmergencyHeadOwner, lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB, afterReadiness func(*sp241SWorld)) (*claudeHolderWorld, *EmergencyHeadOwner) {
	return newClaudeR31P3EmergencyHolderWorldWithRosters(t, shard, writerAuthority, origin,
		emergency, lifecycle, prepareCEB, afterReadiness, nil)
}

func newClaudeR31P3EmergencyHolderWorldWithRosters(t *testing.T, shard uint32, writerAuthority bool, origin []byte,
	emergency ArgsEmergencyHeadOwner, lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB,
	afterReadiness func(*sp241SWorld), selectedSource *claudeHolderWorld) (*claudeHolderWorld, *EmergencyHeadOwner) {
	t.Helper()
	plan := "preserve-and-close"
	var cda, fca qualSP227Binding
	var rosters []qualSP227Binding
	if selectedSource != nil {
		rosters = []qualSP227Binding{selectedSource.cda, selectedSource.fca}
	} else {
		rosters = qualSP227Rosters(t)
	}
	for _, roster := range rosters {
		if roster.Programme != "synthetic-sp2-03-programme-1" {
			continue
		}
		switch roster.Role {
		case scopedCDA:
			cda = roster
		case scopedFCA:
			fca = roster
		}
	}
	require.Len(t, cda.Members, 5)
	require.Len(t, fca.Members, 5)
	owner := sp226Hash([]byte("labelled synthetic authority set owner"))
	// Metachain activation with this CEB as genesis (sp238SMeta).
	x := qualActivationForPlan(t, plan)
	t.Cleanup(x.f.end)
	// A labelled synthetic supply origin on the execution shard, distinct
	// from the holders (the selected C01 direct row is SAME_ORIGIN_SHARD).
	if origin == nil {
		origin = sp241SHolder(t, shard)
		origin[0] = 0x42
	}
	ceb := claudeHolderCEB(t, plan, origin, cda, fca, owner)
	if prepareCEB != nil {
		ceb = prepareCEB(ceb)
	}
	x.genesis, x.h.genesis = bytes.Clone(ceb.raw), bytes.Clone(ceb.raw)
	sp238SActivate(t, x)
	meta := &sp238SNode{t: t, shard: core.MetachainShardId, store: x.f.store, boundary: x.f.boundary, hook: x.f.hook}
	var err error
	meta.coord, err = sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	meta.gate = sp238Gate(t, meta.store)
	ceb.install(t, meta.gate, -1)
	meta.context, err = meta.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	meta.build()
	// Execution shard with the activation replica (sp241SNewOn).
	sn := sp238SShard(t, shard, ceb, sp238SActivation(meta))
	w := &sp241SWorld{t: t, plan: plan, ceb: ceb, n: sn, holder: sp241SHolder(t, shard)}
	w.setup = sn.withSetup()
	// The shard's setup readiness through the real native setup owner
	// (qual_f2_native_current_control_test.go L147-155).
	output, err := w.setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(sn.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, w.setup.VerifySetupReadiness(ceb.body.token, 1))
	if afterReadiness != nil {
		afterReadiness(w)
	}
	w.commit()
	w.a, w.in = w.admission(true)
	w.lifecycle(1, lifecycle)
	// One evaluated-header source for the setup owner and the admission:
	// the F07 binding requires the same instance (holderNativeCurrentControl.go L167).
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	source := &claudeHolderHeaderSource{HeaderTimeSource: qualClockSource(clock, w.n.store)}
	w.setup, err = NewSetupShard(w.setup.args)
	require.NoError(t, err)
	require.NoError(t, w.setup.SetHeaderTimeSource(source))

	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	second := bytes.Clone(w.holder)
	second[0]++
	require.Equal(t, w.n.shard, w.n.coord.ComputeId(second))
	account, err = w.n.store.LoadAccount(second)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	a, in := w.admission(false)
	admissionArgs := a.args
	admissionArgs.Marshaller, admissionArgs.Hasher = w.setup.args.Marshaller, w.setup.args.Hasher
	// The existing labelled authority-material bounds (qual_f2_holder_current_authority_material_test.go L40).
	admissionArgs.AuthorityMaterialLimits = &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10}
	a, err = NewHolderDecisionAdmission(admissionArgs)
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(source))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	if writerAuthority {
		// The sole actual native writer is the admission's authority.
		require.NoError(t, a.SetAuthority(writer))
	} else {
		require.NoError(t, a.SetAuthority(in))
	}
	plane := &claudeHolderPlane{sp241SInputs: in}
	require.NoError(t, a.SetPlane(plane))
	require.NoError(t, a.SetFence(in))
	n := newSP222Node(t, w.n.shard, true)
	n.store = w.n.store
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = n.store, a.args.Marshaller, a.args.Hasher
	history := &f1NativeHolderHistoryFixture{first: make(map[string]bool), retained: make(map[string]holderCanonicalHead), promotions: make(map[string]pendingFinalCandidate)}
	resources := &f1NativeHolderResourceFixture{gas: n.class.gas}
	domain := a.codec.hasher.Compute("labelled synthetic deployment identity")
	args.HolderPriorDomain = func() []byte { return domain }
	historySource := &claudeHolderSuccessSource{f1NativeHolderHistorySourceFixture: &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}}
	originalResources := &claudeHolderResources{f1NativeHolderResourceFixture: resources, executionGas: 11} // labelled synthetic gas
	policy := &claudeHolderPolicy{writer: claudeHolderAcceptedWriterPolicy()}
	require.NoError(t, writer.BindNativeRecordOwners(historySource, originalResources, policy))
	require.NoError(t, a.SetAccount(writer))
	args.Source = historySource
	args.Classes = writer.FinalityClasses()
	// R31 P3 addition (the qual_r57_coverage_emergency_test.go L120-139
	// pattern): the labelled synthetic f1 emergency owner arguments on this
	// world's own store, coordinator and codec, registered in the same
	// importer as the F07 pair.
	emergency.Accounts, emergency.Coordinator = n.store, a.args.Coordinator
	emergency.Marshaller, emergency.Hasher = args.Marshaller, args.Hasher
	emergency.RecordBytes = holderSyntheticRecordBytes
	emergencyOwner, err := NewEmergencyHeadOwner(emergency)
	require.NoError(t, err)
	args.Classes[EmergencyHeadKeyPrefix] = emergencyOwner
	args.Activation = func(uint32, uint64) error { return nil }
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, emergencyOwner.BindFinalityImport(n.imp))
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	return &claudeHolderWorld{success: historySource, originalResources: originalResources, plane: plane, t: t, w: w, a: a, in: in, n: n, writer: writer, policy: policy, history: history,
		resources: resources, clock: clock, chain: chain, codec: codec, cda: cda, fca: fca, owner: owner, domain: domain, second: second, source: source}, emergencyOwner
}

// claudeR31P3FullFacts is the combined labelled synthetic fixture: the SETUP
// supply origin holds both FINAL F07 decisions (bothFinal), and the same
// finality import holds the f1 token emergency replica. The metachain head is
// produced by the f1 metachain owner; this shard's owner stages the replica
// and the importer's own promotion flow makes it FINAL, as in
// qual_r57_coverage_emergency_test.go L28-40.
type claudeR31P3FullFacts struct {
	c       *claudeHolderWorld
	policy  *f1EmergencyPolicy
	reader  *nativeInitialSupplyActionPolicy
	ctx     *HeaderTimeContext
	view    lifecycleReadView
	origin  []byte
	root    []byte
	journal int
}

func newClaudeR31P3FullFacts(t *testing.T) *claudeR31P3FullFacts {
	return newClaudeR31P3FullFactsWith(t, nil)
}

// newClaudeR31P3FullFactsWith calls beforeF07, if given, in the open block
// after the replica is FINAL and before any F07 decision is staged.
func newClaudeR31P3FullFactsWith(t *testing.T, beforeF07 func(*claudeR31P3FullFacts)) *claudeR31P3FullFacts {
	t.Helper()
	return newClaudeR31P3FullFactsForCEB(t, beforeF07, "OPEN", nil, nil)
}

func newClaudeR31P3FullFactsForCEB(t *testing.T, beforeF07 func(*claudeR31P3FullFacts),
	lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB, afterReadiness func(*sp241SWorld)) *claudeR31P3FullFacts {
	t.Helper()
	return newClaudeR31P3FullFactsConfigured(t, beforeF07, lifecycle, prepareCEB, afterReadiness, false)
}

func newClaudeR31P3FullFactsWithEmergencyDomain(t *testing.T, beforeF07 func(*claudeR31P3FullFacts), sharedDomain bool) *claudeR31P3FullFacts {
	t.Helper()
	return newClaudeR31P3FullFactsConfigured(t, beforeF07, "OPEN", nil, nil, sharedDomain)
}

func newClaudeR31P3FullFactsConfigured(t *testing.T, beforeF07 func(*claudeR31P3FullFacts),
	lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB, afterReadiness func(*sp241SWorld), sharedDomain bool) *claudeR31P3FullFacts {
	return newClaudeR31P3FullFactsConfiguredOnShard(t, beforeF07, lifecycle, prepareCEB, afterReadiness, sharedDomain, 0)
}

// The funded Q01-B original is on shard 0 and its recipient is on shard 1.
// Existing qualification callers retain their shard-0 fixture unchanged.
func newClaudeR31P3FullFactsConfiguredOnShard(t *testing.T, beforeF07 func(*claudeR31P3FullFacts),
	lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB, afterReadiness func(*sp241SWorld), sharedDomain bool,
	shard uint32) *claudeR31P3FullFacts {
	return newClaudeR31P3FullFactsConfiguredOnShardAndCEB(t, beforeF07, lifecycle, prepareCEB, afterReadiness,
		sharedDomain, shard, nil)
}

// A recipient may be on another shard than the CEB's supply origin. It must
// replicate that exact CEB, while its own holder decisions remain local.
func newClaudeR31P3FullFactsConfiguredOnShardAndCEB(t *testing.T, beforeF07 func(*claudeR31P3FullFacts),
	lifecycle string, prepareCEB func(*sp238CEB) *sp238CEB, afterReadiness func(*sp241SWorld), sharedDomain bool,
	shard uint32, selectedSource *claudeHolderWorld) *claudeR31P3FullFacts {
	t.Helper()
	rosters := qualSP227Rosters(t)
	proof := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	meta := f1EmergencyNew(t, core.MetachainShardId, proof, rosters)
	proof.meta = meta.o
	// Labelled synthetic f1 owner arguments (policy, profile, scoped
	// authority); its own store is not used.
	template := f1EmergencyNew(t, shard, proof, rosters)
	origin := sp241SHolder(t, shard)
	if selectedSource != nil {
		origin = bytes.Clone(selectedSource.w.ceb.body.supplyOrigin)
		prepareCEB = func(*sp238CEB) *sp238CEB { return selectedSource.w.ceb }
	}
	c, emergency := newClaudeR31P3EmergencyHolderWorldWithRosters(t, shard, true, bytes.Clone(origin),
		template.o.args, lifecycle, prepareCEB, afterReadiness, selectedSource)
	proof.shards[shard] = emergency
	if sharedDomain {
		// Recipient checks bind the independently final emergency head to
		// the holder deployment domain. Choose it before writing either head.
		meta.o.args.Domain = bytes.Clone(c.domain)
		emergency.args.Domain = bytes.Clone(c.domain)
	}
	for _, p := range []*f1EmergencyPolicy{meta.p, template.p} {
		p.context.CEBHash = bytes.Clone(c.w.ceb.hash)
	}
	token := []byte(sp238SToken)
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}

	mb := meta.n.next(false)
	require.NoError(t, meta.n.begin(mb))
	require.NoError(t, meta.stage(meta.proposal(subject, EmergencyInitialize, 0)))
	meta.finalize(mb)
	candidate, _, err := meta.o.currentCandidate(subject)
	require.NoError(t, err)
	require.NotNil(t, candidate)

	c.header = c.n.next(false)
	ctx := c.open(c.header)
	require.NoError(t, emergency.StageReplica(candidate.head, candidate.operation, candidate.previousVersion,
		candidate.previousID, candidate.head.RestrictionID, func(uint64) error { return nil }))
	b, ctx := c.promote(ctx)
	key, err := emergency.key(subject)
	require.NoError(t, err)
	held, _, err := emergency.heads.final(key)
	require.NoError(t, err)
	require.NotEmpty(t, held, "the replica is FINAL before the F07 blocks")
	if beforeF07 != nil {
		beforeF07(claudeR31P3BindFullFacts(t, c, template.p, origin, ctx))
	}
	c.clock.End(ctx)
	c.n.commit(b)

	views, ctx := c.bothFinal()
	t.Cleanup(func() { c.clock.End(ctx) })
	require.Equal(t, token, views[HolderEligibilityDecision].Token)
	require.Equal(t, c.w.holder, views[HolderEligibilityDecision].Holder)
	if selectedSource != nil && c.w.ceb.body.supplyOriginShard != shard {
		require.Equal(t, selectedSource.w.ceb.hash, c.w.ceb.hash)
		return &claudeR31P3FullFacts{c: c, policy: template.p, ctx: ctx, origin: bytes.Clone(c.w.holder)}
	}
	return claudeR31P3BindFullFacts(t, c, template.p, origin, ctx)
}

// claudeR31P3BindFullFacts binds the SETUP read view, the state and the
// classified facts reader of the world in the open block of ctx.
func claudeR31P3BindFullFacts(t *testing.T, c *claudeHolderWorld, policy *f1EmergencyPolicy, origin []byte,
	ctx *HeaderTimeContext) *claudeR31P3FullFacts {
	t.Helper()
	token := []byte(sp238SToken)
	require.Equal(t, origin, c.w.ceb.body.supplyOrigin)
	self := c.a.args.Coordinator.SelfId()
	require.Equal(t, self, c.w.ceb.body.supplyOriginShard)
	view := lifecycleReadView{token: bytes.Clone(token), cebHash: bytes.Clone(c.w.ceb.hash), cebEpoch: registrationGenesisEpoch,
		activation: "Active", lifecycle: "SETUP", tokenType: c.w.ceb.body.tokenType, supplyOrigin: bytes.Clone(origin),
		supplyOriginShard: self, closurePlan: bytes.Clone(c.w.ceb.body.closurePlan)}
	root, journal := qualSP224State(t, c.n.store)

	ingress, err := NewClassifiedNativeInitialSupplyIngress(c.w.setup, c.a)
	require.NoError(t, err)
	reader, err := ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	return &claudeR31P3FullFacts{c: c, policy: policy, reader: reader, ctx: ctx, view: view, origin: origin, root: root, journal: journal}
}

func (f *claudeR31P3FullFacts) requireFull(t *testing.T) {
	facts, err := f.reader.nativeFacts(f.ctx, f.view)
	require.NoError(t, err)
	require.Equal(t, nativeInitialSupplyIncreaseRequired, facts.positive, "B3, C1, C4, D1 and E1 are all recorded")
	require.Equal(t, supplyFactorB3|supplyFactorC1|supplyFactorC4|supplyFactorD1|supplyFactorE1, facts.positive)
	require.Zero(t, facts.positive&nativeInitialSupplyIncreaseNotApplicable)
	require.True(t, facts.normalPlane)
	require.True(t, facts.tokenIncreaseClear)
	require.Equal(t, "Active", facts.control.ActivationState)
	require.Equal(t, f.c.a.args.Coordinator.SelfId(), facts.control.Shard)
	require.NotNil(t, facts.current)
	require.Equal(t, f.c.w.ceb.hash, facts.current.hash)
	require.NotNil(t, facts.ceb)
	require.Equal(t, f.origin, facts.ceb.supplyOrigin)
}

func (f *claudeR31P3FullFacts) requireUnchanged(t *testing.T) {
	after, afterJournal := qualSP224State(t, f.c.n.store)
	require.Equal(t, f.root, after)
	require.Equal(t, f.journal, afterJournal)
}

// P3-075 (nativeInitialSupplyActionPolicy.go:265). A fully successful facts
// read on the combined fixture: every increase factor is observed, and the
// reader returns exactly the factor set compose requires (L289).
func TestQualClaudeR31P3FactsObserveEveryIncreaseFactor(t *testing.T) {
	f := newClaudeR31P3FullFacts(t)
	f.requireFull(t)

	// Control: the same read with the emergency context unavailable is
	// refused by E1 (nativeSupplyEmergency.go L140-142), so the positive
	// result above depends on the retained replica's verification.
	f.policy.contextErr = ErrEmergencyHead
	refusal, err := f.reader.nativeFacts(f.ctx, f.view)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, nativeInitialSupplyActionFacts{}, refusal)
	f.policy.contextErr = nil
	f.requireFull(t)
	f.requireUnchanged(t)
}

// P3-074 (nativeInitialSupplyActionPolicy.go:272), accepting control for
// TestQualClaudeR31P3FactsKeepEmergencyRefusal. On the combined fixture the
// facts read succeeds; removing only the token emergency class from the same
// finality import leaves B3 and C1/C4/D1 holding and makes the reader
// return ErrEmergencyHead with no facts; restoring it restores the success.
func TestQualClaudeR31P3FactsEmergencyClassIsolatesE1(t *testing.T) {
	f := newClaudeR31P3FullFacts(t)
	c := f.c
	f.requireFull(t)

	classes := c.n.imp.args.Classes
	emergency, registered := classes[EmergencyHeadKeyPrefix]
	require.True(t, registered)
	delete(classes, EmergencyHeadKeyPrefix)
	require.NoError(t, c.a.VerifyLocalHolderEOA(f.origin), "B3")
	before := c.plane.calls
	require.NoError(t, verifyNativeFirstSupplyHolderFactors(c.a, f.ctx, f.view), "C1/C4/D1")
	holderFactorPlaneReads := c.plane.calls - before
	planeCalls := c.plane.calls
	facts, err := f.reader.nativeFacts(f.ctx, f.view)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
	require.Equal(t, planeCalls+1+holderFactorPlaneReads, c.plane.calls, "the reader reached E1 after every earlier factor")

	classes[EmergencyHeadKeyPrefix] = emergency
	f.requireFull(t)
	f.requireUnchanged(t)
}

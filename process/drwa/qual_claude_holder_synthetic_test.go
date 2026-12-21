package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeHolderPolicy is a SYNTHETIC competent current holder policy. It
// stands in for the SP2-26/27/38/72/78 policy owners only inside these
// labelled coverage tests: it records what the native owners hand it and
// returns test-selected answers. It is not an appointment, an enrollment,
// a programme profile or a deployment authority.
type claudeHolderPolicy struct {
	f1NativeHolderPolicyUnavailable
	enrollErr, c01Err, writerErr, evidenceErr error
	writer                                    holderWriterAuthorityPolicy
	enrollments, c01s, writers, evidences     int
	source                                    bool
	sourceErr                                 error
	sources                                   int
	c01During                                 func()
}

func (p *claudeHolderPolicy) IsInterfaceNil() bool { return p == nil }
func (p *claudeHolderPolicy) VerifyCurrentHolderEnrollment(*HeaderTimeContext, holderCurrentEnrollmentBinding) error {
	p.enrollments++
	return p.enrollErr
}
func (p *claudeHolderPolicy) VerifyCurrentC01HolderProfile(*HeaderTimeContext, holderCurrentEnrollmentBinding) error {
	p.c01s++
	if p.c01During != nil {
		p.c01During()
	}
	return p.c01Err
}
func (p *claudeHolderPolicy) WriterAuthorityPolicy(*HeaderTimeContext, HolderDecisionView, HolderAppliedPlaneBinding, []byte, *authorityBody, *authorityBody) (holderWriterAuthorityPolicy, error) {
	p.writers++
	return p.writer, p.writerErr
}
func (p *claudeHolderPolicy) SourceMustRemainEligible(*HeaderTimeContext, []byte, uint64, []byte) (bool, error) {
	p.sources++
	return p.source, p.sourceErr
}
func (p *claudeHolderPolicy) VerifyHolderDecisionEvidence(*HeaderTimeContext, HolderDecisionView, holderDecisionRecord) error {
	p.evidences++
	return p.evidenceErr
}

var (
	_ holderNativePolicyFacts             = (*claudeHolderPolicy)(nil)
	_ holderNativeCurrentEnrollmentPolicy = (*claudeHolderPolicy)(nil)
	_ holderCurrentC01ScopePolicy         = (*claudeHolderPolicy)(nil)
	_ holderNativeWriterAuthorityPolicy   = (*claudeHolderPolicy)(nil)
)

// claudeHolderAcceptedWriterPolicy is the one SYNTHETIC writer profile the
// first experimental selection accepts (holderNativeWriterAuthority.go
// L245-249). Labelled test values, not a selected programme profile.
func claudeHolderAcceptedWriterPolicy() holderWriterAuthorityPolicy {
	return holderWriterAuthorityPolicy{memberRule: scopedSyntheticThresholdOnly,
		limits:         scopedAuthorityLimits{members: 5, proofs: 1, bytes: holderSyntheticRecordBytes, lifetime: 596000},
		eligibilityCap: 596000, clearanceCap: 220000, plane: "NORMAL", gatedDirect: true}
}

// claudeHolderPlane is a SYNTHETIC SP2-58 native applied-plane owner: it
// records the native binding the F07 owner hands it and returns a
// test-selected answer. The general decision plane stays the existing
// labelled sp241S input. Not a plane observation.
type claudeHolderPlane struct {
	*sp241SInputs
	err   error
	calls int
	last  HolderAppliedPlaneBinding
}

func (p *claudeHolderPlane) IsInterfaceNil() bool { return p == nil }
func (p *claudeHolderPlane) VerifyNativeHolderAppliedPlane(_ *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	p.calls++
	p.last = binding.clone()
	return p.err
}

// claudeHolderSuccessSource is a SYNTHETIC NativeHolderSuccessHistorySource
// over the existing labelled F1 history source fixture. Its success reads
// return test-selected data; it is not a retention service.
type claudeHolderSuccessSource struct {
	*f1NativeHolderHistorySourceFixture
	read                NativeHolderSuccessRead
	readErr             error
	associations, proms int
	origin              NativeHolderOriginAuthority
	originErr           error
	byKey               map[string]NativeHolderSuccessRead
	originByKey         map[string]NativeHolderOriginAuthority
	during              func()
	onPromotion         func([]byte)
}

func (s *claudeHolderSuccessSource) IsInterfaceNil() bool { return s == nil }
func (s *claudeHolderSuccessSource) VerifyHolderPromotion(key []byte, version uint64, predecessor, body, origin, evidence []byte) error {
	if s.onPromotion != nil {
		hook := s.onPromotion
		s.onPromotion = nil
		hook(key)
		s.onPromotion = hook
	}
	return s.f1NativeHolderHistorySourceFixture.VerifyHolderPromotion(key, version, predecessor, body, origin, evidence)
}
func (s *claudeHolderSuccessSource) HolderDecisionOriginAuthority(_ *HeaderTimeContext, key []byte, _ NativeHolderCanonicalHead) (NativeHolderOriginAuthority, error) {
	if origin, ok := s.originByKey[string(key)]; ok {
		return origin, s.originErr
	}
	return s.origin, s.originErr
}
func (s *claudeHolderSuccessSource) ReadHolderSuccessAssociation(_ *HeaderTimeContext, key []byte, _ NativeHolderCanonicalHead) (NativeHolderSuccessRead, error) {
	s.associations++
	if s.during != nil {
		s.during()
	}
	if read, ok := s.byKey[string(key)]; ok {
		return read, s.readErr
	}
	return s.read, s.readErr
}
func (s *claudeHolderSuccessSource) ReadHolderSuccessPromotion(key []byte, _ NativeHolderCanonicalHead, _, _ []byte) (NativeHolderSuccessRead, error) {
	s.proms++
	if read, ok := s.byKey[string(key)]; ok {
		return read, s.readErr
	}
	return s.read, s.readErr
}

// claudeHolderResources is a SYNTHETIC original resource owner over the
// labelled F1 unit quote fixture: a fixed labelled execution gas and an
// accepting association reserve. Not a tariff or a measured price.
type claudeHolderResources struct {
	*f1NativeHolderResourceFixture
	executionGas             uint64
	executionErr, reserveErr error
	executions, reserves     int
	// priced, when set, is a labelled SYNTHETIC per-quote price (tests only).
	priced func(holderNativeResourceQuote) uint64
}

func (r *claudeHolderResources) HolderOriginalExecutionGas(_ *HeaderTimeContext, _ HolderDecisionView, q holderNativeResourceQuote) (uint64, error) {
	r.executions++
	if r.priced != nil {
		return r.priced(q), r.executionErr
	}
	return r.executionGas, r.executionErr
}
func (r *claudeHolderResources) VerifyHolderSuccessReserve(*HeaderTimeContext, HolderDecisionView, holderNativeResourceQuote) error {
	r.reserves++
	return r.reserveErr
}

var (
	_ NativeHolderSuccessHistorySource  = (*claudeHolderSuccessSource)(nil)
	_ holderNativeOriginalResourceOwner = (*claudeHolderResources)(nil)
)

type claudeHolderWorld struct {
	bound             bool
	success           *claudeHolderSuccessSource
	originalResources *claudeHolderResources
	plane             *claudeHolderPlane
	t                 *testing.T
	w                 *sp241SWorld
	a                 *HolderDecisionAdmission
	in                *sp241SInputs
	n                 *sp222Node
	writer            *HolderNativeWriter
	policy            *claudeHolderPolicy
	history           *f1NativeHolderHistoryFixture
	resources         *f1NativeHolderResourceFixture
	clock             *qualUnboundHeaderTime
	chain             data.ChainHandler
	codec             *holderRecordCodec
	cda, fca          qualSP227Binding
	owner             []byte
	domain            []byte
	second            []byte
	header            data.HeaderHandler
	flags             []byte
	source            *claudeHolderHeaderSource
}

// claudeHolderCEB is the SYNTHETIC current CEB of these tests: the labelled
// SP2-27 synthetic CDA/FCA rosters of one synthetic programme as holder
// authorities, and the owner216 C01 policy fields. No enrollment record,
// appointment or accepted programme is implied.
func claudeHolderCEB(t *testing.T, plan string, origin []byte, cda, fca qualSP227Binding, owner []byte) *sp238CEB {
	t.Helper()
	coord, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	records := sp238CEBCodec(t)
	bodies, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	raws := map[string][]byte{scopedCDA: qualD01AuthorityBody(cda, owner), scopedFCA: qualD01AuthorityBody(fca, owner)}
	refs := make([]cebAuthority, 0, 2)
	for _, role := range []string{scopedCDA, scopedFCA} {
		body, e := bodies.decode(raws[role])
		require.NoError(t, e)
		refs = append(refs, holderEnrollmentReference(body))
	}
	c01, err := encodeC01PolicyFields(records)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(origin), coord.ComputeId(origin)
		b.programID = []byte(cda.Programme)
		b.authorities = append(b.authorities, refs...)
		b.transferMode, b.capabilityMatrix, b.eligibilityPolicy = c01.transferMode, c01.capabilityMatrix, c01.eligibilityPolicy
		b.holderFactorProfile = []byte("labelled synthetic holder profile data")
		b.financialCrimePolicy = []byte("labelled synthetic financial crime data")
		b.travelRule = []byte("labelled synthetic travel rule data")
	})
	for j, ref := range ceb.references {
		for role, raw := range raws {
			if string(ref.Kind) == cebAuthorityKind+role {
				ceb.materials[j] = qualRecordFrame([]byte(authorityBodyHashTag), raw)
			}
		}
	}
	return ceb
}

// newClaudeHolderWorld builds the F1 native class world of
// qual_f1_holder_native_class_proof_test.go over the synthetic CEB above,
// with the synthetic policy owner bound as the class policy.
func newClaudeHolderWorld(t *testing.T, shard uint32, writerAuthority bool) *claudeHolderWorld {
	t.Helper()
	return newClaudeHolderWorldWithOrigin(t, shard, writerAuthority, nil)
}

// newClaudeHolderWorldWithOrigin selects the CEB supply origin; nil selects
// the labelled synthetic same-shard origin.
func newClaudeHolderWorldWithOrigin(t *testing.T, shard uint32, writerAuthority bool, origin []byte, selectedD01 ...bool) *claudeHolderWorld {
	t.Helper()
	plan := "preserve-and-close"
	var cda, fca qualSP227Binding
	for _, roster := range qualSP227Rosters(t) {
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
	selected := len(selectedD01) == 1 && selectedD01[0]
	if selected {
		ceb = qualR24SelectedD01CEB(t, origin)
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
	w.commit()
	w.a, w.in = w.admission(true)
	w.lifecycle(1, "OPEN")
	// One evaluated-header source for the setup owner and the admission:
	// the F07 binding requires the same instance (holderNativeCurrentControl.go L167).
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	if geometry := s11GeometryFor(t); geometry != nil && geometry.balanced {
		flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	}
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
	if selected {
		boundary, e := NewRollbackContainment(n.store)
		require.NoError(t, e)
		bounds := authorityBodyBounds{4096, 2048, 64, 10}
		// Labelled empty assessment input, and deliberately no canonical
		// transition source. This installs neither a product source nor
		// a positive holder policy.
		assessment, e := newD01EnrollmentAssessmentOwner(a.args.Dependencies, source, domain, bounds,
			&qualD01AssessmentMaterial{err: errD01Enrollment}, nil)
		require.NoError(t, e)
		producer, e := newD01EnrollmentProducer(a.args.Dependencies, boundary, source, assessment, domain, bounds,
			RegistrationResourceLimits{100, 1 << 20, 100})
		require.NoError(t, e)
		require.NoError(t, writer.BindSelectedSyntheticNativeRecordOwners(historySource, producer))
	} else {
		require.NoError(t, writer.BindNativeRecordOwners(historySource, originalResources, policy))
	}
	require.NoError(t, a.SetAccount(writer))
	args.Source = historySource
	args.Classes = writer.FinalityClasses()
	args.Activation = func(uint32, uint64) error { return nil }
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	return &claudeHolderWorld{success: historySource, originalResources: originalResources, plane: plane, t: t, w: w, a: a, in: in, n: n, writer: writer, policy: policy, history: history,
		resources: resources, clock: clock, chain: chain, codec: codec, cda: cda, fca: fca, owner: owner, domain: domain, second: second, source: source}
}

// claudeHolderHeaderSource is the shared evaluated-header source of the
// synthetic world. When nilAt is armed, its nilAt-th evaluated context read
// answers no context and no error (a SYNTHETIC unavailable answer).
type claudeHolderHeaderSource struct {
	HeaderTimeSource
	nilAt, calls int
}

func (s *claudeHolderHeaderSource) IsInterfaceNil() bool { return s == nil }
func (s *claudeHolderHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	if s.nilAt > 0 {
		s.calls++
		if s.calls == s.nilAt {
			return nil, nil
		}
	}
	return s.HeaderTimeSource.EvaluatedHeaderTimeContext()
}

// open begins the next native block over the selected execution parent.
func (c *claudeHolderWorld) open(h data.HeaderHandler) *HeaderTimeContext {
	t := c.t
	t.Helper()
	require.NoError(t, c.begin(h))
	ctx, e := c.clock.Begin(h)
	require.NoError(t, e)
	return ctx
}

// selectParent records the node tip with root as the last executed block.
func (c *claudeHolderWorld) selectParent(root []byte) {
	c.chain.(interface {
		SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
	}).SetLastExecutionInfo(c.n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: c.n.tipHash, HeaderNonce: c.n.tip.GetNonce(), HeaderRound: c.n.tip.GetRound(), HeaderEpoch: c.n.tip.GetEpoch(), RootHash: bytes.Clone(root),
	}})
}

// begin selects the execution parent and runs the native import of h.
func (c *claudeHolderWorld) begin(h data.HeaderHandler) error {
	t := c.t
	t.Helper()
	root, e := c.n.store.RootHash()
	require.NoError(t, e)
	require.Zero(t, c.n.store.JournalLen())
	c.history.predecessor, c.history.root = bytes.Clone(c.n.tipHash), bytes.Clone(root)
	c.selectParent(root)
	require.NoError(t, h.SetTimeStamp(20))
	return c.n.begin(h)
}

func (c *claudeHolderWorld) stage(class HolderDecisionClass, holder, body, certificate []byte, charge func(uint64) error) error {
	return c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return c.writer.StageOwnedNativeDecision(op, class, holder, body, certificate, charge)
	})
}

// claudeHolderDecisionBody is f2ProfileDecisionBody with the authority set
// version of the synthetic roster body (qualD01AuthorityBody: version 0)
// and a labelled synthetic validity window [from, until].
func claudeHolderDecisionBody(t *testing.T, codec *holderRecordCodec, r HolderDecisionRequest, authority, from, until uint64) []byte {
	return claudeHolderDecisionBodyFlags(t, codec, r, authority, from, until, nil)
}

// claudeHolderDecisionBodyFlags selects the five labelled synthetic
// eligibility flag bytes (default 1,1,1,0,0).
func claudeHolderDecisionBodyFlags(t *testing.T, codec *holderRecordCodec, r HolderDecisionRequest, authority, from, until uint64, flags []byte) []byte {
	t.Helper()
	u := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	fields := [][]byte{r.Token, r.Holder, u(r.CEBEpoch), u(r.Version), u(0)}
	if flags == nil {
		flags = []byte{1, 1, 1, 0, 0}
	}
	if r.Class == HolderEligibilityDecision {
		fields = append(fields, flags[0:1], flags[1:2], flags[2:3], flags[3:4], flags[4:5], u(from), u(until))
	} else {
		fields = append(fields, []byte{1}, u(until))
	}
	fields = append(fields, bytes.Repeat([]byte{1}, 32), u(authority))
	body, err := codec.frame(fields...)
	require.NoError(t, err)
	return body
}

// prepare opens the next native block, records the labelled first-record
// inventory premise for the request's two keys and binds the actual F07
// native current control once.
func (c *claudeHolderWorld) prepare(class HolderDecisionClass, holder []byte) (HolderDecisionRequest, HolderDecisionView, *HeaderTimeContext) {
	t := c.t
	t.Helper()
	req := c.w.request(1)
	req.Class, req.Holder = class, bytes.Clone(holder)
	req.Body = claudeHolderDecisionBodyFlags(t, c.codec, req, 0, 0, 8000, c.flags)
	dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	pk, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.history.first[string(pk)], c.history.first[string(dk)] = true, true
	c.header = c.n.next(false)
	ctx := c.open(c.header)
	req, view := c.request(req, ctx)
	return req, view, ctx
}

// request binds the F07 native current control once and signs req's first
// version in the already opened block of ctx.
func (c *claudeHolderWorld) request(req HolderDecisionRequest, ctx *HeaderTimeContext) (HolderDecisionRequest, HolderDecisionView) {
	t := c.t
	t.Helper()
	dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	c.history.first[string(dk)] = true
	if !c.bound {
		require.NoError(t, c.a.BindNativeCurrentControl(c.w.setup))
		c.bound = true
	}
	view := HolderDecisionView{Class: req.Class, Token: req.Token, Holder: req.Holder, Key: dk,
		CEBEpoch: req.CEBEpoch, Version: req.Version, CEBHash: c.w.ceb.hash, DependencyHash: c.w.ceb.commitment(t)}
	req.Certificate = c.certificate(view, req.Body, 0, ctx)
	return req, view
}

// certificate signs the writer request of view/body with the synthetic
// SP2-27 roster keys of the class role, through the production request,
// set and certificate-body encoders. Labelled synthetic signatures only.
func (c *claudeHolderWorld) certificate(view HolderDecisionView, body []byte, prior uint64, header *HeaderTimeContext) []byte {
	t := c.t
	t.Helper()
	a := c.a
	current, err := a.args.Dependencies.current.resolve(view.Token, view.CEBEpoch, c.w.ceb.hash)
	require.NoError(t, err)
	ceb, err := decodeCEB(a.codec, current.body)
	require.NoError(t, err)
	selected, err := a.currentHolderAuthorityMaterial(current, ceb, view.Class)
	require.NoError(t, err)
	scope, err := a.codec.frame(c.domain, selected.owner, selected.programme)
	require.NoError(t, err)
	request, err := c.codec.writerRequest(view, body, prior, c.domain, scope, selected.owner, a.args.Coordinator.SelfId())
	require.NoError(t, err)
	set := activationSet(selected)
	at, err := header.Milliseconds()
	require.NoError(t, err)
	proof := scopedAuthorityProof{requirement: scopedAuthorityRequirement{request.purpose, "writer", scopedCurrent},
		id: bytes.Clone(set.id), hash: bytes.Clone(set.hash), version: set.version, notBefore: 0, until: at + 1000}
	raw, err := scopedAuthorityCertificate(a.codec, request, proof, set)
	require.NoError(t, err)
	digest := a.codec.hasher.Compute(string(raw))
	roster := c.cda
	if view.Class == HolderFinancialCrimeDecision {
		roster = c.fca
	}
	indices := make([][]byte, 0, roster.Threshold)
	signatures := make([][]byte, 0, roster.Threshold)
	for i := uint64(0); i < roster.Threshold; i++ {
		signature, e := (&singlesig.Ed25519Signer{}).Sign(roster.Private[i], digest)
		require.NoError(t, e)
		indices, signatures = append(indices, binary.BigEndian.AppendUint64(nil, i)), append(signatures, signature)
	}
	u := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	proofRaw := qualRecordFrame(proof.id, proof.hash, u(proof.version), u(uint64(proof.notBefore)), u(uint64(proof.until)),
		qualRecordFrame(indices...), qualRecordFrame(signatures...))
	return qualRecordFrame(proofRaw)
}

// claudeHolderOriginal is a SYNTHETIC native original success owner
// (holderNativeOriginalSuccessOwner): it returns a test-selected original
// identity and terminal answer. Not an authenticated original transaction.
type claudeHolderOriginal struct {
	identity                 holderNativeOriginalIdentity
	originalErr, terminalErr error
	originals, terminals     int
}

func (o *claudeHolderOriginal) IsInterfaceNil() bool { return o == nil }
func (o *claudeHolderOriginal) verifyHolderOriginal(*rollbackOperation, *HolderNativeWriter, HolderDecisionRequest) (holderNativeOriginalIdentity, error) {
	o.originals++
	return holderNativeOriginalIdentity{hash: bytes.Clone(o.identity.hash), sourceShard: o.identity.sourceShard, destinationShard: o.identity.destinationShard}, o.originalErr
}
func (o *claudeHolderOriginal) verifyHolderOriginalTerminal(*rollbackOperation, *HolderNativeWriter, holderNativeOriginalIdentity) error {
	o.terminals++
	return o.terminalErr
}

// stageAndComplete runs the writer's actual native staging and the original
// terminal continuation (completeHolderSuccess) in one native operation.
func (c *claudeHolderWorld) stageAndComplete(req HolderDecisionRequest, original *claudeHolderOriginal, charge func(uint64) error) (*holderNativeSuccessDraft, error) {
	var draft *holderNativeSuccessDraft
	err := c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op.holderSuccessOriginal = original
		out, e := c.writer.StageOwnedNativeDecision(op, req.Class, req.Holder, req.Body, req.Certificate, charge)
		if e != nil {
			return nil, e
		}
		draft = op.holderSuccessDraft
		if e = op.completeHolderSuccess(c.writer); e != nil {
			return nil, e
		}
		return out, nil
	})
	return draft, err
}

func claudeHolderSyntheticOriginal(c *claudeHolderWorld) *claudeHolderOriginal {
	return &claudeHolderOriginal{identity: holderNativeOriginalIdentity{hash: sp226Hash([]byte("labelled synthetic original")),
		sourceShard: c.a.args.Coordinator.SelfId(), destinationShard: c.a.args.Coordinator.SelfId()}}
}

// A synthetic competent policy, synthetic SP2-27 roster signatures and the
// synthetic success/resource owners let the sole native holder writer
// verify authority, stage the profile and decision items, prepare the
// success association and complete it at the original terminal. Every
// other participant is the actual native owner over the labelled world.
func TestQualClaudeHolderSyntheticWriterStagesAndCompletes(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			req, view, ctx := c.prepare(class, c.w.holder)
			defer c.clock.End(ctx)
			require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
			var observed nativeHolderVerifiedAuthority
			require.NoError(t, c.writer.verifyHolderDecisionAuthority(view, req.Body, req.Certificate, &observed, nil, nil))
			origin, _ := ctx.HeaderIdentity()
			role := scopedCDA
			if class == HolderFinancialCrimeDecision {
				role = scopedFCA
			}
			require.Equal(t, origin, observed.origin)
			require.Equal(t, view.Key, observed.key)
			require.EqualValues(t, 1, observed.version)
			require.Empty(t, observed.predecessor)
			require.Equal(t, c.a.codec.hasher.Compute(string(req.Certificate)), observed.certificateHash)
			require.Equal(t, []byte(role), observed.authority.Purpose)
			require.Equal(t, c.w.ceb.hash, observed.authority.CEBHash)
			require.True(t, observed.matches(c.codec, view, origin, req.Body, req.Certificate))
			require.False(t, observed.matches(c.codec, view, origin, req.Body, append(bytes.Clone(req.Certificate), 0)))

			journal := c.n.store.JournalLen()
			original := claudeHolderSyntheticOriginal(c)
			var charged []uint64
			draft, err := c.stageAndComplete(req, original, func(gas uint64) error { charged = append(charged, gas); return nil })
			require.NoError(t, err)
			require.NotNil(t, draft)
			require.Equal(t, 1, original.originals)
			require.Equal(t, 1, original.terminals)
			require.Len(t, charged, 1, "the original's single precharge")
			require.Equal(t, 1, c.originalResources.executions)
			require.Equal(t, 1, c.originalResources.reserves)
			require.Greater(t, c.n.store.JournalLen(), journal)
			pk, err := c.codec.profileKey(req.Holder)
			require.NoError(t, err)
			for _, key := range [][]byte{pk, view.Key} {
				pending, e := c.n.imp.records.key("pending", key)
				require.NoError(t, e)
				raw, e := c.n.imp.records.read(pending)
				require.NoError(t, e)
				require.NotEmpty(t, raw)
			}
			require.Len(t, draft.items, 2, "first profile and decision")
			stored, err := c.n.imp.records.read(draft.key)
			require.NoError(t, err)
			require.Equal(t, draft.value, stored)
			// The same original cannot complete twice.
			err = c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				op.holderSuccessOriginal, op.holderSuccessDraft = original, draft
				draft.originalOwner = original
				return nil, op.completeHolderSuccess(c.writer)
			})
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		})
	}
}

// Each synthetic case changes exactly one premise of the otherwise accepted
// writer authority above; the actual writer refuses and writes nothing.
func TestQualClaudeHolderSyntheticWriterAuthorityRefusals(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
	class := c.writer.decision.owner().(*holderNativeClassOwner)
	refuse := func(name string, call func() error, want ...error) {
		t.Helper()
		root, journal := qualSP224State(t, c.n.store)
		root = bytes.Clone(root)
		err := call()
		require.Error(t, err, name)
		for _, expected := range want {
			require.ErrorIs(t, err, expected, name)
		}
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after, name)
		require.Equal(t, journal, at, name)
	}
	verify := func(v HolderDecisionView, body, certificate []byte) func() error {
		return func() error { return c.writer.VerifyHolderDecisionAuthority(v, body, certificate) }
	}
	refuse("nil writer", func() error {
		return (*HolderNativeWriter)(nil).VerifyHolderDecisionAuthority(view, req.Body, req.Certificate)
	})
	unbound, err := NewHolderNativeWriter(c.a)
	require.NoError(t, err)
	refuse("writer without bound class owners", func() error { return unbound.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate) })
	saved := class.policy
	class.policy = &f1NativeHolderPolicyUnavailable{}
	refuse("class policy without writer authority capability", verify(view, req.Body, req.Certificate))
	class.policy = saved

	other := view.clone()
	other.Key = append(bytes.Clone(view.Key), 0)
	refuse("key of another record", verify(other, req.Body, req.Certificate))
	other = view.clone()
	other.Predecessor = bytes.Repeat([]byte{3}, 32)
	refuse("first version with a predecessor", verify(other, req.Body, req.Certificate))
	// Revision 3 (R1 admission): the retained-history inventory is no
	// longer the first-record premise of a native decision key; committed
	// absence of any FINAL or pending head is (firstPrior).
	first := c.history.first[string(view.Key)]
	c.history.first[string(view.Key)] = false
	require.NoError(t, verify(view, req.Body, req.Certificate)(), "first-record history is not consulted")
	c.history.first[string(view.Key)] = first
	other = view.clone()
	other.Version, other.Predecessor = 2, bytes.Repeat([]byte{3}, 32)
	successor := req
	successor.Version = 2
	refuse("successor without a canonical predecessor", verify(other, claudeHolderDecisionBody(t, c.codec, successor, 0, 0, 8000), req.Certificate))
	other = view.clone()
	other.CEBHash = sp226Hash([]byte("another CEB"))
	refuse("another CEB", verify(other, req.Body, req.Certificate))
	other = view.clone()
	other.DependencyHash = sp226Hash([]byte("another dependency commitment"))
	refuse("another dependency commitment", verify(other, req.Body, req.Certificate))

	// The private Admit continuation's already-checked plane premise.
	plane := c.plane.last.clone()
	refuse("checked plane of another header", func() error {
		return c.writer.verifyHolderDecisionAuthority(view, req.Body, req.Certificate, nil, &HeaderTimeContext{}, &plane)
	})
	stale := plane.clone()
	stale.PredecessorRoot = sp226Hash([]byte("another execution parent root"))
	refuse("checked plane no longer the native binding", func() error {
		return c.writer.verifyHolderDecisionAuthority(view, req.Body, req.Certificate, nil, ctx, &stale)
	})
	require.NoError(t, c.writer.verifyHolderDecisionAuthority(view, req.Body, req.Certificate, nil, ctx, &plane))

	unavailable := errors.New("synthetic participant unavailable")
	for _, participant := range []struct {
		name string
		set  func(error)
	}{
		{"native applied plane", func(e error) { c.plane.err = e }},
		{"current enrollment", func(e error) { c.policy.enrollErr = e }},
		{"selected C01 profile", func(e error) { c.policy.c01Err = e }},
		{"writer authority policy", func(e error) { c.policy.writerErr = e }},
		{"decision evidence", func(e error) { c.policy.evidenceErr = e }},
	} {
		participant.set(unavailable)
		if participant.name == "current enrollment" || participant.name == "writer authority policy" {
			refuse(participant.name, verify(view, req.Body, req.Certificate), unavailable)
		} else {
			refuse(participant.name, verify(view, req.Body, req.Certificate))
		}
		participant.set(nil)
	}
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))

	// The first experimental selection accepts exactly one writer profile.
	for name, change := range map[string]func(*holderWriterAuthorityPolicy){
		"fail-safe plane":           func(p *holderWriterAuthorityPolicy) { p.plane = "FAIL_SAFE" },
		"another member rule":       func(p *holderWriterAuthorityPolicy) { p.memberRule = 0 },
		"no gated-direct selection": func(p *holderWriterAuthorityPolicy) { p.gatedDirect = false },
		"reconciliation enabled":    func(p *holderWriterAuthorityPolicy) { p.reconciliationEnabled = true },
		"fewer members":             func(p *holderWriterAuthorityPolicy) { p.limits.members = 4 },
		"two proofs":                func(p *holderWriterAuthorityPolicy) { p.limits.proofs = 2 },
		"no byte bound":             func(p *holderWriterAuthorityPolicy) { p.limits.bytes = 0 },
		"byte bound above record":   func(p *holderWriterAuthorityPolicy) { p.limits.bytes = holderSyntheticRecordBytes + 1 },
		"another lifetime":          func(p *holderWriterAuthorityPolicy) { p.limits.lifetime = 1 },
		"another eligibility cap":   func(p *holderWriterAuthorityPolicy) { p.eligibilityCap = 1 },
		"another clearance cap":     func(p *holderWriterAuthorityPolicy) { p.clearanceCap = 1 },
	} {
		profile := claudeHolderAcceptedWriterPolicy()
		change(&profile)
		c.policy.writer = profile
		refuse(name, verify(view, req.Body, req.Certificate))
	}
	c.policy.writer = claudeHolderAcceptedWriterPolicy()

	refuse("decision of another authority set version", verify(view, claudeHolderDecisionBody(t, c.codec, req, 1, 0, 8000), req.Certificate), ErrHolderDecisionAdmission)
	refuse("decision outside its validity window", verify(view, claudeHolderDecisionBody(t, c.codec, req, 0, 9000, 10000), req.Certificate))
	refuse("no certificate", verify(view, req.Body, nil))
	refuse("two certificates", verify(view, req.Body, qualRecordFrame(req.Certificate, req.Certificate)))
	refuse("certificate that is not a proof", verify(view, req.Body, qualRecordFrame([]byte("not a proof"))))
	fields, err := c.a.codec.unframe(req.Certificate, 1)
	require.NoError(t, err)
	proof, err := c.a.codec.unframe(fields[0], 7)
	require.NoError(t, err)
	signatures, err := registrationBoundedFields(c.a.codec, proof[6], 1, 5, c.a.codec.maxBytes)
	require.NoError(t, err)
	require.Len(t, signatures, int(c.cda.Threshold))
	// The unaltered re-encoding is still accepted; only the altered
	// signature below is refused.
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, qualRecordFrame(qualRecordFrame(proof...))))
	signatures[0] = bytes.Clone(signatures[0])
	signatures[0][0] ^= 1
	proof[6] = qualRecordFrame(signatures...)
	refuse("altered member signature", verify(view, req.Body, qualRecordFrame(qualRecordFrame(proof...))))
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
	otherHolder := req
	otherHolder.Holder = c.second
	refuse("decision body of another holder", verify(view, claudeHolderDecisionBody(t, c.codec, otherHolder, 0, 0, 8000), req.Certificate))
	source := c.a.source
	c.a.source = nil // synthetic: the evaluated-header source withdrawn
	refuse("no evaluated-header source", verify(view, req.Body, req.Certificate))
	c.a.source = source

	// Every serializer call of the accepted verification may be
	// unavailable; each such point refuses and none writes.
	regular := c.a.codec.marshaller
	counter := &f2CovMarshalFault{Marshalizer: regular, err: errF2PriorUnavailable}
	c.a.codec.marshaller = counter
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
	c.a.codec.marshaller = regular
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 4096)
	for at := 1; at <= counter.calls; at++ {
		fault := &f2CovMarshalFault{Marshalizer: regular, failAt: at, err: errF2PriorUnavailable}
		c.a.codec.marshaller = fault
		refuse("serializer unavailable", verify(view, req.Body, req.Certificate))
		c.a.codec.marshaller = regular
		require.GreaterOrEqual(t, fault.calls, at)
	}
	require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
	c.clock.End(ctx)
	refuse("no evaluated header", verify(view, req.Body, req.Certificate))
}

var errClaudeHolderRollback = errors.New("synthetic: roll the accepted operation back")

// stageAndRollBack runs stageAndComplete in one native operation and then
// returns a synthetic sentinel so that the whole journal rolls back.
func (c *claudeHolderWorld) stageAndRollBack(req HolderDecisionRequest, original *claudeHolderOriginal) error {
	return c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op.holderSuccessOriginal = original
		if _, e := c.writer.StageOwnedNativeDecision(op, req.Class, req.Holder, req.Body, req.Certificate, func(uint64) error { return nil }); e != nil {
			return nil, e
		}
		if e := op.completeHolderSuccess(c.writer); e != nil {
			return nil, e
		}
		return nil, errClaudeHolderRollback
	})
}

// Every serializer call of the accepted staging and success completion, in
// the admission's codec and in the native importer's record codec, may be
// unavailable. Each such point refuses the original, and the native journal
// rolls back completely.
func TestQualClaudeHolderSyntheticWriterStageSerializerFaults(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	root, journal := qualSP224State(t, c.n.store)
	require.ErrorIs(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)), errClaudeHolderRollback)
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	for _, codec := range []struct {
		name string
		slot *marshal.Marshalizer
	}{
		{"admission codec", &c.a.codec.marshaller},
		{"importer record codec", &c.n.imp.records.codec.marshaller},
	} {
		regular := *codec.slot
		counter := &f2CovMarshalFault{Marshalizer: regular, err: errF2PriorUnavailable}
		*codec.slot = counter
		require.ErrorIs(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)), errClaudeHolderRollback)
		*codec.slot = regular
		require.Positive(t, counter.calls, codec.name)
		require.Less(t, counter.calls, 8192, codec.name)
		for failAt := 1; failAt <= counter.calls; failAt++ {
			fault := &f2CovMarshalFault{Marshalizer: regular, failAt: failAt, err: errF2PriorUnavailable}
			*codec.slot = fault
			err := c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c))
			*codec.slot = regular
			require.Error(t, err, "%s call %d", codec.name, failAt)
			require.NotErrorIs(t, err, errClaudeHolderRollback, "%s call %d", codec.name, failAt)
			after, at := qualSP224State(t, c.n.store)
			require.Equal(t, root, after, "%s call %d", codec.name, failAt)
			require.Equal(t, journal, at, "%s call %d", codec.name, failAt)
		}
	}
}

// pending returns the native pending candidate stored for key.
func (c *claudeHolderWorld) pending(key []byte) []byte {
	c.t.Helper()
	pk, err := c.n.imp.records.key("pending", key)
	require.NoError(c.t, err)
	raw, err := c.n.imp.records.read(pk)
	require.NoError(c.t, err)
	require.NotEmpty(c.t, raw)
	return raw
}

// retain records the labelled history premises (promotion and retained
// canonical head) of the native pending candidate of key, as F1 does at
// qual_f1_holder_native_class_proof_test.go L527-535, from the candidate's
// own stored bytes.
func (c *claudeHolderWorld) retain(key []byte) []byte {
	c.t.Helper()
	raw := c.pending(key)
	f, err := c.n.imp.records.codec.unframe(raw, 5)
	require.NoError(c.t, err)
	c.history.promotions[string(key)] = pendingFinalCandidate{key: bytes.Clone(f[0]), version: binary.BigEndian.Uint64(f[1]),
		predecessor: bytes.Clone(f[2]), body: bytes.Clone(f[3]), origin: bytes.Clone(f[4])}
	c.history.retained[string(key)] = holderCanonicalHead{version: bytes.Clone(f[1]), commitment: c.a.codec.hasher.Compute(string(raw)), origin: bytes.Clone(f[4])}
	return raw
}

// promote commits the origin block and drives the F1 promotion flow
// (qual_f1_holder_native_writer_test.go L485-500) up to the opened
// promoting block, whose context it returns.
func (c *claudeHolderWorld) promote(ctx *HeaderTimeContext) (data.HeaderHandler, *HeaderTimeContext) {
	c.t.Helper()
	b := c.promoting(ctx)
	return b, c.open(b)
}

// promoting commits the origin block and builds the not yet begun block
// whose import promotes the origin's pending items.
func (c *claudeHolderWorld) promoting(ctx *HeaderTimeContext) data.HeaderHandler {
	c.t.Helper()
	c.clock.End(ctx)
	c.n.commit(c.header)
	carry := c.n.run(c.n.next(true))
	m := c.n.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{c.header})
	c.n.run(c.n.next(false, m))
	c.n.run(c.n.next(false, c.n.meta(nil, nil)))
	return c.n.next(false, c.n.meta(nil, nil))
}

// The completed synthetic pair is promoted by the actual F3 import with
// the success preflight, and the actual native class then reads the
// canonical FINAL head and the decision's final state through the
// independently required success association.
func TestQualClaudeHolderSyntheticWriterPromotesAndReadsFinal(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			req, view, ctx := c.prepare(class, c.w.holder)
			original := claudeHolderSyntheticOriginal(c)
			draft, err := c.stageAndComplete(req, original, func(uint64) error { return nil })
			require.NoError(t, err)
			pk, err := c.codec.profileKey(req.Holder)
			require.NoError(t, err)
			c.retain(pk)
			decision := c.retain(view.Key)
			c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
			b, ctx := c.promote(ctx)
			require.Equal(t, 2, c.history.verifiedPromotions)
			require.Equal(t, 2, c.success.proms, "one preflight read per promoted holder item")
			for _, key := range [][]byte{pk, view.Key} {
				raw, digest, e := c.n.imp.Final(key)
				require.NoError(t, e)
				require.Equal(t, c.history.retained[string(key)].commitment, digest)
				require.NotEmpty(t, raw)
			}
			owner := c.writer.decision.owner().(*holderNativeClassOwner)
			head, raw, err := owner.canonical(ctx, view.Key)
			require.NoError(t, err)
			require.Equal(t, decision, raw)
			require.NotNil(t, head.associationAuthority)
			authority, err := c.codec.verifyHolderSuccessRead(view.Key, decision, c.a.codec.hasher.Compute(string(decision)), head.origin, c.success.read, c.a.args.Coordinator.SelfId())
			require.NoError(t, err)
			require.True(t, sameHolderOriginAuthority(authority, *head.associationAuthority))
			require.Nil(t, c.n.imp.NativeHolderOriginAuthorityData(nil))
			originRead := c.n.imp.NativeHolderOriginAuthorityData(c.success)
			require.NotNil(t, originRead)
			record := NativeHolderHistoricalRecord{Encoded: bytes.Clone(decision),
				Commitment: c.a.codec.hasher.Compute(string(decision)), Origin: bytes.Clone(head.origin)}
			readAuthority, err := originRead(view.Key, record, c.success.read)
			require.NoError(t, err)
			require.True(t, sameHolderOriginAuthority(authority, readAuthority))
			invalidRecord := record
			invalidRecord.Origin = nil
			_, err = originRead(view.Key, invalidRecord, c.success.read)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			installedCodec := c.n.imp.holderPrior.codec
			invalidCodec := *installedCodec
			invalidCodec.maxBytes = 0
			c.n.imp.holderPrior.codec = &invalidCodec
			require.Nil(t, c.n.imp.NativeHolderOriginAuthorityData(c.success), "an invalid native codec cannot issue an authority reader")
			c.n.imp.holderPrior.codec = installedCodec
			require.Nil(t, c.n.imp.NativeHolderCurrentPromotionData(nil))
			promotionRead := c.n.imp.NativeHolderCurrentPromotionData(c.success)
			require.NotNil(t, promotionRead)
			promotedHead := NativeHolderCanonicalHead{Version: bytes.Clone(head.version),
				Commitment: bytes.Clone(head.commitment), Origin: bytes.Clone(head.origin)}
			require.NoError(t, promotionRead(ctx, view.Key, promotedHead))
			promotedHead.Commitment[0] ^= 1
			require.ErrorIs(t, promotionRead(ctx, view.Key, promotedHead), ErrHolderDecisionAdmission)
			c.success.origin = authority
			c.policy.source = true
			// Canonical refusals in the promoting block: the first-record
			// premise is unavailable, or the importer's source is not the
			// class's success source.
			// Revision 3: the first-record history premise is not consulted
			// for a native decision key.
			c.history.first[string(view.Key)] = false
			_, _, err = owner.canonical(ctx, view.Key)
			require.NoError(t, err)
			c.history.first[string(view.Key)] = true
			installed := c.n.imp.args.Source
			c.n.imp.args.Source = &claudeHolderSuccessSource{f1NativeHolderHistorySourceFixture: c.success.f1NativeHolderHistorySourceFixture}
			_, _, err = owner.canonical(ctx, view.Key)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			c.n.imp.args.Source = installed
			// Revision 3: the success association of a native decision head
			// is read from committed current state; the history source's
			// association read is not called (its hook cannot run).
			associations := c.success.associations
			parentRoot := bytes.Clone(c.history.root)
			c.success.during = func() { c.selectParent(sp226Hash([]byte("labelled synthetic other root"))) }
			_, _, err = owner.canonical(ctx, view.Key)
			require.NoError(t, err)
			require.Equal(t, associations, c.success.associations)
			c.success.during = nil
			c.selectParent(parentRoot)
			// The selected parent replaced before the read: refused.
			c.selectParent(sp226Hash([]byte("labelled synthetic other root")))
			_, _, err = owner.canonical(ctx, view.Key)
			require.Error(t, err)
			c.selectParent(parentRoot)
			// A key with neither a FINAL head nor an in-block promotion
			// has no canonical head.
			absent, err := HolderDecisionKey(class, req.Token, c.second)
			require.NoError(t, err)
			_, _, err = owner.canonical(ctx, absent)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			state, err := c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, err)
			require.EqualValues(t, 1, state.version)
			require.Equal(t, head.origin, state.origin)
			require.Equal(t, head.commitment, state.commitment)
			if class == HolderEligibilityDecision {
				require.NotNil(t, state.sourceMustRemainEligible)
				require.True(t, *state.sourceMustRemainEligible)
			} else {
				require.Nil(t, state.sourceMustRemainEligible)
			}
			// The actual current final decision reader over the same block.
			// For eligibility the synthetic source rule must equal the
			// current CEB's C01 policy DATA; exactly one of the two answers
			// is accepted and the other is refused.
			accepted := 0
			for _, source := range []bool{true, false} {
				c.policy.source = source
				root, journal := qualSP224State(t, c.n.store)
				record, e := c.a.readCurrentFinalDecision(c.n.imp, ctx, class, req.Token, req.Holder, req.CEBEpoch)
				after, afterJournal := qualSP224State(t, c.n.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
				if e != nil {
					require.ErrorIs(t, e, ErrHolderDecisionAdmission)
					require.Equal(t, HolderEligibilityDecision, class, "only the eligibility source rule is compared")
					continue
				}
				accepted++
				require.EqualValues(t, 1, record.version)
				require.Equal(t, head.commitment, record.finalHeadDigest)
				require.Equal(t, c.w.ceb.hash, record.finalCEBHash)
				if class == HolderEligibilityDecision {
					require.True(t, record.eligibility.canonicalFinal)
					require.Equal(t, source, *record.sourceMustRemainEligible)
				} else {
					require.True(t, record.financialCrime.canonicalFinal)
				}
			}
			if class == HolderEligibilityDecision {
				require.Equal(t, 1, accepted)
			} else {
				require.Equal(t, 2, accepted)
			}
			c.policy.source = true
			// Final-state refusals: each changes one independent answer.
			refuse := func(label string, want error) {
				t.Helper()
				root, journal := qualSP224State(t, c.n.store)
				_, e := c.writer.decision.CurrentHolderFinalState(ctx, view)
				require.ErrorIs(t, e, want, label)
				after, afterJournal := qualSP224State(t, c.n.store)
				require.Equal(t, root, after, label)
				require.Equal(t, journal, afterJournal, label)
			}
			// N-1 (final review): an unavailable origin authority is this
			// node's own retained history; it stops the node with its cause,
			// never the ErrHolderDecisionAdmission content refusal.
			// Revision 3 (R1 admission §3.4): the origin authority of a
			// native decision head is decoded from the revision-2
			// association its record binds, in committed current state; the
			// retained-history origin authority source is not consulted.
			c.success.originErr = errClaudeHolderRollback
			_, e := c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, e, "history origin authority is not read")
			c.success.originErr = nil
			other := authority
			other.Version++
			c.success.origin = other
			_, e = c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, e, "history origin authority is not read")
			c.success.origin = authority
			if class == HolderEligibilityDecision {
				c.policy.sourceErr = errClaudeHolderRollback
				refuse("source rule unavailable", errClaudeHolderRollback)
				c.policy.sourceErr = nil
			}
			// Revision 3: the retained-history association read is not
			// consulted for a native decision head (the record and the
			// association in committed current state are; their refusals
			// are pinned by TestQualClaudeR1HolderCurrentRead).
			c.success.readErr = errClaudeHolderRollback
			_, e = c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, e, "history association is not read")
			c.success.readErr = nil
			good := c.success.read
			c.success.read.DecisionEnvelope = append(bytes.Clone(good.DecisionEnvelope), 0)
			_, e = c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, e, "history association is not read")
			c.success.read = good
			_, err = c.writer.decision.CurrentHolderFinalState(ctx, view)
			require.NoError(t, err)
			_ = b
		})
	}
}

// firstFinal stages, completes and promotes the first synthetic pair of
// class and returns the promoting block's context with the profile key.
func (c *claudeHolderWorld) firstFinal(class HolderDecisionClass) (HolderDecisionRequest, HolderDecisionView, []byte, data.HeaderHandler, *HeaderTimeContext) {
	t := c.t
	t.Helper()
	req, view, ctx := c.prepare(class, c.w.holder)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	pk, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.retain(pk)
	decision := c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
	b, ctx := c.promote(ctx)
	return req, view, pk, b, ctx
}

// successor builds the version-2 request over the FINAL decision head in a
// freshly opened block after b, signed with prior authority version 1.
func (c *claudeHolderWorld) successor(req HolderDecisionRequest, view HolderDecisionView, b data.HeaderHandler, ctx *HeaderTimeContext) (HolderDecisionRequest, HolderDecisionView, *HeaderTimeContext) {
	t := c.t
	t.Helper()
	c.clock.End(ctx)
	c.n.commit(b)
	c.header = c.n.next(false)
	ctx = c.open(c.header)
	_, predecessor, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	req.Version, req.Predecessor = 2, bytes.Clone(predecessor)
	req.Body = claudeHolderDecisionBody(t, c.codec, req, 0, 0, 8000)
	view.Version, view.Predecessor = 2, bytes.Clone(predecessor)
	req.Certificate = c.certificate(view, req.Body, 1, ctx)
	return req, view, ctx
}

// A version-2 successor of the promoted synthetic decision is verified,
// staged without a second profile, completed and promoted again.
func TestQualClaudeHolderSyntheticWriterSuccessor(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			first, view, pk, b, ctx := c.firstFinal(class)
			req, view, ctx := c.successor(first, view, b, ctx)
			require.NoError(t, c.writer.VerifyHolderDecisionAuthority(view, req.Body, req.Certificate))
			var observed nativeHolderVerifiedAuthority
			require.NoError(t, c.writer.verifyHolderDecisionAuthority(view, req.Body, req.Certificate, &observed, nil, nil))
			require.EqualValues(t, 2, observed.version)
			require.Equal(t, req.Predecessor, observed.predecessor)
			original := claudeHolderSyntheticOriginal(c)
			draft, err := c.stageAndComplete(req, original, func(uint64) error { return nil })
			require.NoError(t, err)
			require.Len(t, draft.items, 1, "the successor registers no second profile")
			pendingProfile, err := c.n.imp.records.key("pending", pk)
			require.NoError(t, err)
			rawProfile, err := c.n.imp.records.read(pendingProfile)
			require.NoError(t, err)
			require.Empty(t, rawProfile, "no pending profile successor")
			decision := c.retain(view.Key)
			c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
			proms := c.success.proms
			_, ctx = c.promote(ctx)
			require.Equal(t, proms+1, c.success.proms)
			raw, _, err := c.n.imp.Final(view.Key)
			require.NoError(t, err)
			require.Equal(t, decision, raw)
			c.clock.End(ctx)
		})
	}
}

// claudeHolderAccountsFault is a SYNTHETIC native accounts fault: the
// selected adapter call returns a test error. Not a storage failure model.
type claudeHolderAccountsFault struct {
	state.AccountsAdapter
	getErr, saveErr error
}

func (a *claudeHolderAccountsFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if a.getErr != nil {
		return nil, a.getErr
	}
	return a.AccountsAdapter.GetExistingAccount(address)
}
func (a *claudeHolderAccountsFault) SaveAccount(x vmcommon.AccountHandler) error {
	if a.saveErr != nil {
		return a.saveErr
	}
	return a.AccountsAdapter.SaveAccount(x)
}

// stageThenComplete stages req in one native operation, lets change alter
// the operation's state, runs the success completion and always rolls back.
func (c *claudeHolderWorld) stageThenComplete(req HolderDecisionRequest, original *claudeHolderOriginal, change func(op *rollbackOperation) func()) error {
	return c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op.holderSuccessOriginal = original
		if _, e := c.writer.StageOwnedNativeDecision(op, req.Class, req.Holder, req.Body, req.Certificate, func(uint64) error { return nil }); e != nil {
			return nil, e
		}
		restore := change(op)
		e := op.completeHolderSuccess(c.writer)
		restore()
		if e != nil {
			return nil, e
		}
		return nil, errClaudeHolderRollback
	})
}

// Each synthetic case changes one premise of the otherwise accepted success
// completion. Every refusal leaves the native root and journal unchanged.
func TestQualClaudeHolderSyntheticSuccessCompletionRefusals(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	root, journal := qualSP224State(t, c.n.store)
	unchanged := func(label string) {
		t.Helper()
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, at, label)
	}
	none := func(*rollbackOperation) func() { return func() {} }
	require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), none), errClaudeHolderRollback)
	unchanged("accepted then rolled back")

	require.ErrorIs(t, (*rollbackOperation)(nil).completeHolderSuccess(c.writer), ErrHolderDecisionAdmission)
	// A writer over an admission with no bound finality cannot complete.
	unbound, err := NewHolderDecisionAdmission(c.a.args)
	require.NoError(t, err)
	unboundWriter, err := NewHolderNativeWriter(unbound)
	require.NoError(t, err)
	err = c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.completeHolderSuccess(unboundWriter)
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	unchanged("unbound writer")

	original := claudeHolderSyntheticOriginal(c)
	terminal := errors.New("synthetic original terminal unavailable")
	original.terminalErr = terminal
	require.ErrorIs(t, c.stageThenComplete(req, original, none), terminal)
	require.Equal(t, 1, original.terminals)
	unchanged("original terminal unavailable")

	require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), func(op *rollbackOperation) func() {
		d := *op.holderSuccessDraft
		d.items = append([]pendingFinalCandidate(nil), d.items...)
		d.items[0].origin = sp226Hash([]byte("labelled synthetic other origin"))
		saved := op.holderSuccessDraft
		op.holderSuccessDraft = &d
		return func() { op.holderSuccessDraft = saved }
	}), ErrHolderDecisionAdmission)
	unchanged("item of another origin")

	require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), func(op *rollbackOperation) func() {
		d := *op.holderSuccessDraft
		require.Len(t, d.items, 2)
		d.items = []pendingFinalCandidate{d.items[1], d.items[0]}
		saved := op.holderSuccessDraft
		op.holderSuccessDraft = &d
		return func() { op.holderSuccessDraft = saved }
	}), ErrHolderDecisionAdmission)
	unchanged("items out of manifest order")

	regular := c.a.codec.state.accounts
	sentinelGet, sentinelSave := errors.New("synthetic get fault"), errors.New("synthetic save fault")
	for _, fault := range []struct {
		accounts *claudeHolderAccountsFault
		want     error
	}{
		{&claudeHolderAccountsFault{AccountsAdapter: regular, getErr: sentinelGet}, sentinelGet},
		{&claudeHolderAccountsFault{AccountsAdapter: regular, saveErr: sentinelSave}, sentinelSave},
	} {
		require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), func(*rollbackOperation) func() {
			c.a.codec.state.accounts = fault.accounts
			return func() { c.a.codec.state.accounts = regular }
		}), fault.want)
		unchanged("native account fault")
	}
	require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), func(op *rollbackOperation) func() {
		c.a.codec.state.accounts = &qualScopedAccountFault{AccountsAdapter: regular, key: bytes.Clone(op.holderSuccessDraft.key), fault: errF2PriorUnavailable}
		return func() { c.a.codec.state.accounts = regular }
	}), errF2PriorUnavailable)
	unchanged("association save fault")

	// The executing block identity cannot be re-derived: refused.
	require.ErrorIs(t, c.stageThenComplete(req, claudeHolderSyntheticOriginal(c), func(*rollbackOperation) func() {
		regularMarshaller := c.n.imp.args.Marshaller
		c.n.imp.args.Marshaller = &f2CovMarshalFault{Marshalizer: regularMarshaller, failAt: 1, err: errF2PriorUnavailable}
		return func() { c.n.imp.args.Marshaller = regularMarshaller }
	}), errF2PriorUnavailable)
	unchanged("executing block unavailable")

	// After the original's block ended the importer holds no pending records.
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	require.NotNil(t, draft)
	boundary := c.n.imp.records.boundary
	c.clock.End(ctx)
	c.n.commit(c.header)
	completed := claudeHolderSyntheticOriginal(c)
	draft.originalOwner = completed
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op.holderSuccessOriginal, op.holderSuccessDraft = completed, draft
		return nil, op.completeHolderSuccess(c.writer)
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, 1, completed.terminals)
}

// otherOriginal re-encodes association with another synthetic original hash:
// structurally valid DATA for the same decision, but not the staged value.
func (c *claudeHolderWorld) otherOriginal(association []byte, profile []byte) []byte {
	c.t.Helper()
	s, err := c.codec.decodeHolderSuccess(association)
	require.NoError(c.t, err)
	s.original = sp226Hash([]byte("labelled synthetic other original"))
	if profile != nil {
		s.profile = bytes.Clone(profile)
	}
	value, err := c.codec.encodeHolderSuccess(s)
	require.NoError(c.t, err)
	return value
}

// The actual F3 import preflights every promoted holder item through the
// required success source. Each synthetic case changes one returned read;
// the promoting block's import is refused.
func TestQualClaudeHolderSyntheticPromotionPreflightRefusals(t *testing.T) {
	type stagedPair struct {
		req   HolderDecisionRequest
		view  HolderDecisionView
		pk    []byte
		draft *holderNativeSuccessDraft
		ctx   *HeaderTimeContext
	}
	stagePair := func(c *claudeHolderWorld) stagedPair {
		req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
		require.NoError(t, err)
		pk, err := c.codec.profileKey(req.Holder)
		require.NoError(t, err)
		c.retain(pk)
		decision := c.retain(view.Key)
		c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
		return stagedPair{req, view, pk, draft, ctx}
	}
	t.Run("decision read of another envelope", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		p := stagePair(c)
		bad := c.success.read
		bad.DecisionEnvelope = c.pending(p.pk)
		c.success.byKey = map[string]NativeHolderSuccessRead{string(p.view.Key): bad}
		require.ErrorIs(t, c.begin(c.promoting(p.ctx)), ErrHolderDecisionAdmission)
		require.Equal(t, 2, c.success.proms)
	})
	t.Run("decision association differs from the profile's", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		p := stagePair(c)
		bad := c.success.read
		bad.Association = c.otherOriginal(bad.Association, nil)
		c.success.byKey = map[string]NativeHolderSuccessRead{string(p.view.Key): bad}
		require.ErrorIs(t, c.begin(c.promoting(p.ctx)), ErrHolderDecisionAdmission)
		require.Equal(t, 2, c.success.proms)
	})
	t.Run("successor association names a profile not promoted with it", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		first, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
		req, view, ctx := c.successor(first, view, b, ctx)
		draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
		require.NoError(t, err)
		decision := c.retain(view.Key)
		c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision),
			Association: c.otherOriginal(draft.value, sp226Hash([]byte("labelled synthetic profile commitment")))}
		proms := c.success.proms
		require.ErrorIs(t, c.begin(c.promoting(ctx)), ErrHolderDecisionAdmission)
		require.Equal(t, proms+1, c.success.proms)
	})
}

// bothFinal promotes the synthetic eligibility pair and then, in the
// promoting block, a first financial-crime decision of the same holder over
// the promoted profile; both decisions are FINAL in the returned block.
func (c *claudeHolderWorld) bothFinal() (map[HolderDecisionClass]HolderDecisionView, *HeaderTimeContext) {
	t := c.t
	t.Helper()
	first, eligibility, pk, b, ctx := c.firstFinal(HolderEligibilityDecision)
	eligibilityRead := c.success.read
	c.header = b
	req := c.w.request(1)
	req.Class, req.Holder = HolderFinancialCrimeDecision, bytes.Clone(first.Holder)
	req.Body = claudeHolderDecisionBody(t, c.codec, req, 0, 0, 8000)
	req, crime := c.request(req, ctx)
	c.success.byKey = map[string]NativeHolderSuccessRead{string(pk): eligibilityRead, string(eligibility.Key): eligibilityRead}
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	require.Len(t, draft.items, 1, "the existing profile is not registered again")
	decision := c.retain(crime.Key)
	crimeRead := NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
	c.success.byKey[string(crime.Key)] = crimeRead
	c.success.read = crimeRead
	_, ctx = c.promote(ctx)
	c.success.originByKey = make(map[string]NativeHolderOriginAuthority)
	for _, view := range []HolderDecisionView{eligibility, crime} {
		raw, digest, e := c.n.imp.Final(view.Key)
		require.NoError(t, e)
		authority, e := c.codec.verifyHolderSuccessRead(view.Key, raw, digest, c.history.retained[string(view.Key)].origin,
			c.success.byKey[string(view.Key)], c.a.args.Coordinator.SelfId())
		require.NoError(t, e)
		c.success.originByKey[string(view.Key)] = authority
	}
	// The owner216 C01 policy DATA of the synthetic CEB does not require
	// the source to remain eligible (see the eligibility read below).
	c.policy.source = false
	return map[HolderDecisionClass]HolderDecisionView{HolderEligibilityDecision: eligibility, HolderFinancialCrimeDecision: crime}, ctx
}

// With both synthetic decisions FINAL the actual native destination factor
// pair, the D1 clearance reader and the selected C01 direct profile read
// the current holder state; a different CEB commitment is refused.
func TestQualClaudeHolderSyntheticBothClassesFinal(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	token, holder := views[HolderEligibilityDecision].Token, views[HolderEligibilityDecision].Holder
	p := c.a.NativeHolderPolicy()
	require.NotNil(t, p)
	other := sp226Hash([]byte("labelled synthetic other CEB"))
	root, journal := qualSP224State(t, c.n.store)

	for class, view := range views {
		state, e := c.writer.decision.CurrentHolderFinalState(ctx, view)
		require.NoError(t, e, class)
		require.EqualValues(t, 1, state.version, class)
		record, e := c.a.readCurrentFinalDecision(c.n.imp, ctx, class, token, holder, 1)
		require.NoError(t, e, class)
		require.Equal(t, state.commitment, record.finalHeadDigest, class)
	}
	ok, control, eligibility, crime, err := p.currentDestinationFactorsForCEB(ctx, token, holder, 1, c.w.ceb.hash)
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, control)
	require.True(t, eligibility.canonicalFinal)
	require.True(t, crime.canonicalFinal)
	_, _, _, _, err = p.currentDestinationFactorsForCEB(ctx, token, holder, 1, other)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	require.NoError(t, c.a.verifyCurrentNativeHolderClearance(ctx, token, holder, 1, c.w.ceb.hash))
	require.ErrorIs(t, c.a.verifyCurrentNativeHolderClearance(ctx, token, holder, 1, other), ErrHolderDecisionAdmission)

	binding := positionTransferBinding{token: bytes.Clone(token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
	// Both local holders, the fence and the standalone current read are
	// available; without the original lifecycle and source authorization
	// the direct restrictions are refused.
	require.ErrorIs(t, p.verifyDirectHolderRestrictionsOn(nil, nil, ctx, binding, holder, c.second), errDirectHolderRoute)
	require.NoError(t, p.verifyCurrentC01DirectProfile(ctx, binding))
	c.policy.c01Err = errClaudeHolderRollback
	require.ErrorIs(t, p.verifyCurrentC01DirectProfile(ctx, binding), errClaudeHolderRollback)
	c.policy.c01Err = nil
	c.policy.enrollErr = errClaudeHolderRollback
	require.ErrorIs(t, p.verifyCurrentC01DirectProfile(ctx, binding), errClaudeHolderRollback)
	c.policy.enrollErr = nil

	// The source factors inside the actual original lifecycle reader
	// (qual_f2_native_holder_installation_test.go L131-145), bound to the
	// exact FINAL heads of both decisions.
	in := c.a.inputs()
	currentHost, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, currentHost)
	require.NoError(t, err)
	original := &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, original, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	borrowed, err := p.directPolicyForOriginal(reader)
	require.NoError(t, err)
	var heads directHolderHeads
	heads.eligibility, _, err = c.n.imp.Final(views[HolderEligibilityDecision].Key)
	require.NoError(t, err)
	heads.financialCrime, _, err = c.n.imp.Final(views[HolderFinancialCrimeDecision].Key)
	require.NoError(t, err)
	inOriginal := func(heads directHolderHeads) error {
		return original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, op.withWrite(original, c.a.args.Accounts, func() error {
				return borrowed.VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, heads)
			})
		})
	}
	require.NoError(t, inOriginal(heads))
	swapped := directHolderHeads{eligibility: heads.financialCrime, financialCrime: heads.eligibility}
	require.ErrorIs(t, inOriginal(swapped), ErrHolderDecisionAdmission)
	require.ErrorIs(t, inOriginal(directHolderHeads{eligibility: heads.eligibility}), ErrHolderDecisionAdmission)

	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// claudeHolderEnrollmentOnly is a SYNTHETIC class policy with an accepting
// enrollment answer and no C01 selected-profile capability.
type claudeHolderEnrollmentOnly struct {
	f1NativeHolderPolicyUnavailable
}

func (p *claudeHolderEnrollmentOnly) VerifyCurrentHolderEnrollment(*HeaderTimeContext, holderCurrentEnrollmentBinding) error {
	return nil
}

// Single-premise refusals of the native writer's staging entry, the
// profile host's ordered admission and the C01 policy reader, each over
// the otherwise accepted synthetic world.
func TestQualClaudeHolderSyntheticStagingEntryRefusals(t *testing.T) {
	require.ErrorIs(t, func() error {
		_, _, err := (*holderNativeClassOwner)(nil).nativeHolderSuccessSource(nil)
		return err
	}(), ErrHolderDecisionAdmission)

	t.Run("stage after the evaluated header closed", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		c.clock.End(ctx)
		root, journal := qualSP224State(t, c.n.store)
		require.Error(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)))
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})

	t.Run("writer over an admission without a header source", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		bare, err := NewHolderDecisionAdmission(c.a.args)
		require.NoError(t, err)
		writer, err := NewHolderNativeWriter(bare)
		require.NoError(t, err)
		require.NoError(t, writer.BindNativeRecordOwners(c.success, c.originalResources, c.policy))
		err = c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return writer.StageOwnedNativeDecision(op, req.Class, req.Holder, req.Body, req.Certificate, func(uint64) error {
				t.Fatal("refused staging must not charge")
				return nil
			})
		})
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	})

	t.Run("successor version not following the FINAL head", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		first, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
		req, view, ctx := c.successor(first, view, b, ctx)
		defer c.clock.End(ctx)
		req.Version = 3
		req.Body = claudeHolderDecisionBody(t, c.codec, req, 0, 0, 8000)
		view.Version = 3
		req.Certificate = c.certificate(view, req.Body, 2, ctx)
		root, journal := qualSP224State(t, c.n.store)
		require.ErrorIs(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)), ErrHolderDecisionAdmission)
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})

	t.Run("profile host admission order", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		_, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
		require.NoError(t, err)
		staged := c.pending(view.Key)
		// No owning writer: the holder class item is not admitted.
		host := &nativeHolderProfileHost{finalityHost: (*finalityHost)(c.n.imp)}
		require.ErrorIs(t, host.Admit(staged), ErrHolderDecisionAdmission)
		// The writer's next expected item is another key.
		pk, err := c.codec.profileKey(req.Holder)
		require.NoError(t, err)
		host = &nativeHolderProfileHost{finalityHost: (*finalityHost)(c.n.imp), writer: c.writer,
			items: []pendingFinalCandidate{c.history.promotionsFor(t, c, pk)}}
		require.ErrorIs(t, host.Admit(staged), ErrHolderDecisionAdmission)
		require.Zero(t, host.next)
	})

	t.Run("original resource totals", func(t *testing.T) {
		for _, gas := range []uint64{0, ^uint64(0)} { // labelled synthetic bounds
			c := newClaudeHolderWorld(t, 0, true)
			req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
			c.originalResources.executionGas = gas
			root, journal := qualSP224State(t, c.n.store)
			require.ErrorIs(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)), ErrHolderDecisionAdmission)
			after, at := qualSP224State(t, c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			c.clock.End(ctx)
		}
	})

	t.Run("owned stage of an unknown class", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		req.Class = HolderDecisionClass("labelled synthetic unknown class")
		root, journal := qualSP224State(t, c.n.store)
		err := c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			op.holderSuccessOriginal = claudeHolderSyntheticOriginal(c)
			return c.writer.StageOwned(op, req, func(uint64) error {
				t.Fatal("refused staging must not charge")
				return nil
			})
		})
		require.Error(t, err)
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})

	t.Run("writer without the original", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		require.ErrorIs(t, c.stage(req.Class, req.Holder, req.Body, req.Certificate, func(uint64) error {
			t.Fatal("refused staging must not charge")
			return nil
		}), ErrHolderDecisionAdmission)
	})

	t.Run("evaluated header answers no context", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		req, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		// Count the accepted operation's context reads, then answer no
		// context at each of them in turn.
		c.source.nilAt = 1 << 30
		require.ErrorIs(t, c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c)), errClaudeHolderRollback)
		reads := c.source.calls
		require.Positive(t, reads)
		root, journal := qualSP224State(t, c.n.store)
		for at := 1; at <= reads; at++ {
			c.source.calls, c.source.nilAt = 0, at
			err := c.stageAndRollBack(req, claudeHolderSyntheticOriginal(c))
			c.source.nilAt = 0
			require.Error(t, err, "read %d", at)
			require.NotErrorIs(t, err, errClaudeHolderRollback, "read %d", at)
			after, j := qualSP224State(t, c.n.store)
			require.Equal(t, root, after, "read %d", at)
			require.Equal(t, journal, j, "read %d", at)
		}
	})

	t.Run("C01 direct row needs a same-shard supply origin", func(t *testing.T) {
		c := newClaudeHolderWorldWithOrigin(t, 0, true, qualContainmentAddress)
		require.NotEqual(t, uint32(0), c.w.n.coord.ComputeId(qualContainmentAddress))
		_, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		binding := positionTransferBinding{token: bytes.Clone(view.Token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
		require.ErrorIs(t, c.a.NativeHolderPolicy().verifyCurrentC01DirectProfile(ctx, binding), errDirectHolderRoute)
	})

	t.Run("C01 policy reader", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		_, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		defer c.clock.End(ctx)
		a := c.a
		in := a.inputs()
		current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(view.Token, view.CEBEpoch)
		require.NoError(t, err)
		binding, err := a.verifyNativeHolderPlane(in, ctx, view.Token, view.CEBEpoch, current.hash, dependency, current)
		require.NoError(t, err)
		body, err := decodeCEB(a.codec, current.body)
		require.NoError(t, err)
		registered := c.writer.decision
		data, err := a.readCurrentC01HolderPolicy(ctx, registered, binding, current, body)
		require.NoError(t, err)
		require.NotNil(t, data)
		owner := registered.owner().(*holderNativeClassOwner)
		installed := owner.policy
		owner.policy = nil
		_, err = a.readCurrentC01HolderPolicy(ctx, registered, binding, current, body)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		owner.policy = &claudeHolderEnrollmentOnly{}
		_, err = a.readCurrentC01HolderPolicy(ctx, registered, binding, current, body)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		owner.policy = installed
		// The selected execution parent changes while the C01 owner answers.
		parentRoot := bytes.Clone(c.history.root)
		c.policy.c01During = func() { c.selectParent(sp226Hash([]byte("labelled synthetic other root"))) }
		_, err = a.readCurrentC01HolderPolicy(ctx, registered, binding, current, body)
		require.ErrorIs(t, err, ErrFinalityImport)
		c.policy.c01During = nil
		c.selectParent(parentRoot)
		_, err = a.readCurrentC01HolderPolicy(ctx, registered, binding, current, body)
		require.NoError(t, err)
	})

	t.Run("source eligibility flags refuse the direct route", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		c.flags = []byte{1, 1, 1, 1, 0} // labelled synthetic transferLocked
		views, ctx := c.bothFinal()
		defer c.clock.End(ctx)
		token, holder := views[HolderEligibilityDecision].Token, views[HolderEligibilityDecision].Holder
		p := c.a.NativeHolderPolicy()
		in := c.a.inputs()
		currentHost, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
		require.NoError(t, err)
		current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, currentHost)
		require.NoError(t, err)
		original := &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
		reader, err := newCurrentLifecycleReader(current, original, in.source, c.a.args.Coordinator)
		require.NoError(t, err)
		borrowed, err := p.directPolicyForOriginal(reader)
		require.NoError(t, err)
		var heads directHolderHeads
		heads.eligibility, _, err = c.n.imp.Final(views[HolderEligibilityDecision].Key)
		require.NoError(t, err)
		heads.financialCrime, _, err = c.n.imp.Final(views[HolderFinancialCrimeDecision].Key)
		require.NoError(t, err)
		binding := positionTransferBinding{token: bytes.Clone(token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
		err = original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, op.withWrite(original, c.a.args.Accounts, func() error {
				return borrowed.VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, heads)
			})
		})
		require.ErrorIs(t, err, errForwardEligibilityFactor)
	})
}

// promotionsFor returns the pending candidate of key as recorded by retain,
// or decodes it from the native pending slot.
func (h *f1NativeHolderHistoryFixture) promotionsFor(t *testing.T, c *claudeHolderWorld, key []byte) pendingFinalCandidate {
	t.Helper()
	if p, ok := h.promotions[string(key)]; ok {
		return p
	}
	raw := c.pending(key)
	f, err := c.n.imp.records.codec.unframe(raw, 5)
	require.NoError(t, err)
	return pendingFinalCandidate{key: bytes.Clone(f[0]), version: binary.BigEndian.Uint64(f[1]),
		predecessor: bytes.Clone(f[2]), body: bytes.Clone(f[3]), origin: bytes.Clone(f[4])}
}

// claudeHolderReadFaultAccount is a SYNTHETIC native read fault for one key.
type claudeHolderReadFaultAccount struct {
	state.UserAccountHandler
	key []byte
	err error
}

func (a *claudeHolderReadFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		return nil, 0, a.err
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

type claudeHolderReadFault struct {
	state.AccountsAdapter
	key []byte
	err error
}

func (s *claudeHolderReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &claudeHolderReadFaultAccount{a.(state.UserAccountHandler), s.key, s.err}, nil
}

// While the actual import promotes the synthetic pair, the class's own
// promotion gate is consulted again from inside the decision item's history
// callback (the import still holds its canonical origin and evidence): an
// already-FINAL identical profile replays to the history owner, a changed or
// malformed candidate is refused, and unavailable native reads propagate.
func TestQualClaudeHolderSyntheticPromotionGateReplay(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	pk, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.retain(pk)
	decision := c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	profile, dp := c.history.promotions[string(pk)], c.history.promotions[string(view.Key)]
	readFault := errors.New("synthetic native read unavailable")
	ran := false
	c.success.onPromotion = func(key []byte) {
		if !bytes.Equal(key, view.Key) {
			return
		}
		ran = true
		before := c.history.verifiedPromotions
		// The profile was promoted earlier in this same import.
		require.NoError(t, owner.VerifyPromotion(pk, profile.version, profile.predecessor, profile.body))
		require.Equal(t, before+1, c.history.verifiedPromotions)
		require.ErrorIs(t, owner.VerifyPromotion(pk, profile.version, profile.predecessor, append(bytes.Clone(profile.body), 0)), ErrHolderDecisionAdmission)
		require.Error(t, owner.VerifyPromotion(pk, profile.version, []byte{1, 2, 3}, profile.body))
		records := c.n.imp.records
		regular := records.codec.state.accounts
		records.codec.state.accounts = &claudeHolderAccountsFault{AccountsAdapter: regular, getErr: readFault}
		require.ErrorIs(t, owner.VerifyPromotion(view.Key, dp.version, dp.predecessor, dp.body), readFault)
		originKey, e := records.key("origin", dp.origin)
		require.NoError(t, e)
		records.codec.state.accounts = &claudeHolderReadFault{AccountsAdapter: regular, key: originKey, err: readFault}
		require.ErrorIs(t, owner.VerifyPromotion(view.Key, dp.version, dp.predecessor, dp.body), readFault)
		records.codec.state.accounts = regular
		require.Equal(t, before+1, c.history.verifiedPromotions)
	}
	_, ctx = c.promote(ctx)
	defer c.clock.End(ctx)
	require.True(t, ran)
	raw, _, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	require.Equal(t, decision, raw)
}

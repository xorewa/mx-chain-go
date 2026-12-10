package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-24 24.4 (Claude helper lane). For each current consumer timing rule
// that the existing synthetic fixtures reach (census and
// docs/drwa/SP2-24_TIME_INVENTORY.md), through the real consumer function and
// the context of a real native hook:
//
//  1. the decision at, just before and just after each bound, with the exact
//     error and unchanged state on refusal;
//  2. the decision follows the evaluated header time and not the process wall
//     clock (the accepted header times are far below the wall clock, and a
//     header at the wall clock's time gets the decision of its own value);
//  3. no second policy clock: with every other time the hook can see (round
//     handler wall time and round time, previous block header, epoch-start
//     header) set to a value that would flip the decision, the decision is
//     that of the evaluated header;
//  4. with the time admitted, a missing or stale producer contract the
//     consumer depends on (authority, current-certificate, projection,
//     funding/consume or native-effect host) refuses with that producer's
//     exact error and unchanged state.
//
// The producers are the synthetic hosts of each consumer's own tests. No
// lawful supplier is built and nothing owner-held is admitted positively.

var errQualClaudeSP224Producer = errors.New("synthetic producer contract absent or stale")

type qualClaudeSP224Break struct {
	apply func()
	want  error
}

type qualClaudeSP224Rule struct {
	name string
	// build returns a fresh consumer bound to a hook with the given inputs
	// (rebind rows), or to its fixture's own T42 hook (in ignored).
	build    func(t *testing.T, in qualClaudeSP224HookInputs, at uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break)
	rebind   bool
	times    map[uint64]error // nil = admitted
	upper    bool             // the rule has an upper bound (a wall-clock reading would refuse)
	producer uint64           // admitted time for the producer refusals (0 = none here)
	// noContext is the consumer's refusal when it is given no context (nil
	// means ErrInactiveHeaderTime). scopedAdmissionRecords.admit refuses in
	// prepareAdmit, before its executeWithHeaderTime; the bootstrap proof
	// refuses a nil context with its input checks
	// (bootstrapProofMechanics.go:355).
	noContext error
	// readOnly: an accepted operation is an observation and must also leave
	// the store's root and journal unchanged.
	readOnly bool
	// fixedEpoch: the consumer's synthetic proof verifier accepts only header
	// epoch 10 (qual_sp224_consumer_matrix_more_test.go:55, :77, :91), so
	// TestQualClaudeSP224ConsumersAtTheNativeOwnerActivation activates the
	// rule at epoch 10 instead of 11 and expects the verifier's refusal at
	// epoch 11.
	fixedEpoch bool
}

func qualClaudeSP224ScopedRule(op string) func(*testing.T, qualClaudeSP224HookInputs, uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	return func(t *testing.T, in qualClaudeSP224HookInputs, _ uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
		c, f := qualSP224ScopedConsumer(t, op)
		hook := qualClaudeSP224Hook(t, f.store, core.MetachainShardId, in)
		var err error
		f.records, err = newScopedAdmissionRecords(f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), []byte("fixture-domain"),
			scopedAdmissionLimits{4096, 100, 1 << 20, 100}, f.mandates, hook)
		require.NoError(t, err)
		c.hook = hook
		breaks := map[string]qualClaudeSP224Break{}
		if op == "admit" {
			breaks["admission_authority_absent"] = qualClaudeSP224Break{func() { delete(f.mandates.roles, "ADMISSION") }, errScopedAdmission}
			breaks["admission_authority_other_scope"] = qualClaudeSP224Break{func() { f.mandates.scope = []byte("another programme scope") }, errScopedAdmission}
		}
		return c, breaks
	}
}

func qualClaudeSP224GASRule(op string) func(*testing.T, qualClaudeSP224HookInputs, uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	return func(t *testing.T, in qualClaudeSP224HookInputs, at uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
		c, f, _ := qualSP224GASConsumer(t, op)
		if op == "propose" {
			// The synthetic proposal host matches the envelope, which carries
			// the proposing header time; it is set for the tested time so
			// that only the production geometry decides (the T42 matrix row
			// gas_propose_geometry keeps it at 100 and so refuses 99 and 101
			// in the host, before the geometry is reached).
			f.h.envelope, _, _ = f.expected(at)
		}
		hook := qualClaudeSP224Hook(t, f.s, core.MetachainShardId, in)
		var err error
		f.g, err = newGovernedActionRecords(f.s, f.o, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("n"), 4, 2, 2, f.h, hook)
		require.NoError(t, err)
		c.hook = hook
		fault := func(stage string) qualClaudeSP224Break {
			return qualClaudeSP224Break{func() { f.h.faults[stage] = errQualClaudeSP224Producer }, errQualClaudeSP224Producer}
		}
		stale := qualClaudeSP224Break{func() { f.h.envelope = []byte("stale envelope") }, errGovernedActionRecord}
		breaks := map[string]qualClaudeSP224Break{}
		switch op {
		case "authorize":
			breaks["authorization_certificates_unavailable"] = fault("authorize")
			breaks["host_envelope_stale"] = stale
		case "start":
			breaks["current_start_certificates_unavailable"] = fault("start")
			breaks["native_first_effect_unavailable"] = fault("apply")
			breaks["host_envelope_stale"] = stale
		case "cleanup":
			breaks["non_irreversibility_proof_unavailable"] = fault("cleanup")
			breaks["host_envelope_stale"] = stale
		}
		return c, breaks
	}
}

func qualClaudeSP224F06Rule(op string) func(*testing.T, qualClaudeSP224HookInputs, uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	return func(t *testing.T, in qualClaudeSP224HookInputs, _ uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
		c, f := qualSP224F06Consumer(t, op)
		hook := qualClaudeSP224Hook(t, f.store, 1, in)
		var err error
		f.records, err = newSourceGrantRecords(f.store, f.owner, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 1, f.host, hook)
		require.NoError(t, err)
		c.hook = hook
		fault := func(stage string) qualClaudeSP224Break {
			return qualClaudeSP224Break{func() { f.host.faults[stage] = errQualClaudeSP224Producer }, errQualClaudeSP224Producer}
		}
		breaks := map[string]qualClaudeSP224Break{
			"canonical_projection_unproven": fault("verify"),
			"projection_stale":              {func() { f.host.projection = []byte("stale projection") }, errSourceGrant},
		}
		if op == "consume" {
			breaks["current_funding_or_binding_unavailable"] = fault("consume")
			breaks["native_debit_effect_unavailable"] = fault("apply")
		} else {
			breaks["non_consumption_proof_unavailable"] = fault("unused")
		}
		return c, breaks
	}
}

func qualClaudeSP224AuthorityRule(start bool) func(*testing.T, qualClaudeSP224HookInputs, uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	return func(t *testing.T, in qualClaudeSP224HookInputs, _ uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
		all := qualSP227Rosters(t)
		use, phase := scopedEmergencyAdd, scopedDirect
		wants := []scopedAuthorityRequirement{qualSP227Want(scopedEA, "add", scopedCurrent)}
		if start {
			use, phase = scopedCEBChange, scopedAuthorize
			wants = []scopedAuthorityRequirement{qualSP227Want(scopedPA, "approval", scopedCurrent), qualSP227Want(scopedPR, "approval", scopedCurrent)}
		}
		f := qualSP227ConstitutionNew(t, all, qualSP227Programmes(all)[0])
		f.r.use, f.r.phase = use, phase
		f.bindRequest()
		store := qualRegistrationStore(t, 0)
		hook := qualClaudeSP224Hook(t, store, core.MetachainShardId, in)
		signed := wants
		c := &qualSP224Consumer{hook: hook, shard: core.MetachainShardId, store: store, at: 110,
			run: func(context *HeaderTimeContext) error {
				f.source = hook
				f.s.v.time = context
				return f.verify(f.sign(t, signed))
			}}
		breaks := map[string]qualClaudeSP224Break{
			"required_authority_proof_absent": {func() { signed = wants[:len(wants)-1] }, errInvalidAuthoritySignatures},
		}
		return c, breaks
	}
}

// qualClaudeSP224RegistrationFixture is qualRegistrationAdmissionForPlan
// (qual_drwa_registration_admission_test.go:86) with two inputs changed: the
// OPEN intent's expiry (the default fixture body expires at 1,
// qual_drwa_registration_records_test.go:42, which leaves no valid typed
// time before it since 0 is no coordinate) and the hook, built by
// qualClaudeSP224Hook. The synthetic proofs are made for the tested time by
// qualSP224SignAdmission, as in the T42 matrix.
func qualClaudeSP224RegistrationFixture(t *testing.T, expiry uint64, in qualClaudeSP224HookInputs, at uint64) *qualRegistrationAdmissionFixture {
	t.Helper()
	f := &qualRegistrationAdmissionFixture{}
	f.body, _, _, _, f.v = qualCreationIntent(core.FungibleESDT)
	f.body.closurePlan = []byte("burn-and-retire")
	f.body.expiry = HeaderMilliseconds(expiry)
	encoded, digest, id := qualClaudeSP224IntentBytes(f.body)
	f.store = qualRegistrationStore(t, 0)
	qualRecordPut(t, f.store, append([]byte(registrationIntentPrefix), id...), qualRecordFrame(encoded, []byte("OPEN"), nil))
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	budget := binary.BigEndian.AppendUint64(nil, 2)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(budgetKey)+32+len(registrationIntentPrefix)+len(id)+len(qualRecordFrame(encoded, []byte("OPEN"), nil))))
	budget = binary.BigEndian.AppendUint64(budget, 10)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, f.store, budgetKey, budget)
	_, err := f.store.Commit()
	require.NoError(t, err)
	coordinator := testscommon.NewMultiShardsCoordinatorMock(3)
	coordinator.CurrentShard = core.MetachainShardId
	r, boundary, err := NewRegistryRegistration(f.store, coordinator, 2)
	require.NoError(t, err)
	f.boundary = boundary
	f.owner, err = r.BindIntent(id, digest, bytes.Repeat([]byte{0x22}, 32), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	f.hook = qualClaudeSP224Hook(t, f.store, core.MetachainShardId, in)
	f.end = func() {}
	f.verify = &qualRegistrationVerifier{t: t, id: bytes.Clone(id), intentHash: bytes.Clone(digest), body: encoded,
		creation: f.v.bodyHash, roles: make(map[string]w03SignatureFixture)}
	qualSP224SignAdmission(t, f, at)
	return f
}

// qualClaudeSP224IntentBytes is qualCreationIntentBytes
// (qual_drwa_creation_binding_test.go:56) with the body's own expiry encoded;
// that helper writes the fixed expiry 1 whatever the body holds.
func qualClaudeSP224IntentBytes(b bootstrapIntentBody) ([]byte, []byte, []byte) {
	encoded := qualRecordFrame(b.networkDomain, b.issuer, b.programID, b.intentNonce,
		b.requestedTokenFamily, b.creationProfile, b.nameCommitment, b.tickerCommitment, b.propertyCommitment,
		b.publicSchemaProfile, b.issuerProgramAdmissionDecision, qualRecordFrame(b.proposedProgramAuthoritySetBodies...),
		qualRecordFrame(b.proposedProgramAuthoritySetHashes...), b.closurePlan, b.networkProfile,
		binary.BigEndian.AppendUint64(nil, uint64(b.expiry)))
	h := blake2b.NewBlake2b()
	digest := h.Compute(string(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), encoded)))
	id := h.Compute(string(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), b.networkDomain,
		b.issuer, b.programID, b.intentNonce, digest)))
	return encoded, digest, id
}

// qualClaudeSP224RegistrationRule mirrors qualSP224RegistrationConsumer
// (qual_sp224_consumer_matrix_more_test.go) on qualClaudeSP224RegistrationFixture.
func qualClaudeSP224RegistrationRule(op string, expiry uint64) func(*testing.T, qualClaudeSP224HookInputs, uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	return func(t *testing.T, in qualClaudeSP224HookInputs, at uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
		c, _ := qualClaudeSP224Registration(t, op, expiry, in, at)
		return c, nil
	}
}

// qualClaudeSP224Registration builds the consumer of
// qualClaudeSP224RegistrationRule and returns its fixture with it.
func qualClaudeSP224Registration(t *testing.T, op string, expiry uint64, in qualClaudeSP224HookInputs, at uint64) (*qualSP224Consumer, *qualRegistrationAdmissionFixture) {
	t.Helper()
	f := qualClaudeSP224RegistrationFixture(t, expiry, in, at)
	c := &qualSP224Consumer{hook: f.hook, shard: core.MetachainShardId, store: f.store, at: 1, ownLookup: true}
	if op == "creation" {
		c.run = func(*HeaderTimeContext) error { return f.register(t, qualRegistrationCreator(t, "TOKEN-abcdef")) }
		return c, f
	}
	f.admit.verifier = &qualSP224BootstrapVerifier{base: f.verify, at: HeaderMilliseconds(at)}
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	budget := bytes.Clone(qualRegistryValue(t, f.store, string(budgetKey)))
	qualRecordPut(t, f.store, append([]byte(registrationIntentPrefix), f.owner.id...), nil)
	binary.BigEndian.PutUint64(budget, 1)
	binary.BigEndian.PutUint64(budget[8:], uint64(len(budgetKey)+32))
	qualRecordPut(t, f.store, budgetKey, budget)
	c.run = func(*HeaderTimeContext) error {
		return f.admit.RetainBootstrapIntent(f.verify.body, []byte("explicit-step1-mandate"))
	}
	return c, f
}

// qualClaudeSP224BootstrapRule is qualSP224BootstrapProofAt with the
// consumer's time source replaced by a qualClaudeSP224Hook over the same
// accounts adapter.
func qualClaudeSP224BootstrapRule(t *testing.T, in qualClaudeSP224HookInputs, at uint64) (*qualSP224Consumer, map[string]qualClaudeSP224Break) {
	t.Helper()
	codec, boundary, fixtureHook, _, fixed, binding, raw, end := qualBootstrapMechanicsFixture(t)
	end()
	store := fixtureHook.GetAccountsAdapter()
	hook := qualClaudeSP224Hook(t, store, core.MetachainShardId, in)
	provider := &qualSP224ProofProvider{base: fixed, at: HeaderMilliseconds(at)}
	return &qualSP224Consumer{hook: hook, shard: core.MetachainShardId, store: store.(qualSP224Store), at: 50,
		run: func(context *HeaderTimeContext) error {
			return boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, qualVerifyBootstrapMechanics(codec, operation, boundary, hook, context, provider, binding, raw)
			})
		}}, nil
}

func qualClaudeSP224Rules() []qualClaudeSP224Rule {
	return []qualClaudeSP224Rule{
		// scopedAdmissionRecords: decision valid through validUntil = 200 inclusive.
		{name: "scoped_admission_admit_until_inclusive", build: qualClaudeSP224ScopedRule("admit"), rebind: true, upper: true, producer: 200, noContext: errScopedAdmission,
			times: map[uint64]error{199: nil, 200: nil, 201: errScopedAdmission}},
		{name: "scoped_admission_read_until_inclusive", build: qualClaudeSP224ScopedRule("read"), rebind: true, upper: true,
			times: map[uint64]error{199: nil, 200: nil, 201: errScopedAdmission}, readOnly: true},
		// governedActionRecords/governedActionTime: proposal geometry at the
		// proposing header (earliest 105 >= at+5, until 120 <= at+20).
		{name: "gas_proposal_geometry", build: qualClaudeSP224GASRule("propose"), rebind: true, upper: true,
			times: map[uint64]error{99: errGovernedActionTime, 100: nil, 101: errGovernedActionTime}},
		// mayStart: timelock 105 inclusive, window end 120 exclusive.
		{name: "gas_authorize_window", build: qualClaudeSP224GASRule("authorize"), rebind: true, upper: true, producer: 105,
			times: map[uint64]error{104: errGovernedActionTime, 105: nil, 106: nil, 119: nil, 120: errGovernedActionTime, 121: errGovernedActionTime}},
		{name: "gas_start_window", build: qualClaudeSP224GASRule("start"), rebind: true, upper: true, producer: 119,
			times: map[uint64]error{104: errGovernedActionTime, 105: nil, 106: nil, 119: nil, 120: errGovernedActionTime, 121: errGovernedActionTime}},
		// EXPIRED cleanup only from the window end on.
		{name: "gas_cleanup_expired_from_window_end", build: qualClaudeSP224GASRule("cleanup"), rebind: true, producer: 120,
			times: map[uint64]error{119: errGovernedActionTime, 120: nil, 121: nil}},
		// F06 on the source shard: debit while t < E = 112; EXPIRED closure from t >= E.
		{name: "f06_consume_before_expiry_exclusive", build: qualClaudeSP224F06Rule("consume"), rebind: true, upper: true, producer: 111,
			times: map[uint64]error{110: nil, 111: nil, 112: errSourceGrant, 113: errSourceGrant}},
		{name: "f06_close_expired_from_expiry", build: qualClaudeSP224F06Rule("close_expired"), rebind: true, producer: 112,
			times: map[uint64]error{111: errSourceGrant, 112: nil, 113: nil}},
		// Scoped authority certificates 100..120 inclusive (authoritySignatures).
		{name: "authority_certificate_inclusive", build: qualClaudeSP224AuthorityRule(false), rebind: true, upper: true, producer: 110,
			times: map[uint64]error{99: errInvalidAuthoritySignatures, 100: nil, 101: nil, 119: nil, 120: nil, 121: errInvalidAuthoritySignatures}, readOnly: true},
		// Authorisation start window 105 inclusive to 120 exclusive.
		{name: "authority_authorize_start_window", build: qualClaudeSP224AuthorityRule(true), rebind: true, upper: true, producer: 110,
			times: map[uint64]error{104: errGovernedActionTime, 105: nil, 106: nil, 119: nil, 120: errGovernedActionTime, 121: errGovernedActionTime}, readOnly: true},
		// Registration OPEN intent valid through its expiry inclusive (own
		// lookup): the fixture's expiry 1, and expiry 50, which leaves valid
		// typed times before the bound.
		{name: "registration_creation_intent_inclusive", upper: true, rebind: true, fixedEpoch: true,
			build: qualClaudeSP224RegistrationRule("creation", 1),
			times: map[uint64]error{1: nil, 2: errInvalidRegistrationRecord}},
		{name: "registration_creation_intent_inclusive_expiry_50", upper: true, rebind: true, fixedEpoch: true,
			build: qualClaudeSP224RegistrationRule("creation", 50),
			times: map[uint64]error{1: nil, 49: nil, 50: nil, 51: errInvalidRegistrationRecord, 52: errInvalidRegistrationRecord}},
		{name: "registration_retain_intent_inclusive", upper: true, rebind: true, fixedEpoch: true,
			build: qualClaudeSP224RegistrationRule("retain_intent", 1),
			times: map[uint64]error{1: nil, 2: errInvalidRegistrationRecord}},
		{name: "registration_retain_intent_inclusive_expiry_50", upper: true, rebind: true, fixedEpoch: true,
			build: qualClaudeSP224RegistrationRule("retain_intent", 50),
			times: map[uint64]error{1: nil, 49: nil, 50: nil, 51: errInvalidRegistrationRecord, 52: errInvalidRegistrationRecord}},
		// Bootstrap certificate window 10..90 inclusive.
		{name: "bootstrap_proof_window_inclusive", upper: true, rebind: true, fixedEpoch: true, readOnly: true, noContext: errInvalidRegistrationRecord,
			build: qualClaudeSP224BootstrapRule,
			times: map[uint64]error{9: errInvalidRegistrationRecord, 10: nil, 11: nil, 89: nil, 90: nil, 91: errInvalidRegistrationRecord}},
	}
}

func qualClaudeSP224Sorted(times map[uint64]error) []uint64 {
	out := make([]uint64, 0, len(times))
	for at := range times {
		out = append(out, at)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// qualClaudeSP224Run evaluates one header at time at on the consumer's hook
// and runs the operation with the hook's context. Refusal (and, for a
// read-only rule, acceptance) leaves state.
func qualClaudeSP224Run(t *testing.T, c *qualSP224Consumer, at uint64, readOnly bool) error {
	t.Helper()
	context, end, err := qualSP224Begin(t, c.hook, c.headerAt(at))
	require.NoError(t, err)
	defer end()
	return qualClaudeSP224Outcome(t, c, context, readOnly)
}

func qualClaudeSP224Expect(t *testing.T, want, got error) {
	t.Helper()
	if want == nil {
		require.NoError(t, got)
		return
	}
	require.ErrorIs(t, got, want)
}

func TestQualClaudeSP224ConsumerRuleFromTheNativeHeaderTime(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	for _, rule := range qualClaudeSP224Rules() {
		for _, at := range qualClaudeSP224Sorted(rule.times) {
			want := rule.times[at]
			t.Run(fmt.Sprintf("%s/%d", rule.name, at), func(t *testing.T) {
				require.Greater(t, now, at, "premise: every tested header time is far below the wall clock")
				c, _ := rule.build(t, qualClaudeSP224HookInputs{}, at)
				qualClaudeSP224Expect(t, want, qualClaudeSP224Run(t, c, at, rule.readOnly))
			})
		}
		if !rule.upper {
			continue
		}
		// A header carrying the wall clock's time gets the decision of that
		// header value, the same as the last tested time after the upper bound.
		times := qualClaudeSP224Sorted(rule.times)
		last := times[len(times)-1]
		t.Run(rule.name+"/header_at_wall_clock", func(t *testing.T) {
			require.Error(t, rule.times[last], "premise: the last tested time is after the upper bound")
			c, _ := rule.build(t, qualClaudeSP224HookInputs{}, now)
			qualClaudeSP224Expect(t, rule.times[last], qualClaudeSP224Run(t, c, now, rule.readOnly))
		})
	}
}

func TestQualClaudeSP224ConsumerIgnoresEveryOtherHookTime(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	for _, rule := range qualClaudeSP224Rules() {
		if !rule.rebind {
			continue
		}
		times := qualClaudeSP224Sorted(rule.times)
		for _, at := range times {
			// Every other tested time, plus the wall clock: at least one of
			// them carries the opposite decision.
			others := []uint64{now}
			for _, other := range times {
				if other != at {
					others = append(others, other)
				}
			}
			for _, other := range others {
				want := rule.times[at]
				t.Run(fmt.Sprintf("%s/header_%d/other_%d", rule.name, at, other), func(t *testing.T) {
					c, _ := rule.build(t, qualClaudeSP224HookInputs{otherTime: other}, at)
					hook := c.hook
					// Premise: the other times are what the hook's ordinary
					// accessors and its round handler report.
					require.Equal(t, other, hook.EpochStartBlockTimeStampMs())
					require.Equal(t, other, hook.LastTimeStampMs())
					require.EqualValues(t, other, hook.RoundTime(), "round duration in ms from the round handler")
					rounds := qualClaudeSP224Rounds(t, hook)
					require.EqualValues(t, other, rounds.TimeStamp().UnixMilli())
					require.Equal(t, other, rounds.GetTimeStampForRound(30))
					qualClaudeSP224Expect(t, want, qualClaudeSP224Run(t, c, at, rule.readOnly))
				})
			}
		}
	}
}

func TestQualClaudeSP224ConsumerRefusesWithoutItsProducer(t *testing.T) {
	for _, rule := range qualClaudeSP224Rules() {
		if rule.producer == 0 {
			continue
		}
		require.NoError(t, rule.times[rule.producer], "premise: the producer cases run at an admitted time")
		t.Run(rule.name+"/control", func(t *testing.T) {
			c, breaks := rule.build(t, qualClaudeSP224HookInputs{}, rule.producer)
			require.NotEmpty(t, breaks)
			require.NoError(t, qualClaudeSP224Run(t, c, rule.producer, rule.readOnly))
		})
		_, names := rule.build(t, qualClaudeSP224HookInputs{}, rule.producer)
		for name := range names {
			t.Run(rule.name+"/"+name, func(t *testing.T) {
				c, breaks := rule.build(t, qualClaudeSP224HookInputs{}, rule.producer)
				breaks[name].apply()
				qualClaudeSP224Expect(t, breaks[name].want, qualClaudeSP224Run(t, c, rule.producer, rule.readOnly))
			})
		}
	}
	// A consumer cannot be constructed without its producer host at all.
	t.Run("constructors_refuse_an_absent_host", func(t *testing.T) {
		store := qualRegistrationStore(t, 0)
		boundary, err := NewRollbackContainment(store)
		require.NoError(t, err)
		hook := qualClaudeSP224Hook(t, store, 1, qualClaudeSP224HookInputs{})
		_, err = newSourceGrantRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 1, nil, hook)
		require.ErrorIs(t, err, errSourceGrant)
		meta := qualClaudeSP224Hook(t, store, core.MetachainShardId, qualClaudeSP224HookInputs{})
		_, err = newGovernedActionRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("n"), 4, 2, 2, nil, meta)
		require.ErrorIs(t, err, errGovernedActionRecord)
		_, err = newScopedAdmissionRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), []byte("fixture-domain"),
			scopedAdmissionLimits{4096, 100, 1 << 20, 100}, nil, meta)
		require.ErrorIs(t, err, errScopedAdmission)
		// Controls: the same constructors with their synthetic hosts succeed.
		_, err = newSourceGrantRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 1,
			&qualSourceGrantHost{t: t, store: store}, hook)
		require.NoError(t, err)
		_, err = newGovernedActionRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("n"), 4, 2, 2,
			&qualGovernedActionHost{store: store}, meta)
		require.NoError(t, err)
		_, err = newScopedAdmissionRecords(store, boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), []byte("fixture-domain"),
			scopedAdmissionLimits{4096, 100, 1 << 20, 100}, &qualScopedMandates{t: t}, meta)
		require.NoError(t, err)
	})
}

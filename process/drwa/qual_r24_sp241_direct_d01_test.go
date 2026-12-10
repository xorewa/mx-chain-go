package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Reuse the O255 public specimen, not generated replacement rosters. The
// surrounding CEB, local deployment and applied-plane observations are
// labelled synthetic test inputs from the existing holder world.
func qualR24SelectedD01CEB(t *testing.T, origin []byte) *sp238CEB {
	t.Helper()
	raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var public map[string]string
	require.NoError(t, json.Unmarshal(raw, &public))
	decode := func(name string) []byte {
		value, e := hex.DecodeString(public[name])
		require.NoError(t, e)
		return value
	}
	codec := sp238CEBCodec(t)
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	refs := make([]cebAuthority, 0, 2)
	materials := make(map[string][]byte)
	for _, name := range []string{"cda", "fca"} {
		body, e := bodies.decode(decode(name))
		require.NoError(t, e)
		refs = append(refs, cebAuthority{body.role, body.id, binary.BigEndian.Uint64(body.version), body.hash})
		materials[cebAuthorityKind+string(body.role)], e = codec.frame([]byte(authorityBodyHashTag), body.raw)
		require.NoError(t, e)
	}
	manifest := decode("manifest")
	materials[cebManifestKind] = manifest
	coord := sp238SCoordinator(t, core.MetachainShardId)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.programID = []byte(syntheticC01Programme)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(origin), coord.ComputeId(origin)
		b.authorities = append(b.authorities, refs...)
		b.manifest = LocalDependencyReference{[]byte(cebManifestKind), []byte(syntheticC01ManifestID), []byte{1}, codec.hasher.Compute(string(manifest))}
		b.transferMode, b.capabilityMatrix, b.eligibilityPolicy = fields.transferMode, fields.capabilityMatrix, fields.eligibilityPolicy
	})
	for i, ref := range ceb.references {
		if m, ok := materials[string(ref.Kind)]; ok {
			ceb.materials[i] = m
		}
	}
	return ceb
}

func qualR24D01ConsumerWorld(t *testing.T, class HolderDecisionClass) (*claudeHolderWorld, *HeaderTimeContext, HolderDecisionRequest, *syntheticHolderNativePolicy) {
	t.Helper()
	c := newClaudeHolderWorldWithOrigin(t, 0, true, nil, true)
	req := c.w.request(1)
	req.Class = class
	req.Body = claudeHolderDecisionBody(t, c.codec, req, 0, 0, 8000)
	// No actual selected private-key proof is supplied. The D01 gate is
	// before certificate verification; the request must refuse there.
	req.Certificate = []byte("labelled synthetic unavailable certificate")
	key, err := HolderDecisionKey(class, req.Token, req.Holder)
	require.NoError(t, err)
	profile, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.history.first[string(profile)], c.history.first[string(key)] = true, true
	ctx := c.open(c.n.next(false))
	t.Cleanup(func() { c.clock.End(ctx); c.n.revert() })
	require.NoError(t, c.a.BindNativeCurrentControl(c.w.setup))
	owner, ok := c.writer.decision.owner().(*holderNativeClassOwner)
	require.True(t, ok)
	policy, ok := owner.policy.(*syntheticHolderNativePolicy)
	require.True(t, ok)
	require.NotNil(t, policy.enrollment)
	require.Same(t, c.a.args.Dependencies, policy.enrollment.gate)
	require.Same(t, c.writer.decision, c.n.imp.args.Classes[HolderDecisionKeyPrefix])
	return c, ctx, req, policy
}

func qualR24NoHolderMutation(t *testing.T, c *claudeHolderWorld, expected error, run func() error) {
	t.Helper()
	root, journal := qualSP224State(t, c.n.store)
	require.ErrorIs(t, run(), expected)
	after, entries := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, entries)
	require.Empty(t, c.n.imp.records.boundary.outputs)
}

// Actual current CEB, native registered holder class and D01 producer join.
// Missing enrollment must not be mistaken for a successful appointment by
// either of the two holder-decision classes.
func TestQualR24SP241D01SelectedAdmissionSYNTHETIC(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			c, ctx, req, policy := qualR24D01ConsumerWorld(t, class)
			current, dep, err := c.a.args.Dependencies.verifiedCurrentEpoch(req.Token, req.CEBEpoch)
			require.NoError(t, err)
			binding, err := c.a.nativeCurrentBinding(c.a.inputs(), ctx, current, dep)
			require.NoError(t, err)
			scope, data, err := policy.readSelectedC01Scope(binding)
			require.NoError(t, err)
			require.Equal(t, selectedC01PolicyData(), *data)
			require.True(t, selectedC01ScopeData(scope))
			require.Equal(t, d01HolderCurrentizationClass, d01ClassForShard(binding.Shard))
			require.Equal(t, d01HolderEnrollmentClass, d01ClassForShard(core.MetachainShardId))
			qualR24NoHolderMutation(t, c, errD01Enrollment, func() error {
				view, e := c.a.Admit(req)
				require.Equal(t, HolderDecisionView{}, view)
				return e
			})
			require.Equal(t, binding, c.plane.last)
		})
	}
}

// Same evaluated native parent and selected CEB: the independent applied
// plane is checked before enrollment, and its refusal is not normalized
// into a successful or default plane.
func TestQualR24SP241D01AppliedPlaneSYNTHETIC(t *testing.T) {
	c, ctx, req, policy := qualR24D01ConsumerWorld(t, HolderEligibilityDecision)
	current, dep, err := c.a.args.Dependencies.verifiedCurrentEpoch(req.Token, req.CEBEpoch)
	require.NoError(t, err)
	binding, err := c.a.verifyNativeHolderPlane(c.a.inputs(), ctx, req.Token, req.CEBEpoch, current.hash, dep, current)
	require.NoError(t, err) // existing labelled local applied-plane fixture only
	scope, _, err := policy.readSelectedC01Scope(binding)
	require.NoError(t, err)
	qualR24NoHolderMutation(t, c, errD01Enrollment, func() error {
		return policy.VerifyCurrentHolderEnrollment(ctx, scope)
	})
	c.plane.err = f2PlaneUnavailable
	qualR24NoHolderMutation(t, c, f2PlaneUnavailable, func() error {
		view, e := c.a.Admit(req)
		require.Equal(t, HolderDecisionView{}, view)
		return e
	})
	c.plane.err = nil
	qualR24NoHolderMutation(t, c, errD01Enrollment, func() error {
		view, e := c.a.Admit(req)
		require.Equal(t, HolderDecisionView{}, view)
		return e
	})
}

// The native holder pending/final writer cannot create a profile or
// decision without enrolled material, and generic staging cannot install
// either selected D01 class in an unfunded importer.
func TestQualR24SP241D01PendingFinalSYNTHETIC(t *testing.T) {
	c, ctx, req, policy := qualR24D01ConsumerWorld(t, HolderEligibilityDecision)
	charge := func(uint64) error {
		t.Error("refusal must not charge")
		return ErrHolderDecisionAdmission
	}
	original := claudeHolderSyntheticOriginal(c)
	qualR24NoHolderMutation(t, c, errD01Enrollment, func() error {
		draft, e := c.stageAndComplete(req, original, charge)
		require.Nil(t, draft)
		return e
	})
	require.Zero(t, original.terminals)
	key, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	profile, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	for _, item := range [][]byte{key, profile} {
		pendingKey, err := c.n.imp.records.key("pending", item)
		require.NoError(t, err)
		pending, err := c.n.imp.records.read(pendingKey)
		require.NoError(t, err)
		require.Empty(t, pending)
		raw, digest, err := c.n.imp.Final(item)
		require.NoError(t, err)
		require.Empty(t, raw)
		require.Empty(t, digest)
	}
	qualR24NoHolderMutation(t, c, ErrHolderDecisionAdmission, func() error {
		got, e := c.a.readCurrentFinalDecision(c.n.imp, ctx, req.Class, req.Token, req.Holder, req.CEBEpoch)
		require.Equal(t, holderDecisionRecord{}, got)
		return e
	})
	current, dep, err := c.a.args.Dependencies.verifiedCurrentEpoch(req.Token, req.CEBEpoch)
	require.NoError(t, err)
	binding, err := c.a.nativeCurrentBinding(c.a.inputs(), ctx, current, dep)
	require.NoError(t, err)
	scope, _, err := policy.readSelectedC01Scope(binding)
	require.NoError(t, err)
	enrollmentKey := policy.enrollment.enrollmentKey(scope.scope)
	require.True(t, bytes.HasPrefix(enrollmentKey, []byte(d01HolderEnrollmentClass)))
	require.NotContains(t, c.n.imp.args.Classes, d01HolderEnrollmentClass)
	require.NotContains(t, c.n.imp.args.Classes, d01HolderCurrentizationClass)
	// Neither selected class is published in this unfunded native owner.
	for _, logicalKey := range [][]byte{enrollmentKey, append([]byte(d01HolderCurrentizationClass), c.a.codec.hasher.Compute("labelled synthetic currentization identity")...)} {
		qualR24NoHolderMutation(t, c, ErrFinalityImport, func() error {
			return c.n.imp.Stage(logicalKey, 0, nil, []byte("unavailable D01 record"), charge)
		})
		pendingKey, err := c.n.imp.records.key("pending", logicalKey)
		require.NoError(t, err)
		pending, err := c.n.imp.records.read(pendingKey)
		require.NoError(t, err)
		require.Empty(t, pending)
	}
}

// Native original, CAS and evaluated lifetime remain exact while the
// enrollment source is held. No stale operation gets a terminal refresh.
func TestQualR24SP241D01OwningLifecycleSYNTHETIC(t *testing.T) {
	c, ctx, req, _ := qualR24D01ConsumerWorld(t, HolderEligibilityDecision)
	run := func(input HolderDecisionRequest, expected error) {
		t.Helper()
		original := claudeHolderSyntheticOriginal(c)
		qualR24NoHolderMutation(t, c, expected, func() error {
			return c.n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				op.holderSuccessOriginal = original
				output, err := c.writer.StageOwned(op, input, func(uint64) error {
					t.Error("refusal must not charge")
					return ErrHolderDecisionAdmission
				})
				require.Nil(t, output)
				require.Nil(t, op.holderSuccessDraft)
				return nil, err
			})
		})
		require.Zero(t, original.terminals)
	}
	// An otherwise current request reaches the exact missing D01 refusal.
	run(req, errD01Enrollment)
	stale := req
	stale.Predecessor = c.a.codec.hasher.Compute("labelled synthetic noncurrent predecessor")
	run(stale, ErrHolderDecisionAdmission)
	// Restore original CAS, and repeat with the same current header.
	run(req, errD01Enrollment)
	c.clock.End(ctx)
	run(req, ErrInactiveHeaderTime)
}

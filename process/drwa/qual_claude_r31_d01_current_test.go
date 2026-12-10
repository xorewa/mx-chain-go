package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// qualClaudeR31D01CurrentWorld retains a real enrollment, installs the
// existing native CEB fixture and builds the statement with the real
// currentization producer. The local state is NOT canonical finality
// evidence and the recorder is NOT a canonical source.
func qualClaudeR31D01CurrentWorld(t *testing.T) (*qualClaudeR31D01World, HolderAppliedPlaneBinding, []byte) {
	t.Helper()
	programme := "synthetic-sp2-03-programme-1"
	w := qualClaudeR31D01NewWorld(t, programme)
	body, cdaRaw, fcaRaw := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
	require.NoError(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, w.producer.retainEnrollment(op, w.ctx, cdaRaw, fcaRaw, proof, pc, pf)
	}))
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)

	refs := []cebAuthority{holderEnrollmentReference(body.cda), holderEnrollmentReference(body.fca)}
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.programID = []byte(programme)
		b.authorities = append(b.authorities, refs...)
		b.holderFactorProfile = []byte("claude r31 labelled test profile")
		b.eligibilityPolicy = []byte("claude r31 labelled test eligibility")
		b.financialCrimePolicy = []byte("claude r31 labelled test crime")
		b.travelRule = []byte("claude r31 labelled test travel rule")
	})
	for j, ref := range ceb.references {
		switch string(ref.Kind) {
		case cebAuthorityKind + scopedCDA:
			ceb.materials[j] = qualRecordFrame([]byte(authorityBodyHashTag), cdaRaw)
		case cebAuthorityKind + scopedFCA:
			ceb.materials[j] = qualRecordFrame([]byte(authorityBodyHashTag), fcaRaw)
		}
	}
	ceb.install(t, w.gate, -1)
	_, err = w.store.Commit()
	require.NoError(t, err)
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(t, err)
	w.producer.boundary = w.boundary

	h := func(s string) []byte { return sp226Hash([]byte("claude r31 test-only " + s)) }
	b := HolderAppliedPlaneBinding{Token: ceb.body.token, CEBEpoch: 1, Shard: core.MetachainShardId,
		NetworkDomain: w.domain, CEBHash: ceb.hash, DependencyHash: ceb.commitment(t),
		ActivationIntent: h("intent"), ActivationCommitment: h("activation"), Predecessor: h("parent"), PredecessorRoot: h("root")}
	binding := holderCurrentEnrollmentBinding{
		scope: body.scope, owner: w.account, programme: []byte(programme), cda: refs[0], fca: refs[1], control: b,
		policy: holderCurrentPolicyMaterial{ceb.body.holderFactorProfile, ceb.body.eligibilityPolicy, ceb.body.financialCrimePolicy, ceb.body.travelRule},
	}
	_, statement, err := w.producer.currentStatement(binding)
	require.NoError(t, err)
	return w, b, statement
}

// Refusals of malformed bindings, bounds and statement fields in
// VerifyD01CurrentEffectivity. Each case changes one input of an otherwise
// accepted call (control), and keeps every other conjunct satisfied, so only
// the named guard can refuse. A refusal also never reaches the recorder.
func TestQualClaudeR31D01CurrentEffectivityRefusals(t *testing.T) {
	w, b, statement := qualClaudeR31D01CurrentWorld(t)
	c := w.c
	evidence := []byte("claude r31 test-only currentization evidence")
	fields, err := c.unframeBatch(true, statement, 8)
	require.NoError(t, err)
	require.Equal(t, statement, qualRecordFrame(fields...), "independent encoding of the producer statement")
	identity, err := c.frameBatch(true, b.Token, certificateNumber(b.CEBEpoch))
	require.NoError(t, err)
	require.Equal(t, identity, qualRecordFrame(b.Token, certificateNumber(b.CEBEpoch)))
	require.Equal(t, identity, fields[2])

	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence), "control: the exact inputs are accepted")
	require.Equal(t, 1, w.current.calls)
	require.Equal(t, statement, w.current.request.Statement)
	require.Equal(t, evidence, w.current.request.Evidence)

	short := func(v []byte) []byte { return bytes.Clone(v[:len(v)-1]) }
	other := func(s string) []byte { return sp226Hash([]byte("claude r31 test-only different " + s)) }
	for _, tc := range []struct {
		name     string
		binding  func(*HolderAppliedPlaneBinding)
		field    func([][]byte, HolderAppliedPlaneBinding)
		evidence []byte
	}{
		{name: "D01-38_predecessor_length", binding: func(v *HolderAppliedPlaneBinding) { v.Predecessor = short(v.Predecessor) }},
		{name: "D01-40_ceb_hash_length", binding: func(v *HolderAppliedPlaneBinding) { v.CEBHash = short(v.CEBHash) },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) { f[3] = bytes.Clone(v.CEBHash) }},
		{name: "D01-41_dependency_hash_length", binding: func(v *HolderAppliedPlaneBinding) { v.DependencyHash = short(v.DependencyHash) },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) { f[4] = bytes.Clone(v.DependencyHash) }},
		{name: "D01-42_activation_intent_length", binding: func(v *HolderAppliedPlaneBinding) { v.ActivationIntent = short(v.ActivationIntent) },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) { f[5] = bytes.Clone(v.ActivationIntent) }},
		{name: "D01-43_activation_commitment_length", binding: func(v *HolderAppliedPlaneBinding) { v.ActivationCommitment = short(v.ActivationCommitment) },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) { f[6] = bytes.Clone(v.ActivationCommitment) }},
		{name: "D01-44_empty_token", binding: func(v *HolderAppliedPlaneBinding) { v.Token = []byte{} },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) {
				f[2] = qualRecordFrame(v.Token, certificateNumber(v.CEBEpoch))
			}},
		{name: "D01-45_zero_ceb_epoch", binding: func(v *HolderAppliedPlaneBinding) { v.CEBEpoch = 0 },
			field: func(f [][]byte, v HolderAppliedPlaneBinding) {
				f[2] = qualRecordFrame(v.Token, certificateNumber(v.CEBEpoch))
			}},
		{name: "D01-47_evidence_over_record_bound", evidence: bytes.Repeat([]byte{0x5a}, c.maxBytes+1)},
		{name: "D01-50_statement_tag", field: func(f [][]byte, _ HolderAppliedPlaneBinding) { f[0] = []byte(d01EnrollmentTag) }},
		{name: "D01-51_statement_ceb_hash", field: func(f [][]byte, _ HolderAppliedPlaneBinding) { f[3] = other("ceb hash") }},
		{name: "D01-52_statement_dependency_hash", field: func(f [][]byte, _ HolderAppliedPlaneBinding) { f[4] = other("dependency hash") }},
		{name: "D01-54_statement_activation_commitment", field: func(f [][]byte, _ HolderAppliedPlaneBinding) { f[6] = other("activation commitment") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := b.clone()
			if tc.binding != nil {
				tc.binding(&v)
			}
			modified := append([][]byte(nil), fields...)
			if tc.field != nil {
				tc.field(modified, v)
			}
			if tc.name == "D01-44_empty_token" || tc.name == "D01-45_zero_ceb_epoch" {
				// The production identity encoding of the changed binding.
				encoded, err := c.frameBatch(true, v.Token, certificateNumber(v.CEBEpoch))
				require.NoError(t, err)
				require.Equal(t, encoded, modified[2])
			}
			ev := evidence
			if tc.evidence != nil {
				ev = tc.evidence
			}
			s := qualRecordFrame(modified...)
			calls := w.current.calls
			require.ErrorIs(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, v, s, ev), errD01Enrollment)
			require.Equal(t, calls, w.current.calls, "refused before the currentization source")
		})
	}
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence), "control after the refusals")
}

// D01-48: evidence of exactly the record bound is within it. The call reaches
// the (test-only) currentization source with that exact evidence.
func TestQualClaudeR31D01CurrentEvidenceBoundIsInclusive(t *testing.T) {
	w, b, statement := qualClaudeR31D01CurrentWorld(t)
	evidence := bytes.Repeat([]byte{0x5a}, w.c.maxBytes)
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence))
	require.Equal(t, 1, w.current.calls)
	require.Equal(t, evidence, w.current.request.Evidence)
	require.ErrorIs(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, append(evidence, 0x5a)), errD01Enrollment)
	require.Equal(t, 1, w.current.calls)
}

// D01-65: the currentization source is consulted in the current context and
// the evaluated context then changes before the owner returns. Only the final
// re-check at d01EnrollmentAssessment.go:185 can refuse.
func TestQualClaudeR31D01CurrentFinalContextRecheck(t *testing.T) {
	w, b, statement := qualClaudeR31D01CurrentWorld(t)
	evidence := []byte("claude r31 test-only currentization evidence")
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence), "control: a stable context is accepted")
	w.current.during = func() { w.invalidateContext(t) }
	require.ErrorIs(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence), errD01Enrollment)
	require.Equal(t, 2, w.current.calls, "every earlier check passed and the source was consulted")
	w.current.during = nil
	w.refreshContext(t)
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence), "control in the next context")
}

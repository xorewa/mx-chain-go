package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 63 (Lane H's measured pre-check of 2e83e69279), test only.
//
// (1) The admission's read-only check (checkAdmitUnderPurposeHead, owner
// decision 77 rule A) on an ADMISSIBLE decision writes nothing: called inside
// the lease's own call with the decision's own mandate, it admits, and the
// store's root and journal are as before - compared before any revert. (M5,
// dropping retainAdmissionWith's `if !apply { return nil }`, survived every
// earlier test because the owned write then saw an exact repeat.)
func TestQualSP238TheAdmissionsReadOnlyCheckOfAnAdmissibleDecisionWritesNothing(t *testing.T) {
	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	a.arm(3000000)
	run := a.w.candidate.operations.run[AdmissionDecisionFunctionName]
	checked := false
	a.w.candidate.operations.run[AdmissionDecisionFunctionName] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		g := a.w.candidate.ingress
		records, err := newScopedAdmissionRecords(call.Accounts, call.Boundary, g.args.Marshaller, g.args.Hasher, []byte(sp238Domain),
			scopedAdmissionLimits{recordBytes: g.args.RecordBytes, records: g.args.Limits.Records, retainedBytes: g.args.Limits.RetainedBytes,
				newRecordsPerEpoch: g.args.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, call.Headers)
		require.NoError(t, err)
		bodies, err := newAuthorityBodyCodec(records.codec, authorityBodyBounds{g.args.RecordBytes, g.args.FieldBytes, g.args.RoleBytes, g.args.MaxMembers})
		require.NoError(t, err)
		raw := call.Input.Arguments[5]
		limits := scopedAuthorityLimits{members: uint64(g.args.MaxMembers), proofs: 1, bytes: uint64(g.args.RecordBytes), lifetime: 100}
		proof, err := decodeScopedAuthorityProof(records.codec, limits, raw, scopedAuthorityRequirement{scopedIPAA, "admission", scopedCurrent})
		require.NoError(t, err)
		d := scopedAdmissionDecision{owner: a.ctx.scopeOwner, program: a.ctx.programme, issuer: a.ctx.issuer, version: a.version,
			commitment: a.commitment, authority: a.outerAdmission(), validUntil: HeaderMilliseconds(a.validUntil)}
		records.mandates = &admissionDecisionMandate{source: call.Headers, codec: records.codec, limits: limits,
			reader: &admissionDecisionView{records: records, bodies: bodies, context: call.Context, role: g.args.AdmissionRole, caller: a.ctx.issuer},
			domain: []byte(sp238Domain), id: a.id(), issuer: a.ctx.issuer, proofs: []scopedAuthorityProof{proof}}

		root, err := a.w.store.RootHash()
		require.NoError(t, err)
		journal := a.w.store.JournalLen()
		require.NoError(t, records.checkAdmitUnderPurposeHead(call.Context, d, raw), "the decision is admissible")
		after, err := a.w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after, "the read-only check wrote nothing (root)")
		require.Equal(t, journal, a.w.store.JournalLen(), "the read-only check wrote nothing (journal)")
		require.Empty(t, a.decision(), "no decision record")
		checked = true
		return run(call)
	}
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the operation itself then records the decision")
	require.True(t, checked)
	require.Equal(t, a.body(), a.decision())
}

// (2) The experimental row's plan (scopedAuthorityPlan, scopedAdmissionDecisionRecord)
// requires the issuer's key in the view: with it, one certificate of kind
// "admission" of the current admission set; without it, refused. (M6, dropping
// `len(v.nativeIssuerKey) == 0`, is equivalent in today's product - the only
// reader always sets the key - and is pinned here.)
func TestQualSP238TheAdmissionRowsPlanRequiresTheIssuersKey(t *testing.T) {
	issuer := bytes.Repeat([]byte{3}, 32)
	owner := bytes.Repeat([]byte{1}, 32)
	domain := []byte(sp238Domain)
	scope := qualRecordFrame(domain, owner, []byte("program"))
	r := scopedAuthorityRequest{use: scopedAdmissionDecisionRecord, phase: scopedDirect, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: domain, scope: scope, subject: []byte("decision"), action: []byte("decision"), owner: issuer, digest: []byte("digest")}
	view := func() scopedAuthorityView {
		return scopedAuthorityView{request: r, nativeAuthentication: issuer, nativeActor: issuer, issuerIdentity: issuer, nativeIssuerKey: issuer,
			scopeAppointment: &scopedAppointmentContext{owner: owner, scope: scope, domain: domain}}
	}
	proofs, _, err := scopedAuthorityPlan(r, view())
	require.NoError(t, err, "control")
	require.Equal(t, []scopedAuthorityRequirement{{scopedIPAA, "admission", scopedCurrent}}, proofs)
	for label, change := range map[string]func(v *scopedAuthorityView){
		"no issuer key":            func(v *scopedAuthorityView) { v.nativeIssuerKey = nil },
		"no native authentication": func(v *scopedAuthorityView) { v.nativeAuthentication = nil },
		"the scope unappointed": func(v *scopedAuthorityView) {
			c := *v.scopeAppointment
			c.unappointed = true
			v.scopeAppointment = &c
		},
		"the issuer is the scope owner":  func(v *scopedAuthorityView) { v.issuerIdentity, v.nativeActor = owner, owner },
		"an actor other than the issuer": func(v *scopedAuthorityView) { v.nativeActor = bytes.Repeat([]byte{9}, 32) },
	} {
		v := view()
		change(&v)
		_, _, planErr := scopedAuthorityPlan(r, v)
		require.ErrorIs(t, planErr, errInvalidAuthoritySignatures, label)
	}
	other := r
	other.phase = scopedPropose
	_, _, err = scopedAuthorityPlan(other, view())
	require.ErrorIs(t, err, errInvalidAuthoritySignatures, "another phase")
}

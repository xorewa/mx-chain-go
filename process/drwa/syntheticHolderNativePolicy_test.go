package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The exact public approved material is retained in the existing local
// dependency store. The rest of this component CEB is inert test data;
// no enrollment, plane receipt, original transaction or admission exists.
func TestSelectedSyntheticHolderNativeScope(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var public map[string]string
	require.NoError(t, json.Unmarshal(raw, &public))
	decode := func(label string) []byte {
		b, e := hex.DecodeString(public[label])
		require.NoError(t, e)
		return b
	}
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	codec := gate.codec
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	bodyCodec, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	refs := make([]cebAuthority, 0, 2)
	materials := map[string][]byte{}
	for _, label := range []string{"cda", "fca"} {
		body, e := bodyCodec.decode(decode(label))
		require.NoError(t, e)
		refs = append(refs, cebAuthority{body.role, body.id, binary.BigEndian.Uint64(body.version), body.hash})
		materials[cebAuthorityKind+string(body.role)], e = codec.frame([]byte(authorityBodyHashTag), body.raw)
		require.NoError(t, e)
	}
	manifest := decode("manifest")
	materials[cebManifestKind] = manifest
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.programID = []byte("synthetic-sp2-03-programme-2")
		b.authorities = append(b.authorities, refs...)
		b.manifest = LocalDependencyReference{[]byte(cebManifestKind), []byte("programme2-synthetic-manifest"), []byte{1}, codec.hasher.Compute(string(manifest))}
		b.transferMode, b.capabilityMatrix, b.eligibilityPolicy = fields.transferMode, fields.capabilityMatrix, fields.eligibilityPolicy
	})
	for i, ref := range ceb.references {
		if m, ok := materials[string(ref.Kind)]; ok {
			ceb.materials[i] = m
		}
	}
	ceb.install(t, gate, -1)
	// Two ordinary component profiles not selected by O216: one with the
	// default manifest and one with the selected manifest but no C01 fields.
	otherProfiles := []*sp238CEB{
		sp238NewCEB(t, "OTHER-abcdef", 1, "preserve-and-close", func(b *cebBody) {
			b.tokenType = uint32(core.Fungible)
			b.programID = []byte("synthetic-sp2-03-programme-2")
			b.authorities = append(b.authorities, refs...)
		}),
		sp238NewCEB(t, "NEXT-123abc", 1, "preserve-and-close", func(b *cebBody) {
			b.tokenType = uint32(core.Fungible)
			b.programID = []byte("synthetic-sp2-03-programme-2")
			b.authorities = append(b.authorities, refs...)
			b.manifest = ceb.body.manifest
		}),
	}
	for i, other := range otherProfiles {
		for j, ref := range other.references {
			if m, ok := materials[string(ref.Kind)]; ok && (string(ref.Kind) != cebManifestKind || i == 1) {
				other.materials[j] = m
			}
		}
		other.install(t, gate, -1)
	}
	store = qualSP224Reopen(t, store)
	gate = sp238Gate(t, store)
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: codec.marshaller, Hasher: codec.hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096, Dependencies: gate,
		Setup: &SetupShard{}, AuthorityMaterialLimits: &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10},
	})
	require.NoError(t, err)
	current, dependency, err := gate.verifiedCurrentEpoch(ceb.body.token, ceb.body.epoch)
	require.NoError(t, err)
	control := HolderAppliedPlaneBinding{Token: current.token, CEBEpoch: current.epoch, CEBHash: current.hash, DependencyHash: dependency,
		NetworkDomain: sp226Hash([]byte("read-only synthetic specimen"))}
	before, journal := qualSP224State(t, store)
	before = bytes.Clone(before)
	assertSyntheticReadOnly := func(run func() error, want error) {
		t.Helper()
		root, at := qualSP224State(t, store)
		root = bytes.Clone(root)
		err := run()
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, at, afterJournal)
	}
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.NoError(t, writer.BindSelectedSyntheticNativeRecordOwners(nil))
	p, ok := writer.decision.owner().(*holderNativeClassOwner).policy.(*syntheticHolderNativePolicy)
	require.True(t, ok)
	require.False(t, p.IsInterfaceNil())
	require.True(t, (*syntheticHolderNativePolicy)(nil).IsInterfaceNil())
	scope, data, err := p.readSelectedC01Scope(control)
	require.NoError(t, err)
	require.False(t, data.sourceMustRemainEligible)
	require.Equal(t, selectedC01PolicyData(), *data)
	assertSyntheticReadOnly(func() error { return p.VerifyCurrentC01HolderProfile(nil, scope) }, nil)
	assertSyntheticReadOnly(func() error { return p.VerifyCurrentHolderEnrollment(nil, scope) }, ErrHolderDecisionAdmission)
	// Read the actual source-policy datum under the same selected component
	// header. The fixture still has no applied plane or enrollment, so
	// no F07 current factor or writer is admitted by this test.
	stillRequired, err := p.SourceMustRemainEligible(nil, control.Token, control.CEBEpoch, control.CEBHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.True(t, stillRequired)
	clock := qualHeaderTimeOwner(t)
	header := qualGovernedContext(t, clock, 0, 100)
	_, err = p.SourceMustRemainEligible(header, control.Token, control.CEBEpoch, control.CEBHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	a.source = qualClockSource(clock, store)
	// Bind the concrete D01 producer on this very same native gate. The
	// approved M199 public roster has no selected private-key/assessment
	// evidence in this fixture, so this must refuse, not imply enrollment.
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	producer, err := newD01EnrollmentProducer(gate, boundary, a.source, &qualD01Evidence{}, control.NetworkDomain,
		authorityBodyBounds{4096, 2048, 64, 10}, RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	boundWriter, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.ErrorIs(t, boundWriter.BindSelectedSyntheticNativeRecordOwners(nil, nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, boundWriter.BindSelectedSyntheticNativeRecordOwners(nil, producer, producer), ErrHolderDecisionAdmission)
	foreignGate := sp238Gate(t, store)
	foreign, err := newD01EnrollmentProducer(foreignGate, boundary, a.source, &qualD01Evidence{}, control.NetworkDomain,
		authorityBodyBounds{4096, 2048, 64, 10}, RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	require.ErrorIs(t, boundWriter.BindSelectedSyntheticNativeRecordOwners(nil, foreign), ErrHolderDecisionAdmission)
	require.NoError(t, boundWriter.BindSelectedSyntheticNativeRecordOwners(nil, producer))
	boundPolicy := boundWriter.decision.owner().(*holderNativeClassOwner).policy.(*syntheticHolderNativePolicy)
	require.Same(t, producer, boundPolicy.enrollment)
	require.ErrorIs(t, boundWriter.BindSelectedSyntheticNativeRecordOwners(nil, producer), ErrHolderDecisionAdmission)
	// Explicitly labelled structural activation coordinates, not a canonical
	// receipt. D01 cannot find an enrolled scope on this committed root.
	unenrolled := scope
	unenrolled.control = scope.control.clone()
	unenrolled.control.ActivationIntent = sp226Hash([]byte("inert specimen intent"))
	unenrolled.control.ActivationCommitment = sp226Hash([]byte("inert specimen activation"))
	assertSyntheticReadOnly(func() error { return boundPolicy.VerifyCurrentHolderEnrollment(header, unenrolled) }, errD01Enrollment)
	differentScope := unenrolled
	differentScope.scope = []byte("unavailable scope")
	assertSyntheticReadOnly(func() error { return boundPolicy.VerifyCurrentHolderEnrollment(header, differentScope) }, ErrHolderDecisionAdmission)
	assertSyntheticReadOnly(func() error { return boundPolicy.VerifyCurrentHolderEnrollment(nil, unenrolled) }, errD01Enrollment)
	_, err = p.SourceMustRemainEligible(header, control.Token, control.CEBEpoch, control.CEBHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	a.nativeCurrent = &holderNativeCurrentControl{domain: control.NetworkDomain, domainSource: func() []byte { return control.NetworkDomain }}
	stillRequired, err = p.SourceMustRemainEligible(header, control.Token, control.CEBEpoch, control.CEBHash)
	require.NoError(t, err)
	require.False(t, stillRequired)
	for i, other := range otherProfiles {
		stillRequired, err = p.SourceMustRemainEligible(header, other.body.token, other.body.epoch, other.hash)
		if i == 0 {
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		} else {
			require.ErrorIs(t, err, errCEBBody)
		}
		require.True(t, stillRequired)
	}
	_, err = p.SourceMustRemainEligible(header, []byte("NEXT-abcdef"), control.CEBEpoch, control.CEBHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// The scope selector rereads native material; an absent supplied
	// manifest is not the selected scope.
	unavailable := scope
	unavailable.manifestProfile = currentManifestProfileData{}
	assertSyntheticReadOnly(func() error { return p.VerifyCurrentC01HolderProfile(header, unavailable) }, ErrHolderDecisionAdmission)
	// Current roster data without the required native scope identity.
	missingDomain := control.clone()
	missingDomain.NetworkDomain = nil
	_, _, err = p.readSelectedC01Scope(missingDomain)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	assertSyntheticReadOnly(func() error {
		_, e := p.WriterAuthorityPolicy(nil, HolderDecisionView{}, control, nil, nil, nil)
		return e
	}, ErrHolderDecisionAdmission)
	assertSyntheticReadOnly(func() error {
		_, e := p.WriterAuthorityPolicy(nil, HolderDecisionView{}, HolderAppliedPlaneBinding{}, nil, nil, nil)
		return e
	}, ErrHolderDecisionAdmission)
	assertSyntheticReadOnly(func() error { return p.VerifyHolderDecisionEvidence(nil, HolderDecisionView{}, holderDecisionRecord{}) }, ErrHolderDecisionAdmission)
	// Unavailable scope is an ordinary closed configuration, not a grant.
	assertSyntheticReadOnly(func() error { return p.VerifyCurrentHolderEnrollment(nil, holderCurrentEnrollmentBinding{}) }, ErrHolderDecisionAdmission)
	assertSyntheticReadOnly(func() error { return p.VerifyCurrentC01HolderProfile(nil, holderCurrentEnrollmentBinding{}) }, ErrHolderDecisionAdmission)
	require.ErrorIs(t, (*HolderNativeWriter)(nil).BindSelectedSyntheticNativeRecordOwners(nil), ErrHolderDecisionAdmission)
	_, _, err = (*syntheticHolderNativePolicy)(nil).readSelectedC01Scope(control)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// Measuring the actual selected state-read component after native
	// commit/reopen; no signature, write, or funded original execution.
	meter := &sp237Meter{AccountsAdapter: store}
	meterGate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: codec.marshaller, Hasher: codec.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, meterGate.InstallCEBDecoder())
	meterAdmission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: meter, Marshaller: codec.marshaller, Hasher: codec.hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096, Dependencies: meterGate,
		Setup: &SetupShard{}, AuthorityMaterialLimits: &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10},
	})
	require.NoError(t, err)
	measured := &syntheticHolderNativePolicy{admission: meterAdmission}
	for i := 0; i < 3; i++ {
		work := meter.measure(t, func() error {
			_, _, e := measured.readSelectedC01Scope(control)
			return e
		})
		require.Zero(t, work.Writes)
		require.Zero(t, work.Saves)
		t.Logf("selected C01 dependency scope read %d: %+v", i+1, work)
	}
	clock.Reset()
	stillRequired, err = p.SourceMustRemainEligible(header, control.Token, control.CEBEpoch, control.CEBHash)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.True(t, stillRequired)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// A recreated actual account store and new producer/writer recover the
	// same selected scope, without treating local absence as enrollment.
	reopened := qualSP224Reopen(t, store)
	reopenedGate := sp238Gate(t, reopened)
	reopenedArgs := a.args
	reopenedArgs.Accounts = reopened
	reopenedArgs.Dependencies = reopenedGate
	reopenedAdmission, err := NewHolderDecisionAdmission(reopenedArgs)
	require.NoError(t, err)
	reopenedClock := qualHeaderTimeOwner(t)
	reopenedHeader := qualGovernedContext(t, reopenedClock, 0, 101)
	reopenedAdmission.source = qualClockSource(reopenedClock, reopened)
	reopenedBoundary, err := NewRollbackContainment(reopened)
	require.NoError(t, err)
	reopenedProducer, err := newD01EnrollmentProducer(reopenedGate, reopenedBoundary, reopenedAdmission.source,
		&qualD01Evidence{}, control.NetworkDomain, authorityBodyBounds{4096, 2048, 64, 10},
		RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	reopenedWriter, err := NewHolderNativeWriter(reopenedAdmission)
	require.NoError(t, err)
	require.NoError(t, reopenedWriter.BindSelectedSyntheticNativeRecordOwners(nil, reopenedProducer))
	reopenedPolicy := reopenedWriter.decision.owner().(*holderNativeClassOwner).policy.(*syntheticHolderNativePolicy)
	reopenedBefore, reopenedAt := qualSP224State(t, reopened)
	reopenedBefore = bytes.Clone(reopenedBefore)
	require.ErrorIs(t, reopenedPolicy.VerifyCurrentHolderEnrollment(reopenedHeader, unenrolled), errD01Enrollment)
	reopenedRoot, reopenedJournal := qualSP224State(t, reopened)
	require.Equal(t, reopenedBefore, reopenedRoot)
	require.Equal(t, reopenedAt, reopenedJournal)
	require.Equal(t, before, reopenedRoot)
	require.Zero(t, reopenedJournal)
}

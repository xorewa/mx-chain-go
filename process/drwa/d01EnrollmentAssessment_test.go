package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic independent test source, not an appointment or evidence
// of actual controller independence. No selected private keys are accessed.
type qualD01AssessmentMaterial struct {
	statement []byte
	material  d01AssessmentMaterial
	err       error
}

func (s *qualD01AssessmentMaterial) IsInterfaceNil() bool { return s == nil }
func (s *qualD01AssessmentMaterial) ReadAuthenticatedD01Assessment(_ *HeaderTimeContext, statement []byte) (d01AssessmentMaterial, error) {
	if !bytes.Equal(s.statement, statement) {
		return d01AssessmentMaterial{}, errD01Enrollment
	}
	return s.material, s.err
}

// A refusal-only supplier checks the typed join at the SP2-22/23 boundary.
// It cannot assert canonicality and never admits currentization.
type qualD01CanonicalRefusal struct {
	request d01CurrentizationRequest
	context *HeaderTimeContext
	calls   int
}

func (s *qualD01CanonicalRefusal) IsInterfaceNil() bool { return s == nil }
func (s *qualD01CanonicalRefusal) VerifyCanonicalD01Currentization(context *HeaderTimeContext, r d01CurrentizationRequest) error {
	s.context, s.request = context, r
	s.calls++
	return errD01Enrollment
}

func qualD01AssessmentProof(t *testing.T, c *registrationRecords, statement []byte, private crypto.PrivateKey, m d01AssessmentMaterial) []byte {
	t.Helper()
	// Independent encoding of the documented synthetic component envelope.
	facts := [][]byte{m.competentAppointment, m.roleScope, m.controllerCustody, m.mandatoryMembers, m.keyControl}
	fields := append([][]byte{[]byte(d01AssessmentTag), statement}, facts...)
	digest := c.hasher.Compute(string(qualRecordFrame(fields...)))
	sig, err := (&singlesig.Ed25519Signer{}).Sign(private, digest)
	require.NoError(t, err)
	return qualRecordFrame(append(facts, sig)...)
}

func TestQualR38D01AuthenticatedAssessment(t *testing.T) {
	all := qualSP227Rosters(t)
	store := qualRegistrationStore(t, 0)
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, 2)
	binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedExemptKey())+16))
	qualRecordPut(t, store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err := store.Commit()
	require.NoError(t, err)
	gate := sp238Gate(t, store)
	c := gate.codec
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	clock, _ := qualHeaderTimeOwnerAndFlags(t)
	ctx := qualGovernedContext(t, clock, core.MetachainShardId, 100)
	time := qualClockSource(clock, store)
	domain := sp226Hash([]byte("labelled synthetic D01 independent assessment domain"))
	bounds := authorityBodyBounds{4096, 2048, 64, 10}
	limits := RegistrationResourceLimits{100, 1 << 20, 100}
	source := &qualD01AssessmentMaterial{}
	finality := &qualD01CanonicalRefusal{}
	owner, err := newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, finality)
	require.NoError(t, err)
	require.False(t, owner.IsInterfaceNil())
	var noOwner *d01EnrollmentAssessmentOwner
	require.True(t, noOwner.IsInterfaceNil())
	require.ErrorIs(t, noOwner.VerifyD01EnrollmentAssessment(ctx, nil, nil), errD01Enrollment)
	require.ErrorIs(t, noOwner.VerifyD01CurrentEffectivity(ctx, HolderAppliedPlaneBinding{}, nil, nil), errD01Enrollment)
	_, err = newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, nil, nil)
	require.ErrorIs(t, err, errD01Enrollment)
	_, err = newD01EnrollmentAssessmentOwner(nil, time, domain, bounds, source, nil)
	require.ErrorIs(t, err, errD01Enrollment)
	_, err = newD01EnrollmentAssessmentOwner(gate, time, nil, bounds, source, nil)
	require.ErrorIs(t, err, errD01Enrollment)
	_, err = newD01EnrollmentAssessmentOwner(gate, time, domain, authorityBodyBounds{}, source, nil)
	require.Error(t, err)
	producer, err := newD01EnrollmentProducer(gate, boundary, time, owner, domain, bounds, limits)
	require.NoError(t, err)

	keygen := signing.NewKeyGenerator(ed25519.NewEd25519())
	private, public := keygen.GeneratePair()
	publicBytes, err := public.ToByteArray()
	require.NoError(t, err)
	otherPrivate, _ := keygen.GeneratePair()
	materialFor := func(statement []byte) d01AssessmentMaterial {
		// Each digest is a labelled test input, never an actual authenticated
		// appointment, controller, mandatory-member or custody assertion.
		return d01AssessmentMaterial{statementHash: c.hasher.Compute(string(statement)), attestor: publicBytes,
			competentAppointment: sp226Hash([]byte("test-only appointment")),
			roleScope:            sp226Hash([]byte("test-only role scope")),
			controllerCustody:    sp226Hash([]byte("test-only controller custody")),
			mandatoryMembers:     sp226Hash([]byte("test-only mandatory members")),
			keyControl:           sp226Hash([]byte("test-only key control"))}
	}
	for _, programme := range qualSP227Programmes(all) {
		t.Run(programme, func(t *testing.T) {
			var cda, fca qualSP227Binding
			for _, r := range all {
				if r.Programme == programme && r.Role == scopedCDA {
					cda = r
				}
				if r.Programme == programme && r.Role == scopedFCA {
					fca = r
				}
			}
			account := sp226Hash([]byte("labelled synthetic owner " + programme))
			cdaRaw, fcaRaw := qualD01AuthorityBody(cda, account), qualD01AuthorityBody(fca, account)
			body, err := producer.enrollmentBody(cdaRaw, fcaRaw)
			require.NoError(t, err)
			source.statement, source.material = body.statement, materialFor(body.statement)
			proof := qualD01AssessmentProof(t, c, body.statement, private, source.material)
			// P2 cannot substitute generated keys for its exact O199 public
			// material even under an independently signed test assessment.
			if programme == syntheticC01Programme {
				require.ErrorIs(t, owner.VerifyD01EnrollmentAssessment(ctx, body.statement, proof), errD01Enrollment)
				return
			}
			require.NoError(t, owner.VerifyD01EnrollmentAssessment(ctx, body.statement, proof))
			digest, err := producer.controlDigest(body.statement, proof)
			require.NoError(t, err)
			pc, pf := qualD01Proof(t, cda, digest), qualD01Proof(t, fca, digest)
			retain := func(assessment, left, right []byte) error {
				return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, producer.retainEnrollment(op, ctx, cdaRaw, fcaRaw, assessment, left, right)
				})
			}
			base, journal := qualSP224State(t, store)
			// An unavailable independent assessment stays refused even if
			// both separately verified roster proofs are available.
			source.err = errD01Enrollment
			require.ErrorIs(t, retain(proof, pc, pf), errD01Enrollment)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, base, after)
			require.Equal(t, journal, afterJournal)
			// The SYNTHETIC assessment source is unavailable. In addition
			// to unchanged state, the native writer left no enrollment.
			held, heldHash, readErr := producer.readEnrollment(body.scope)
			require.ErrorIs(t, readErr, errInvalidRegistrationRecord)
			require.Nil(t, held)
			require.Nil(t, heldHash)
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, base, after)
			require.Equal(t, journal, afterJournal)
			source.err = nil
			require.NoError(t, retain(proof, pc, pf))
			// The accepted control uses exactly the same fixture and real
			// writer; only the independent assessment availability changed.
			base, journal = qualSP224State(t, store)
			held, heldHash, readErr = producer.readEnrollment(body.scope)
			require.NoError(t, readErr)
			require.NotNil(t, held)
			require.Equal(t, body.statement, held.statement)
			require.Len(t, heldHash, c.hasher.Size())
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, base, after)
			require.Equal(t, journal, afterJournal)
			initialHash, err := producer.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.NoError(t, err)
			require.Equal(t, heldHash, initialHash)
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, base, after)
			require.Equal(t, journal, afterJournal)
			if programme != "synthetic-sp2-03-programme-1" {
				return
			}

			denied := func(statement, p []byte) {
				t.Helper()
				root, n := qualSP224State(t, store)
				require.ErrorIs(t, owner.VerifyD01EnrollmentAssessment(ctx, statement, p), errD01Enrollment)
				got, gotN := qualSP224State(t, store)
				require.Equal(t, root, got)
				require.Equal(t, n, gotN)
			}
			denied(nil, proof)
			denied(body.statement, nil)
			denied(qualRecordFrame([]byte("test-only unrelated tag"), body.scope, cdaRaw, fcaRaw), proof)
			denied(qualRecordFrame([]byte(d01EnrollmentTag), body.scope, fcaRaw, cdaRaw), proof)
			denied(body.statement, qualD01AssessmentProof(t, c, body.statement, otherPrivate, source.material))
			original := source.material
			for _, change := range []func(*d01AssessmentMaterial){
				func(m *d01AssessmentMaterial) { m.statementHash = nil },
				func(m *d01AssessmentMaterial) { m.competentAppointment = nil },
				func(m *d01AssessmentMaterial) { m.roleScope = nil },
				func(m *d01AssessmentMaterial) { m.controllerCustody = nil },
				func(m *d01AssessmentMaterial) { m.mandatoryMembers = nil },
				func(m *d01AssessmentMaterial) { m.keyControl = nil },
				func(m *d01AssessmentMaterial) { m.attestor = nil },
				func(m *d01AssessmentMaterial) { m.attestor = cda.Members[0] },
				func(m *d01AssessmentMaterial) { m.attestor = fca.Members[0] },
			} {
				source.material = original
				change(&source.material)
				denied(body.statement, proof)
			}
			source.material = original
			proofFields, err := c.unframeBatch(true, proof, 6)
			require.NoError(t, err)
			for i := 0; i < 5; i++ {
				modified := append([][]byte(nil), proofFields...)
				modified[i] = sp226Hash([]byte("test-only different evidence"))
				denied(body.statement, qualRecordFrame(modified...))
			}
			source.err = errors.New("test-only source unavailable")
			denied(body.statement, proof)
			_, err = producer.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.ErrorIs(t, err, errD01Enrollment)
			source.err = nil
			// Reopen the actual native store and reauthenticate the retained
			// record. The independently admitted test source is still needed.
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			store = qualSP224Reopen(t, store)
			gate = sp238Gate(t, store)
			c = gate.codec
			time = qualClockSource(clock, store)
			boundary, err = NewRollbackContainment(store)
			require.NoError(t, err)
			owner, err = newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, finality)
			require.NoError(t, err)
			producer, err = newD01EnrollmentProducer(gate, boundary, time, owner, domain, bounds, limits)
			require.NoError(t, err)
			_, retainedHash, err := producer.readEnrollment(body.scope)
			require.NoError(t, err)
			actualHash, err := producer.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.NoError(t, err)
			require.Equal(t, retainedHash, actualHash)
			// Use the existing native CEB fixture and real currentization
			// producer. Its local state is NOT evidence of canonical finality.
			refs := []cebAuthority{holderEnrollmentReference(body.cda), holderEnrollmentReference(body.fca)}
			ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
				b.programID = []byte(programme)
				b.authorities = append(b.authorities, refs...)
				b.holderFactorProfile = []byte("labelled test profile")
				b.eligibilityPolicy = []byte("labelled test eligibility")
				b.financialCrimePolicy = []byte("labelled test crime")
				b.travelRule = []byte("labelled test travel rule")
			})
			for j, ref := range ceb.references {
				switch string(ref.Kind) {
				case cebAuthorityKind + scopedCDA:
					ceb.materials[j] = qualRecordFrame([]byte(authorityBodyHashTag), cdaRaw)
				case cebAuthorityKind + scopedFCA:
					ceb.materials[j] = qualRecordFrame([]byte(authorityBodyHashTag), fcaRaw)
				}
			}
			ceb.install(t, gate, -1)
			_, err = store.Commit()
			require.NoError(t, err)
			boundary, err = NewRollbackContainment(store)
			require.NoError(t, err)
			producer.boundary = boundary
			h := func(s string) []byte { return sp226Hash([]byte("test-only " + s)) }
			b := HolderAppliedPlaneBinding{Token: ceb.body.token, CEBEpoch: 1, Shard: core.MetachainShardId,
				NetworkDomain: domain, CEBHash: ceb.hash, DependencyHash: ceb.commitment(t),
				ActivationIntent: h("intent"), ActivationCommitment: h("activation"), Predecessor: h("parent"), PredecessorRoot: h("root")}
			binding := holderCurrentEnrollmentBinding{
				scope: body.scope, owner: account, programme: []byte(programme), cda: refs[0], fca: refs[1], control: b,
				policy: holderCurrentPolicyMaterial{ceb.body.holderFactorProfile, ceb.body.eligibilityPolicy, ceb.body.financialCrimePolicy, ceb.body.travelRule},
			}
			currentKey, stmt, err := producer.currentStatement(binding)
			require.NoError(t, err)
			evidence := []byte("test-only unavailable canonical proof")
			root, n := qualSP224State(t, store)
			require.ErrorIs(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, producer.retainCurrentization(op, ctx, binding, evidence)
			}), errD01Enrollment)
			afterRoot, afterN := qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, n, afterN)
			require.Equal(t, 1, finality.calls)
			require.Same(t, ctx, finality.context)
			require.Equal(t, b, finality.request.Binding)
			require.Equal(t, body.scope, finality.request.Scope)
			require.Equal(t, retainedHash, finality.request.EnrollmentHash)
			require.Equal(t, stmt, finality.request.Statement)
			require.Equal(t, evidence, finality.request.Evidence)
			// No retained currentization or subsequent enrollment read is
			// authorized by the unavailable canonical source. The existing
			// enrollment remains independently readable on the same fixture.
			_, currentRecord, readErr := gate.replica(currentKey)
			require.NoError(t, readErr)
			require.Empty(t, currentRecord)
			afterRoot, afterN = qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, n, afterN)
			require.ErrorIs(t, gate.verifyD01HolderEnrollment(producer, ctx, binding), errD01Enrollment)
			afterRoot, afterN = qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, n, afterN)
			require.Equal(t, 1, finality.calls)
			stillEnrolled, readErr := producer.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.NoError(t, readErr)
			require.Equal(t, retainedHash, stillEnrolled)
			afterRoot, afterN = qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, n, afterN)
			source.err = errD01Enrollment
			require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, b, stmt, evidence), errD01Enrollment)
			source.err = nil
			noFinality, err := newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, nil)
			require.NoError(t, err)
			require.ErrorIs(t, noFinality.VerifyD01CurrentEffectivity(ctx, b, stmt, evidence), errD01Enrollment)
			require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(nil, b, stmt, evidence), errD01Enrollment)
			fields, err := c.unframeBatch(true, stmt, 8)
			require.NoError(t, err)
			for _, scope := range [][]byte{nil, qualRecordFrame(h("different domain"), account, []byte(programme)),
				qualRecordFrame(domain, h("unenrolled owner"), []byte(programme))} {
				modified := append([][]byte(nil), fields...)
				modified[1] = scope
				require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, b, qualRecordFrame(modified...), evidence), errD01Enrollment)
			}
			modified := append([][]byte(nil), fields...)
			modified[7] = h("different retained enrollment")
			require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, b, qualRecordFrame(modified...), evidence), errD01Enrollment)
			for _, change := range []func(*HolderAppliedPlaneBinding){
				func(v *HolderAppliedPlaneBinding) { v.Shard = 0 },
				func(v *HolderAppliedPlaneBinding) { v.NetworkDomain = h("foreign domain") },
				func(v *HolderAppliedPlaneBinding) { v.PredecessorRoot = nil },
				func(v *HolderAppliedPlaneBinding) { v.ActivationIntent = h("different intent") },
				func(v *HolderAppliedPlaneBinding) { v.Token = []byte("OTHER-abcdef") },
			} {
				copy := b.clone()
				change(&copy)
				require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, copy, stmt, evidence), errD01Enrollment)
			}
			require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, b, stmt, nil), errD01Enrollment)
			require.ErrorIs(t, owner.VerifyD01CurrentEffectivity(ctx, b, nil, evidence), errD01Enrollment)
			require.Equal(t, 1, finality.calls)
		})
	}
	// Exact O199 public bodies may be assessed as labelled component inputs,
	// but there is no actual key-control or appointment proof for those keys.
	raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var publicFixture map[string]string
	require.NoError(t, json.Unmarshal(raw, &publicFixture))
	cda, err := hex.DecodeString(publicFixture["cda"])
	require.NoError(t, err)
	fca, err := hex.DecodeString(publicFixture["fca"])
	require.NoError(t, err)
	body, err := producer.enrollmentBody(cda, fca)
	require.NoError(t, err)
	source.statement, source.material = body.statement, materialFor(body.statement)
	proof := qualD01AssessmentProof(t, c, body.statement, private, source.material)
	require.NoError(t, owner.VerifyD01EnrollmentAssessment(ctx, body.statement, proof))
	_, err = producer.verifyInitialHolderEnrollment(ctx, cda, fca)
	require.ErrorIs(t, err, errD01Enrollment)
	require.ErrorIs(t, owner.VerifyD01EnrollmentAssessment(nil, body.statement, proof), errD01Enrollment)
	_ = qualGovernedContext(t, clock, core.MetachainShardId, 101)
	require.ErrorIs(t, owner.VerifyD01EnrollmentAssessment(ctx, body.statement, proof), errD01Enrollment)
}

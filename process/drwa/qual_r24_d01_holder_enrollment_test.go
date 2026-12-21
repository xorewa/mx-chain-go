package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/multiversx/mx-chain-go/state"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test-only independent source. The private keys are ephemeral in memory;
// no actual M199 appointment, authority, current history or holder policy
// is selected or represented by this component fixture.
type qualD01Evidence struct {
	assessment, current crypto.PublicKey
	expected            HolderAppliedPlaneBinding
	active              bool
}

func (e *qualD01Evidence) IsInterfaceNil() bool { return e == nil }
func (e *qualD01Evidence) VerifyD01EnrollmentAssessment(_ *HeaderTimeContext, statement, proof []byte) error {
	return (&singlesig.Ed25519Signer{}).Verify(e.assessment, statement, proof)
}
func (e *qualD01Evidence) VerifyD01CurrentEffectivity(_ *HeaderTimeContext, b HolderAppliedPlaneBinding, statement, proof []byte) error {
	if !e.active || !bytes.Equal(e.expected.Token, b.Token) || !bytes.Equal(e.expected.Predecessor, b.Predecessor) ||
		!bytes.Equal(e.expected.PredecessorRoot, b.PredecessorRoot) || e.expected.Shard != b.Shard {
		return errD01Enrollment
	}
	return (&singlesig.Ed25519Signer{}).Verify(e.current, statement, proof)
}

// Detached storage observations used only to exercise the read-only retained
// record decoder. The original native account is never modified.
type qualD01ReadView struct {
	state.AccountsAdapter
	key, value []byte
}
type qualD01ReadAccount struct {
	state.UserAccountHandler
	key, value []byte
}

func (v *qualD01ReadView) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := v.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &qualD01ReadAccount{a.(state.UserAccountHandler), v.key, v.value}, nil
}
func (v *qualD01ReadAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, v.key) {
		return bytes.Clone(v.value), 0, nil
	}
	return v.UserAccountHandler.RetrieveValue(key)
}

func qualD01AuthorityBody(roster qualSP227Binding, owner []byte) []byte {
	return qualRecordFrame([]byte(authorityBodyTag), sp226Hash([]byte(roster.ID)), certificateNumber(0), []byte("ED25519_M_OF_N"),
		certificateNumber(roster.Threshold), qualRecordFrame(roster.Members...),
		qualRecordFrame([]byte(roster.Role), owner, []byte(roster.Programme)), nil, nil)
}
func qualD01Proof(t *testing.T, roster qualSP227Binding, message []byte) []byte {
	t.Helper()
	entries := make([][]byte, roster.Threshold)
	for i := range entries {
		signature, err := (&singlesig.Ed25519Signer{}).Sign(roster.Private[i], message)
		require.NoError(t, err)
		entries[i] = qualRecordFrame(certificateNumber(uint64(i)), signature)
	}
	return qualRecordFrame(entries...)
}

func TestQualR24D01HolderEnrollmentSixProgrammes(t *testing.T) {
	rosters := qualSP227Rosters(t)
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		t.Run(programme, func(t *testing.T) {
			var cda, fca qualSP227Binding
			for _, roster := range rosters {
				if roster.Programme != programme {
					continue
				}
				switch roster.Role {
				case scopedCDA:
					cda = roster
				case scopedFCA:
					fca = roster
				}
			}
			require.NotEmpty(t, cda.ID)
			require.NotEmpty(t, fca.ID)
			store := qualRegistrationStore(t, 0)
			// Existing accounted genesis counter geometry, fixture only.
			budget := make([]byte, 32)
			binary.BigEndian.PutUint64(budget, 2)
			binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedExemptKey())+16))
			qualRecordPut(t, store, []byte(scopedAdmissionPrefix+"budget"), budget)
			_, err := store.Commit()
			require.NoError(t, err)
			gate := sp238Gate(t, store)
			boundary, err := NewRollbackContainment(store)
			require.NoError(t, err)
			clock, flags := qualHeaderTimeOwnerAndFlags(t)
			ctx := qualGovernedContext(t, clock, core.MetachainShardId, 100)
			source := qualClockSource(clock, store)
			kg := signing.NewKeyGenerator(ed25519.NewEd25519())
			assessmentKey, assessmentPublic := kg.GeneratePair()
			currentKey, currentPublic := kg.GeneratePair()
			evidence := &qualD01Evidence{assessment: assessmentPublic, current: currentPublic, active: true}
			domain := sp226Hash([]byte("D01 synthetic qualification domain"))
			bounds := authorityBodyBounds{4096, 2048, 64, 10}
			limits := RegistrationResourceLimits{100, 1 << 20, 100}
			p, err := newD01EnrollmentProducer(gate, boundary, source, evidence, domain, bounds, limits)
			require.NoError(t, err)
			if i == 1 {
				_, err = newD01EnrollmentProducer(nil, boundary, source, evidence, domain, bounds, limits)
				require.Error(t, err)
				_, err = newD01EnrollmentProducer(gate, &RollbackContainment{}, source, evidence, domain, bounds, limits)
				require.Error(t, err)
				_, err = newD01EnrollmentProducer(gate, boundary, source, evidence, domain, authorityBodyBounds{}, limits)
				require.Error(t, err)
				require.False(t, d01SyntheticProgramme([]byte("unavailable programme")))
			}
			owner := sp226Hash([]byte("labelled test owner " + programme))
			cdaRaw, fcaRaw := qualD01AuthorityBody(cda, owner), qualD01AuthorityBody(fca, owner)
			body, err := p.enrollmentBody(cdaRaw, fcaRaw)
			require.NoError(t, err)
			require.Equal(t, qualRecordFrame(domain, owner, []byte(programme)), body.scope)
			assessment, err := (&singlesig.Ed25519Signer{}).Sign(assessmentKey, body.statement)
			require.NoError(t, err)
			digest, err := p.controlDigest(body.statement, assessment)
			require.NoError(t, err)
			pc, pf := qualD01Proof(t, cda, digest), qualD01Proof(t, fca, digest)
			run := func(fn func(*rollbackOperation) error) error {
				return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, fn(op)
				})
			}
			enroll := func(a, b, proof, left, right []byte) error {
				return run(func(op *rollbackOperation) error { return p.retainEnrollment(op, ctx, a, b, proof, left, right) })
			}
			denied := func(fn func() error) {
				before, journal := qualSP224State(t, store)
				require.Error(t, fn())
				after, afterJournal := qualSP224State(t, store)
				require.Equal(t, before, after)
				require.Equal(t, journal, afterJournal)
			}
			// Refusals concern the component only; none are native holder
			// transactions or actual proofs of a competent appointment.
			denied(func() error { _, _, err := p.readEnrollment(body.scope); return err })
			// SYNTHETIC local enrollment availability on the same fixture.
			// An assessment of the roster data is not a retained enrollment.
			enrollmentRoot, enrollmentJournal := qualSP224State(t, store)
			missingIdentity, err := p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Nil(t, missingIdentity)
			afterRoot, afterJournal := qualSP224State(t, store)
			require.Equal(t, enrollmentRoot, afterRoot)
			require.Equal(t, enrollmentJournal, afterJournal)
			denied(func() error { _, err := p.verifyInitialHolderEnrollment(nil, cdaRaw, fcaRaw); return err })
			denied(func() error { _, err := p.verifyInitialHolderEnrollment(ctx, nil, fcaRaw); return err })
			denied(func() error { return enroll(cdaRaw, fcaRaw, assessment, pc, nil) })
			denied(func() error { return enroll(cdaRaw, fcaRaw, assessment, nil, pf) })
			denied(func() error { return enroll(cdaRaw, fcaRaw, assessment, pf, pf) })
			if i == 1 {
				denied(func() error { return p.retainEnrollment(nil, nil, cdaRaw, fcaRaw, assessment, pc, pf) })
				// Ordinary native serializer and data-availability errors, with no write.
				baseMarshal := gate.codec.marshaller
				for at := 1; at <= 2; at++ {
					gate.codec.marshaller = &f2CovMarshalFault{Marshalizer: baseMarshal, failAt: at, err: errors.New("serializer unavailable")}
					_, err = p.enrollmentBody(cdaRaw, fcaRaw)
					gate.codec.marshaller = baseMarshal
					require.Error(t, err)
				}
				_, err = p.controlDigest(body.statement, bytes.Repeat([]byte{1}, gate.codec.maxBytes))
				require.Error(t, err)
				flags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
				_, err = p.context(ctx)
				require.Error(t, err)
				flags.IsFlagEnabledInEpochCalled = func(_ core.EnableEpochFlag, epoch uint32) bool { return epoch >= 10 }
			}
			denied(func() error { return enroll(cdaRaw, fcaRaw, nil, pc, pf) })
			denied(func() error { return enroll(nil, fcaRaw, assessment, pc, pf) })
			denied(func() error { return enroll(cdaRaw, nil, assessment, pc, pf) })
			// Independent assessment is not interchangeable with threshold control.
			otherAssessment, err := (&singlesig.Ed25519Signer{}).Sign(currentKey, body.statement)
			require.NoError(t, err)
			otherDigest, err := p.controlDigest(body.statement, otherAssessment)
			require.NoError(t, err)
			denied(func() error {
				return enroll(cdaRaw, fcaRaw, otherAssessment, qualD01Proof(t, cda, otherDigest), qualD01Proof(t, fca, otherDigest))
			})
			epoch, err := p.context(ctx)
			require.NoError(t, err)
			require.True(t, t.Run("enrollment rollback", func(t *testing.T) {
				boundary = qualR41D01WriteRollback(t, store, boundary, p.enrollmentKey(body.scope),
					qualRecordFrame(body.statement, assessment, pc, pf), epoch, func(op *rollbackOperation) error {
						return p.retainEnrollment(op, ctx, cdaRaw, fcaRaw, assessment, pc, pf)
					})
			}))
			p, err = newD01EnrollmentProducer(gate, boundary, source, evidence, domain, bounds, limits)
			require.NoError(t, err)
			require.NoError(t, enroll(cdaRaw, fcaRaw, assessment, pc, pf))
			denied(func() error { return enroll(cdaRaw, fcaRaw, assessment, pc, pf) })
			held, identity, err := p.readEnrollment(body.scope)
			require.NoError(t, err)
			require.Equal(t, body.statement, held.statement)
			require.Len(t, identity, 32)
			enrollmentRoot, enrollmentJournal = qualSP224State(t, store)
			initial, err := p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.NoError(t, err)
			require.Equal(t, identity, initial)
			afterRoot, afterJournal = qualSP224State(t, store)
			require.Equal(t, enrollmentRoot, afterRoot)
			require.Equal(t, enrollmentJournal, afterJournal)
			oldAssessment := evidence.assessment
			evidence.assessment = currentPublic
			denied(func() error { _, err := p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw); return err })
			evidence.assessment = oldAssessment
			if i == 1 {
				// Test detached, unavailable record reads without altering native history.
				key := p.enrollmentKey(body.scope)
				raw := qualRegistryValue(t, store, string(key))
				original := gate.codec.state.accounts
				for _, value := range [][]byte{
					qualRecordFrame([]byte("unavailable statement"), assessment, pc, pf),
					qualRecordFrame(qualRecordFrame([]byte(d01EnrollmentTag), body.scope, nil, fcaRaw), assessment, pc, pf),
					qualRecordFrame(body.statement, assessment, nil, pf),
				} {
					gate.codec.state.accounts = &qualD01ReadView{AccountsAdapter: original, key: key, value: value}
					_, _, err = p.readEnrollment(body.scope)
					gate.codec.state.accounts = original
					require.Error(t, err)
				}
				gate.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: original, key: key, readAt: 2, err: errors.New("second read unavailable")}
				_, err = p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
				gate.codec.state.accounts = original
				require.Error(t, err)
				fault := &qualSP231ReadFaultStore{AccountsAdapter: original, loadAt: 1, err: errors.New("native account unavailable")}
				gate.codec.state.accounts = fault
				_, _, err = p.readEnrollment(body.scope)
				gate.codec.state.accounts = original
				require.Error(t, err)
				fault.loads = 0
				gate.codec.state.accounts = fault
				err = p.storeUnique(key, raw, 10)
				gate.codec.state.accounts = original
				require.Error(t, err)
				require.Equal(t, raw, qualRegistryValue(t, store, string(key)))
			}
			// First reference only after the distinct enrollment record exists.
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			refs := []cebAuthority{holderEnrollmentReference(body.cda), holderEnrollmentReference(body.fca)}
			ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
				b.programID = []byte(programme)
				b.authorities = append(b.authorities, refs...)
				b.holderFactorProfile = []byte("labelled fixture profile")
				b.eligibilityPolicy = []byte("labelled fixture eligibility")
				b.financialCrimePolicy = []byte("labelled fixture crime")
				b.travelRule = []byte("labelled fixture travel rule")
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
			p.boundary = boundary
			binding := holderCurrentEnrollmentBinding{
				scope: body.scope, owner: owner, programme: []byte(programme), cda: refs[0], fca: refs[1],
				control: HolderAppliedPlaneBinding{Token: ceb.body.token, CEBEpoch: 1, CEBHash: ceb.hash, DependencyHash: ceb.commitment(t),
					NetworkDomain: domain, ActivationIntent: sp226Hash([]byte("fixture intent")), ActivationCommitment: sp226Hash([]byte("fixture activation")),
					Predecessor: sp226Hash([]byte("fixture parent")), PredecessorRoot: sp226Hash([]byte("fixture parent root")), Shard: core.MetachainShardId},
				policy: holderCurrentPolicyMaterial{ceb.body.holderFactorProfile, ceb.body.eligibilityPolicy, ceb.body.financialCrimePolicy, ceb.body.travelRule},
			}
			evidence.expected = binding.control.clone()
			// The complete local CEB and enrolled roster are now available,
			// but a currentization record has not been retained.
			enrollmentRoot, enrollmentJournal = qualSP224State(t, store)
			require.ErrorIs(t, gate.verifyD01HolderEnrollment(p, ctx, binding), errD01Enrollment)
			afterRoot, afterJournal = qualSP224State(t, store)
			require.Equal(t, enrollmentRoot, afterRoot)
			require.Equal(t, enrollmentJournal, afterJournal)
			key, statement, err := p.currentStatement(binding)
			require.NoError(t, err)
			currentProof, err := (&singlesig.Ed25519Signer{}).Sign(currentKey, statement)
			require.NoError(t, err)
			currentize := func(proof []byte) error {
				return run(func(op *rollbackOperation) error { return p.retainCurrentization(op, ctx, binding, proof) })
			}
			denied(func() error { return currentize(nil) })
			if i == 1 {
				denied(func() error { return currentize(bytes.Repeat([]byte{1}, gate.codec.maxBytes)) })
				for _, bad := range []holderCurrentEnrollmentBinding{
					{control: HolderAppliedPlaneBinding{Shard: 0}},
					{control: binding.control.clone()},
				} {
					bad := bad
					denied(func() error {
						return run(func(op *rollbackOperation) error {
							return p.retainCurrentization(op, ctx, bad, currentProof)
						})
					})
				}
			}
			denied(func() error { return currentize(assessment) })
			require.True(t, t.Run("currentization rollback", func(t *testing.T) {
				boundary = qualR41D01WriteRollback(t, store, boundary, key, qualRecordFrame(statement, currentProof), epoch,
					func(op *rollbackOperation) error { return p.retainCurrentization(op, ctx, binding, currentProof) })
			}))
			p, err = newD01EnrollmentProducer(gate, boundary, source, evidence, domain, bounds, limits)
			require.NoError(t, err)
			// The previously committed enrollment must still be authentic.
			beforeCurrent, e := p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
			require.NoError(t, e)
			require.Equal(t, identity, beforeCurrent)
			// Round 57: every read of this node's state keeps its class.
			qualR57EveryPositionNodeLocal(t, store, func() error {
				_, e := p.verifyInitialHolderEnrollment(ctx, cdaRaw, fcaRaw)
				return e
			}, "D01 initial holder enrollment")
			require.NoError(t, currentize(currentProof))
			denied(func() error { return currentize(currentProof) })
			enrollmentRoot, enrollmentJournal = qualSP224State(t, store)
			require.NoError(t, gate.verifyD01HolderEnrollment(p, ctx, binding))
			qualR57EveryPositionNodeLocal(t, store, func() error { return gate.verifyD01HolderEnrollment(p, ctx, binding) }, "D01 holder enrollment")
			afterRoot, afterJournal = qualSP224State(t, store)
			require.Equal(t, enrollmentRoot, afterRoot)
			require.Equal(t, enrollmentJournal, afterJournal)
			if i == 1 {
				original := gate.codec.state.accounts
				gate.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: original, key: key, readAt: 1, err: errors.New("current evidence unavailable")}
				err = gate.verifyD01HolderEnrollment(p, ctx, binding)
				gate.codec.state.accounts = original
				require.Error(t, err)
			}
			bad := binding
			bad.cda.version++
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, bad) })
			bad = binding
			bad.control.CEBEpoch++
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, bad) })
			bad = binding
			bad.control.Shard = 0
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, bad) })
			bad = binding
			bad.control.NetworkDomain = nil
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, bad) })
			bad = binding
			bad.programme = []byte("unavailable")
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, bad) })
			evidence.active = false
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, binding) })
			evidence.active = true
			denied(func() error { return gate.verifyD01HolderEnrollment(nil, ctx, binding) })
			denied(func() error { return gate.verifyD01HolderEnrollment(p, nil, binding) })
			require.NoError(t, gate.verifyD01HolderEnrollment(p, ctx, binding))
			rawBefore := qualRegistryValue(t, store, string(key))
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			clock.End(ctx)
			store = qualSP224Reopen(t, store)
			gate = sp238Gate(t, store)
			boundary, err = NewRollbackContainment(store)
			require.NoError(t, err)
			clock = qualHeaderTimeOwner(t)
			ctx = qualGovernedContext(t, clock, core.MetachainShardId, 101)
			p, err = newD01EnrollmentProducer(gate, boundary, qualClockSource(clock, store), evidence, domain, bounds, limits)
			require.NoError(t, err)
			require.Equal(t, rawBefore, qualRegistryValue(t, store, string(key)))
			_, afterIdentity, err := p.readEnrollment(body.scope)
			require.NoError(t, err)
			require.Equal(t, identity, afterIdentity)
			require.NoError(t, gate.verifyD01HolderEnrollment(p, ctx, binding))
			// The receiving bridge accepts a shard's own evaluated header only
			// when the independent test source establishes that exact parent.
			clock.End(ctx)
			ctx = qualGovernedContext(t, clock, 0, 102)
			binding.control.Shard = 0
			evidence.expected = binding.control.clone()
			require.NoError(t, gate.verifyD01HolderEnrollment(p, ctx, binding))
			// The prior record remains retained but a different current CEB
			// requires its own independently retained currentization.
			next := sp238NewCEB(t, sp238SToken, 2, "preserve-and-close", func(b *cebBody) {
				*b = *ceb.body
				b.epoch = 2
			})
			next.materials = ceb.materials
			next.install(t, gate, -1)
			denied(func() error { return gate.verifyD01HolderEnrollment(p, ctx, binding) })
			t.Logf("labelled synthetic retained enrollment bytes=%d currentization bytes=%d", len(qualRegistryValue(t, store, string(p.enrollmentKey(body.scope)))), len(rawBefore))
		})
	}
}

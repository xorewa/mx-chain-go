package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Existing SP2-22 synthetic class fixture, NOT a D01 mapping, tariff or source.
func TestQualR24D01OwnedFinalityJournal(t *testing.T) {
	n := newSP222Node(t, 0, true)
	h := n.next(false)
	require.NoError(t, n.begin(h))
	owner, err := NewRollbackContainment(n.faults)
	require.NoError(t, err)
	key, body := []byte("class/D01-contract-fixture"), []byte("labelled synthetic owner contract")
	charge := func(gas uint64) error { n.class.charged += gas; return nil }
	stage := func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
		return n.imp.stageRecordOwned(op, key, 0, nil, body, n.hash(h), charge)
	}
	unchanged := func(expected error, execute func() error) {
		t.Helper()
		root, journal := qualSP224State(t, n.store)
		require.ErrorIs(t, execute(), expected)
		after, entries := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, entries)
		require.Empty(t, owner.outputs)
		require.Empty(t, n.value("pending", key))
		require.Empty(t, n.final(string(key)))
	}
	run := func(fn func(*rollbackOperation) (*vmcommon.VMOutput, error)) error {
		return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := fn(op)
			if e != nil || out == nil {
				return nil, e
			}
			return []*vmcommon.VMOutput{out}, nil
		})
	}
	unchanged(errInvalidMetaContext, func() error {
		out, e := stage(nil)
		require.Nil(t, out)
		return e
	})
	unchanged(ErrFinalityImport, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return n.imp.stageRecordOwned(op, key, 0, nil, body, n.hash(h), nil)
		})
	})
	unchanged(ErrFinalityImport, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return n.imp.stageRecordOwned(op, key, 0, nil, body, sp226Hash([]byte("different fixture origin")), charge)
		})
	})
	unchanged(errPendingFinal, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return n.imp.stageRecordOwned(op, key, 0, nil, nil, n.hash(h), charge)
		})
	})
	activationErr := errors.New("fixture activation denied")
	n.imp.args.Activation = func(uint32, uint64) error { return activationErr }
	unchanged(activationErr, func() error { return run(stage) })
	n.imp.args.Activation = nil
	// No price is interpreted as free finalization.
	fixtureGas := n.class.gas
	n.class.gas = 0
	unchanged(ErrFinalityImport, func() error { return run(stage) })
	require.Zero(t, n.class.charged)
	n.class.gas = fixtureGas // Existing SP2-22 synthetic fixture value only.
	refused := errors.New("original owner refused")
	unchanged(refused, func() error {
		return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := stage(op)
			require.NoError(t, e)
			require.NotNil(t, out)
			require.NotEmpty(t, n.value("pending", key))
			return []*vmcommon.VMOutput{out}, refused
		})
	})
	// Same fixture, original owner's success. The pending item is not final.
	require.NoError(t, run(stage))
	require.Len(t, owner.outputs, 1)
	require.Equal(t, vmcommon.Ok, owner.outputs[0].ReturnCode)
	require.NotEmpty(t, n.value("pending", key))
	require.Empty(t, n.final(string(key)))
	root := n.commit(h)
	reopened := n.restart(root)
	require.Equal(t, root, reopened.root())
	require.NotEmpty(t, reopened.value("pending", key))
	require.Empty(t, reopened.final(string(key)))
	n.imp = n.owner()
	require.Equal(t, root, n.root())
	carrier := n.run(n.next(true))
	m := n.meta([]data.HeaderHandler{carrier}, []data.HeaderHandler{h})
	b := n.next(false, m, n.meta(nil, nil), n.meta(nil, nil))
	require.NoError(t, n.begin(b))
	require.NotEmpty(t, n.final(string(key)))
	require.Empty(t, n.value("pending", key))
	n.commit(b)
	require.Len(t, n.imp.CommittedObservations(), 1)
}

func TestQualR24D01UnfundedFinalityClass(t *testing.T) {
	var absent *d01EnrollmentProducer
	out, absentErr := absent.stageEnrollment(nil, nil, nil, nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, absentErr, errD01Enrollment)
	require.Nil(t, out)
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cda, fca := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
	for _, current := range []bool{false, true} {
		before, journal := qualSP224State(t, w.store)
		err := w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			var out *vmcommon.VMOutput
			var e error
			if current {
				out, e = w.producer.stageCurrentization(op, w.ctx, nil, nil, holderCurrentEnrollmentBinding{}, nil)
			} else {
				out, e = w.producer.stageEnrollment(op, w.ctx, nil, nil, cda, fca, proof, pc, pf)
			}
			require.Nil(t, out)
			require.ErrorIs(t, e, errD01Enrollment)
			return nil, nil // Even a swallowed refusal belongs to the original owner.
		})
		require.ErrorIs(t, err, errD01Enrollment)
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, entries)
		require.Empty(t, w.boundary.outputs)
	}
}

// Only the physical pending/final adapter is exercised. The established
// SP2-22 test class and D01 assessment fixture stand in for the uninstalled
// native class and real independent assessment; neither is source credit.
func TestQualR24D01PhysicalFinalityAdapterSYNTHETIC(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cda, fca := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
	n := newSP222Node(t, core.MetachainShardId, true)
	n.store = w.store
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = w.store, w.c.marshaller, w.c.hasher
	args.Activation = func(uint32, uint64) error { return nil } // isolated synthetic component
	args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class, d01HolderCurrentizationClass: n.class}
	qualPre10S04PromotionR1Inputs(t, &args, n)
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20)) // existing evaluated-header fixture geometry
	require.NoError(t, n.begin(h))
	w.clock.End(w.ctx)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	w.ctx, err = clock.Begin(h)
	require.NoError(t, err)
	w.clock, w.time = clock, qualClockSource(clock, w.store)
	w.producer.time, w.owner.reader.time = w.time, w.time
	key := w.producer.enrollmentKey(body.scope)
	want, err := w.producer.checkedRecord(body, proof, pc, pf)
	require.NoError(t, err)
	charge := func(gas uint64) error { n.class.charged += gas; return nil }
	prepare := func() ([]byte, []byte, error) {
		return w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof, pc, pf)
	}
	run := func(fn func(*rollbackOperation) (*vmcommon.VMOutput, error)) error {
		return w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := fn(op)
			if e != nil {
				require.Nil(t, out)
				return nil, e
			}
			require.NotNil(t, out)
			return []*vmcommon.VMOutput{out}, nil
		})
	}
	stage := func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
		return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, prepare)
	}
	unchanged := func(wantErr error, fn func() error) {
		t.Helper()
		before, journal := qualSP224State(t, w.store)
		outputs := len(w.boundary.outputs)
		pending := n.value("pending", key)
		require.ErrorIs(t, fn(), wantErr)
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, entries)
		require.Len(t, w.boundary.outputs, outputs)
		require.Equal(t, pending, n.value("pending", key))
	}
	// Selected mapping does not supply the missing class funding or evidence.
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageEnrollment(op, w.ctx, n.imp, charge, cda, fca, proof, pc, pf)
		})
	})
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01ExactPendingRetry, prepare)
		})
	})
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, nil, d01NewInitialRecord, prepare)
		})
	})
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, nil, n.imp, charge, d01NewInitialRecord, prepare)
		})
	})
	// A currentization key is not an enrollment key on the metachain.
	// Registering a synthetic test class does not authorize the wrong locus.
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, func() ([]byte, []byte, error) {
				return append([]byte(d01HolderCurrentizationClass), key[len(d01HolderEnrollmentClass):]...), want, nil
			})
		})
	})
	require.Zero(t, n.class.charged)
	originalShard := n.imp.args.SelfShardID
	n.imp.args.SelfShardID = 0
	unchanged(errD01Enrollment, func() error { return run(stage) })
	n.imp.args.SelfShardID = originalShard
	unchanged(errInvalidRegistrationRecord, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, func() ([]byte, []byte, error) {
				return key, bytes.Repeat([]byte{1}, w.c.maxBytes), nil
			})
		})
	})
	unchanged(ErrInactiveHeaderTime, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, func() ([]byte, []byte, error) {
				k, raw, e := prepare()
				require.NoError(t, e)
				w.clock.End(w.ctx)
				return k, raw, e
			})
		})
	})
	w.ctx, err = w.clock.Begin(h)
	require.NoError(t, err)
	fixtureGas := n.class.gas
	n.class.gas = 0
	unchanged(ErrFinalityImport, func() error { return run(stage) })
	require.Zero(t, n.class.charged)
	n.class.gas = fixtureGas // existing test fixture tariff, not a D01 selection
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, func() ([]byte, []byte, error) {
				return []byte("ordinary"), want, nil
			})
		})
	})
	// Real D01 possession verification still precedes any stage.
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01NewInitialRecord, func() ([]byte, []byte, error) {
				return w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof, pc, nil)
			})
		})
	})
	// A historical detached record is not a finality envelope. Both
	// the legacy fixture write and the rejected new write roll back together.
	unchanged(errD01Enrollment, func() error {
		return w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			require.NoError(t, w.producer.retainEnrollment(op, w.ctx, cda, fca, proof, pc, pf))
			_, direct, e := w.gate.replica(key)
			require.NoError(t, e)
			require.Equal(t, want, direct)
			out, e := stage(op)
			require.Nil(t, out)
			require.ErrorIs(t, e, errD01Enrollment)
			return nil, e
		})
	})
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	_, beforeBudget, err := w.gate.replica(budgetKey)
	require.NoError(t, err)
	beforeBudget = bytes.Clone(beforeBudget)
	require.NoError(t, run(stage))
	require.Equal(t, fixtureGas, n.class.charged)
	pending := n.value("pending", key)
	require.NotEmpty(t, pending)
	candidateBody, err := w.producer.d01FinalBody(key, pending)
	require.NoError(t, err)
	require.Equal(t, want, candidateBody)
	fields, err := w.c.unframe(pending, 5)
	require.NoError(t, err)
	for i, invalid := range [][]byte{[]byte("other key"), certificateNumber(1), []byte("predecessor"), nil, []byte("short origin")} {
		changed := append([][]byte(nil), fields...)
		changed[i] = invalid
		malformed, e := w.c.frame(changed...)
		require.NoError(t, e)
		unchanged(errD01Enrollment, func() error {
			got, readErr := w.producer.d01FinalBody(key, malformed)
			require.Nil(t, got)
			return readErr
		})
	}

	r := &pendingFinalRecords{codec: w.c}
	finalKey, err := r.key("final", key)
	require.NoError(t, err)
	_, afterBudget, err := w.gate.replica(budgetKey)
	require.NoError(t, err)
	require.Equal(t, binary.BigEndian.Uint64(beforeBudget)+1, binary.BigEndian.Uint64(afterBudget))
	require.Equal(t, binary.BigEndian.Uint64(beforeBudget[8:])+uint64(len(finalKey)+len(pending)), binary.BigEndian.Uint64(afterBudget[8:]))
	require.Empty(t, n.final(string(key)))
	_, direct, err := w.gate.replica(key)
	require.NoError(t, err)
	require.Empty(t, direct, "no second direct D01 record")
	_, err = w.producer.readD01FinalRecord(key)
	require.ErrorIs(t, err, errD01Enrollment)
	unchanged(errD01Enrollment, func() error { return run(stage) })
	require.Equal(t, fixtureGas, n.class.charged)
	// Exact retry of the proved pending object is a finality-layer no-op,
	// not another initial enrollment operation or another charge.
	beforeRetry, retryJournal := qualSP224State(t, w.store)
	outputs := len(w.boundary.outputs)
	require.NoError(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01ExactPendingRetry, prepare)
		require.NoError(t, e)
		require.Nil(t, out)
		return nil, e
	}))
	afterRetry, afterRetryJournal := qualSP224State(t, w.store)
	require.Equal(t, beforeRetry, afterRetry)
	require.Equal(t, retryJournal, afterRetryJournal)
	require.Len(t, w.boundary.outputs, outputs)
	require.Equal(t, pending, n.value("pending", key))
	require.Equal(t, fixtureGas, n.class.charged)
	// A different authenticated body cannot replace the exact pending item.
	original := w.source.material
	w.source.material.roleScope = sp226Hash([]byte("alternate labelled synthetic role-scope assessment"))
	otherProof := qualD01AssessmentProof(t, w.c, body.statement, w.private, w.source.material)
	otherDigest, err := w.producer.controlDigest(body.statement, otherProof)
	require.NoError(t, err)
	otherPC, otherPF := qualD01Proof(t, w.cda, otherDigest), qualD01Proof(t, w.fca, otherDigest)
	otherKey, otherBody, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, otherProof, otherPC, otherPF)
	require.NoError(t, err)
	require.Equal(t, key, otherKey)
	require.NotEqual(t, want, otherBody)
	unchanged(errD01Enrollment, func() error {
		return run(func(op *rollbackOperation) (*vmcommon.VMOutput, error) {
			return w.producer.stageVerifiedD01Record(op, w.ctx, n.imp, charge, d01ExactPendingRetry, func() ([]byte, []byte, error) {
				return w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, otherProof, otherPC, otherPF)
			})
		})
	})
	w.source.material = original
	require.Equal(t, fixtureGas, n.class.charged)
	n.commit(h)
	w.clock.End(w.ctx)
	// Existing native metachain import promotes after the complete predicate.
	n.run(n.next(true))
	n.run(n.next(false))
	n.run(n.next(false))
	b := n.next(false)
	require.NoError(t, n.begin(b))
	observed, err := w.producer.readD01FinalRecord(key)
	require.NoError(t, err)
	require.Equal(t, want, observed)
	require.Empty(t, n.value("pending", key))
	n.revert()
	_, err = w.producer.readD01FinalRecord(key)
	require.ErrorIs(t, err, errD01Enrollment)
	require.NotEmpty(t, n.value("pending", key))
	require.NoError(t, n.begin(b))
	n.commit(b)
	// Cold native accounts reopen at the committed root; the new reader has
	// no in-memory result or cached positive decision.
	root := n.root()
	restarted := qualSP224Reopen(t, w.store)
	afterRoot, afterJournal := qualSP224State(t, restarted)
	require.Equal(t, root, afterRoot)
	require.Zero(t, afterJournal)
	reader := &d01EnrollmentProducer{gate: sp238Gate(t, restarted)}
	observed, err = reader.readD01FinalRecord(key)
	require.NoError(t, err)
	require.Equal(t, want, observed)
	// A second initial operation cannot replace the finalized observation.
	next := n.next(false)
	require.NoError(t, next.SetTimeStamp(21))
	require.NoError(t, n.begin(next))
	w.ctx, err = w.clock.Begin(next)
	require.NoError(t, err)
	w.boundary = n.imp.records.boundary
	require.NoError(t, w.boundary.nativeOwns(w.store))
	w.producer.boundary = w.boundary
	unchanged(errD01Enrollment, func() error { return run(stage) })
	w.clock.End(w.ctx)
	n.revert()
	// The selected native final-key serializer error is not absence.
	failure := errors.New("fixture final-key serializer unavailable")
	originalMarshal := reader.gate.codec.marshaller
	reader.gate.codec.marshaller = &f2CovMarshalFault{Marshalizer: originalMarshal, failAt: 1, err: failure}
	observed, err = reader.readD01FinalRecord(key)
	require.ErrorIs(t, err, failure)
	require.Nil(t, observed)
	reader.gate.codec.marshaller = originalMarshal
	gotRoot, gotJournal := qualSP224State(t, restarted)
	require.Equal(t, afterRoot, gotRoot)
	require.Equal(t, afterJournal, gotJournal)
}

// Reuses the native parent binding and real D01 verifier. The independently
// unavailable canonical source still refuses; the existing interface recorder
// is solely the labelled synthetic local contract control (not a source).
func TestQualR24D01PhysicalCurrentizationEnvelopeSYNTHETIC(t *testing.T) {
	source, w, request := qualFresh19D01Native(t, false, true)
	w.owner.current = source
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	ceb, err := decodeCEB(w.c, current.body)
	require.NoError(t, err)
	binding, err := source.admission.currentEnrollmentBinding(request.Binding, current, ceb)
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.store)
	key, raw, err := w.producer.verifiedCurrentizationRecord(w.ctx, binding, request.Evidence)
	require.ErrorIs(t, err, errD01Enrollment)
	require.Nil(t, key)
	require.Nil(t, raw)
	after, entries := qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, entries)
	source.canonical = w.current // existing fixture, no actual canonical evidence
	key, raw, err = w.producer.verifiedCurrentizationRecord(w.ctx, binding, request.Evidence)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(key, []byte(d01HolderCurrentizationClass)))
	_, shard := w.ctx.HeaderIdentity()
	require.NotEqual(t, core.MetachainShardId, shard)
	require.Equal(t, d01HolderCurrentizationClass, d01ClassForShard(shard))
	require.Equal(t, d01HolderEnrollmentClass, d01ClassForShard(core.MetachainShardId))
	origin, _ := w.ctx.HeaderIdentity()
	records := &pendingFinalRecords{codec: w.c}
	envelope, err := records.encode(pendingFinalCandidate{key: key, body: raw, origin: origin})
	require.NoError(t, err)
	got, err := w.producer.d01FinalBody(key, envelope)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	fields, err := w.c.unframeBatch(true, got, 2)
	require.NoError(t, err)
	require.Equal(t, request.Statement, fields[0])
	require.Equal(t, request.Evidence, fields[1])
	after, entries = qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, entries)
	// The exact currentization statement now reaches the native pending owner.
	// This class and tariff are the existing labelled SP2-22 test fixture.
	require.Same(t, w.c.hasher, source.finality.args.Hasher)
	require.Same(t, w.c.marshaller, source.finality.args.Marshaller)
	fixture, ok := source.finality.args.Classes[d01HolderCurrentizationClass].(*sp222Class)
	require.True(t, ok)
	require.NotNil(t, fixture)
	charge := func(gas uint64) error { fixture.charged += gas; return nil }
	t.Run("registered test class still cannot enable native staging", func(t *testing.T) {
		root, journal := qualSP224State(t, w.store)
		verificationCalls := w.current.calls
		err := w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, stageErr := w.producer.stageCurrentization(op, w.ctx, source.finality, charge, binding, request.Evidence)
			require.Nil(t, out)
			return nil, stageErr
		})
		require.ErrorIs(t, err, errD01Enrollment)
		require.Equal(t, verificationCalls, w.current.calls)
		require.Zero(t, fixture.charged)
		require.Empty(t, w.boundary.outputs)
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, entries)
	})
	prepare := func() ([]byte, []byte, error) {
		return w.producer.verifiedCurrentizationRecord(w.ctx, binding, request.Evidence)
	}
	run := func(mode d01StageMode, candidate func() ([]byte, []byte, error)) error {
		return w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, stageErr := w.producer.stageVerifiedD01Record(op, w.ctx, source.finality, charge, mode, candidate)
			if stageErr != nil || mode == d01ExactPendingRetry {
				require.Nil(t, out)
				return nil, stageErr
			}
			require.NotNil(t, out)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			return []*vmcommon.VMOutput{out}, nil
		})
	}
	refuse := func(candidate func() ([]byte, []byte, error)) {
		root, journal := qualSP224State(t, w.store)
		require.ErrorIs(t, run(d01NewInitialRecord, candidate), errD01Enrollment)
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, entries)
		require.Empty(t, w.boundary.outputs)
		require.Zero(t, fixture.charged)
	}
	// Absent canonical source, same native fixture; no staging or charge.
	source.canonical = nil
	refuse(prepare)
	source.canonical = w.current
	// Enrollment class at a shard must refuse even if registered in the
	// isolated SP2-22 fixture.
	refuse(func() ([]byte, []byte, error) {
		return append([]byte(d01HolderEnrollmentClass), key[len(d01HolderCurrentizationClass):]...), raw, nil
	})
	require.NoError(t, run(d01NewInitialRecord, prepare))
	require.Equal(t, fixture.gas, fixture.charged)
	pendingKey, err := records.key("pending", key)
	require.NoError(t, err)
	pending, err := records.read(pendingKey)
	require.NoError(t, err)
	require.Equal(t, envelope, pending)
	final, _, err := records.final(key)
	require.NoError(t, err)
	require.Empty(t, final)
	root, retryJournal := qualSP224State(t, w.store)
	outputs := len(w.boundary.outputs)
	require.NoError(t, run(d01ExactPendingRetry, prepare))
	gotRoot, gotJournal := qualSP224State(t, w.store)
	require.Equal(t, root, gotRoot)
	require.Equal(t, retryJournal, gotJournal)
	require.Len(t, w.boundary.outputs, outputs)
	require.Equal(t, fixture.gas, fixture.charged)

	// A physical pending currentization is not a current enrollment fact.
	// The existing locality bridge must refuse it, without any mutation or
	// additional output, even after an exact pending retry.
	root, retryJournal = qualSP224State(t, w.store)
	require.ErrorIs(t, w.gate.verifyD01HolderEnrollment(w.producer, w.ctx, binding), errD01Enrollment)
	gotRoot, gotJournal = qualSP224State(t, w.store)
	require.Equal(t, root, gotRoot)
	require.Equal(t, retryJournal, gotJournal)
	require.Len(t, w.boundary.outputs, outputs)
	require.Equal(t, fixture.gas, fixture.charged)
}

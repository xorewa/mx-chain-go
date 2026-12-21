package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state/dataTrieValue"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled test-only suppliers for the established reference contracts.
// No actual S02 assessment, interpretation authority or history is granted.
type qualPre10S04ErrorReferences struct {
	*qualClaudeR31D01Source
	refs  []LocalDependencyReference
	fault error
	calls int
}

func (s *qualPre10S04ErrorReferences) ReadAuthenticatedD01EnrollmentReferences(_ *HeaderTimeContext, _, _ []byte) ([]LocalDependencyReference, error) {
	s.calls++
	return s.refs, s.fault
}

type qualPre10S04ErrorInterpretation struct {
	*initialProfileTestHistory
	refs      D01EnrollmentInterpretationReferences
	calls     int
	afterRead func()
	fault     error
}

func (s *qualPre10S04ErrorInterpretation) ReadAuthenticatedD01EnrollmentInterpretationAt(_ *HeaderTimeContext, _ [32]byte, _ []byte) (D01EnrollmentInterpretationReferences, error) {
	s.calls++
	if s.afterRead != nil {
		s.afterRead()
	}
	return s.refs, s.fault
}

type qualX24NonComparableInterpretation struct {
	*qualPre10S04ErrorInterpretation
	_ []byte // A supplier value containing a slice has no comparable owner identity.
}

// The selected parent, INITIAL minimum, protected records and profile pin
// use the actual native fixture. External history and reference suppliers
// remain labelled test inputs for this isolated error-class check.
func TestQualPre10S04ManifestErrorClasses(t *testing.T) {
	profile := []byte(`{"params":{"min_timelock":{"TEST":5}}}`)
	input := qualR50ProfileInput(t, profile)
	x := newQualR31C1MetaProfileWithInput(t, &input)
	x.requireRead(t)

	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cda, fca := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	key, raw, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof,
		qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest))
	require.NoError(t, err)
	original := w.c.hasher.Compute("labelled source execution for error-class control")
	envelope, err := (&pendingFinalRecords{codec: w.c}).encode(pendingFinalCandidate{key: key, body: raw, origin: original})
	require.NoError(t, err)

	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: x.db, Marshaller: w.c.marshaller,
		Hasher: w.c.hasher, RecordBytes: w.c.maxBytes})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	// BeginBlock already owns the native journal, including its R1 write.
	boundary := x.owner.records.boundary
	require.NoError(t, boundary.nativeOwns(x.db))
	refSource := &qualPre10S04ErrorReferences{qualClaudeR31D01Source: w.source}
	interpretation := &qualPre10S04ErrorInterpretation{initialProfileTestHistory: x.source}
	x.owner.args.Source = interpretation
	clock := qualClockSource(x.clock, x.db)
	owner, err := newD01EnrollmentAssessmentOwner(gate, clock, w.domain, w.bounds, refSource, w.current)
	require.NoError(t, err)
	p, err := newD01EnrollmentProducer(gate, boundary, clock, owner, w.domain, w.bounds, RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	makeRef := func(id string, material []byte) LocalDependencyReference {
		ref := LocalDependencyReference{Kind: []byte("S04-error-class-test-only"), ID: []byte(id), Version: []byte{1}, Hash: w.c.hasher.Compute(string(material))}
		require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
			return nil, gate.installDependency(ref, material)
		}))
		return ref
	}
	refSource.refs = []LocalDependencyReference{makeRef("assessment", []byte("labelled assessment reference material"))}
	interpretation.refs = D01EnrollmentInterpretationReferences{
		Profile: makeRef("profile", profile), Schema: makeRef("schema", []byte("labelled schema")), Gas: makeRef("gas", []byte("labelled gas")),
	}
	identity, shard := x.ctx.HeaderIdentity()
	coords := &d01EnrollmentReplicaCoordinates{scope: body.scope, key: key, envelope: envelope,
		original: original, finalizedAt: w.c.hasher.Compute("labelled finality"), target: w.c.hasher.Compute(string(envelope)),
		consumer: shard, consumerIdentity: identity, shards: []uint32{0, 1},
		requiredSet: w.c.hasher.Compute(string(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}))),
		authorities: [2]LocalDependencyReference{programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca)},
	}
	refs := append([]LocalDependencyReference{}, coords.authorities[:]...)
	refs = append(refs, refSource.refs...)
	refs = append(refs, interpretation.refs.Profile, interpretation.refs.Schema, interpretation.refs.Gas)
	expected, err := LocalDependencyCommitment(w.c.hasher, refs)
	require.NoError(t, err)
	root, journal := qualSP224State(t, x.db)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, pos := qualSP224State(t, x.db)
		require.Equal(t, root, after)
		require.Equal(t, journal, pos)
	}
	call := func() (*d01EnrollmentApplicationPhase, error) {
		var phase *d01EnrollmentApplicationPhase
		err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			var readErr error
			phase, readErr = p.resolveD01EnrollmentManifest(op, x.ctx, x.owner, coords)
			return nil, readErr
		})
		return phase, err
	}
	control := func(t *testing.T) {
		t.Helper()
		before := interpretation.calls
		phase, err := call()
		require.NoError(t, err)
		require.NotNil(t, phase)
		require.Equal(t, expected, phase.dependencies)
		require.Equal(t, coords.target, phase.target)
		require.Equal(t, w.c.hasher.Compute(string(raw)), phase.enrollmentHash)
		require.Equal(t, before+1, interpretation.calls)
		unchanged(t)
	}
	refuse := func(t *testing.T, want error, reads int) {
		t.Helper()
		beforeRef, beforeInterpretation := refSource.calls, interpretation.calls
		phase, err := call()
		require.ErrorIs(t, err, want)
		if errors.Is(want, vm.ErrDRWAValidatorSetUnavailable) {
			// Round 57: the native reader keeps the node-local class.
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.NotErrorIs(t, err, ErrFinalityImport)
		}
		require.Nil(t, phase)
		unchanged(t)
		require.Equal(t, beforeRef+1, refSource.calls)
		require.Equal(t, beforeInterpretation+reads, interpretation.calls)
	}
	control(t)
	t.Run("assessment-reference-read", func(t *testing.T) {
		native := fmt.Errorf("labelled native missing-set error: %w", vm.ErrDRWAValidatorSetUnavailable)
		refSource.fault = native
		refuse(t, native, 0)
		refSource.fault = errD01Enrollment
		refuse(t, errD01Enrollment, 0)
		refSource.fault = nil
		saved := refSource.refs
		refSource.refs = nil
		refuse(t, errD01Enrollment, 0)
		refSource.refs = saved
		control(t)
	})
	// The SP2-58 native active reader keeps a node-local cause (Round 57:
	// keepNodeLocalFault) and its explicit shard-history hold, and normalizes
	// every other error. Test exactly the error it can return at each of the
	// two S04 observations; no S04 conversion may mask either.
	t.Run("first-native-profile-read", func(t *testing.T) {
		x.source.err = vm.ErrDRWAValidatorSetUnavailable
		refuse(t, vm.ErrDRWAValidatorSetUnavailable, 0)
		x.source.err = ErrInitialShardCanonicalHistoryUnavailable
		refuse(t, ErrInitialShardCanonicalHistoryUnavailable, 0)
		x.source.err = nil
		saved := x.input.ProfileParams
		x.input.ProfileParams = nil
		refuse(t, errCurrentLocalDependency, 0)
		x.input.ProfileParams = saved
		control(t)
	})
	t.Run("second-native-profile-read", func(t *testing.T) {
		// The interpretation callback is reached only after the first
		// native profile read succeeded with the exact configured pin.
		interpretation.afterRead = func() { x.source.err = vm.ErrDRWAValidatorSetUnavailable }
		refuse(t, vm.ErrDRWAValidatorSetUnavailable, 1)
		x.source.err = nil
		interpretation.afterRead = func() { x.source.err = ErrInitialShardCanonicalHistoryUnavailable }
		refuse(t, ErrInitialShardCanonicalHistoryUnavailable, 1)
		x.source.err, interpretation.afterRead = nil, nil
		control(t)
	})
	t.Run("changed-authenticated-profile", func(t *testing.T) {
		input := qualR50ProfileInput(t, []byte(`{"params":{"min_timelock":{"TEST":6}}}`))
		alternate := newQualR31C1MetaProfileWithInput(t, &input)
		alternate.requireRead(t)

		alternateHash, alternateShard := alternate.ctx.HeaderIdentity()
		require.Equal(t, identity, alternateHash)
		require.Equal(t, shard, alternateShard)
		require.NotEqual(t, x.initial.profileDigest, alternate.initial.profileDigest)
		alternateRoot, alternateJournal := qualSP224State(t, alternate.db)
		alternateRoot = bytes.Clone(alternateRoot)

		args := x.owner.args
		prior, initial := x.owner.metaControlPrior, x.owner.metaControlInitial
		t.Cleanup(func() {
			x.owner.args = args
			x.owner.metaControlPrior, x.owner.metaControlInitial = prior, initial
			interpretation.afterRead = nil
		})
		// Rebind the test importer after the first authenticated read. Both
		// fixtures resolve the same header, with different protected profiles.
		interpretation.afterRead = func() {
			x.owner.args.Accounts = alternate.owner.args.Accounts
			x.owner.args.MetaControlInitial = alternate.owner.args.MetaControlInitial
			x.owner.args.InitialPlaneDeploymentIdentity = alternate.owner.args.InitialPlaneDeploymentIdentity
			x.owner.args.Source = alternate.source
			x.owner.metaControlPrior = alternate.owner.metaControlPrior
			x.owner.metaControlInitial = alternate.owner.metaControlInitial

			got, err := x.owner.readNativeInitialActiveProfile(x.ctx)
			require.NoError(t, err)
			require.Equal(t, alternate.initial.profileDigest, got)
		}
		refuse(t, errCurrentLocalDependency, 1)
		finalRoot, finalJournal := qualSP224State(t, alternate.db)
		require.Equal(t, alternateRoot, finalRoot)
		require.Equal(t, alternateJournal, finalJournal)
	})
	t.Run("foreign-assessment-owner", func(t *testing.T) {
		p.evidence = w.owner
		t.Cleanup(func() { p.evidence = owner })
		phase, err := call()
		require.ErrorIs(t, err, errD01Enrollment)
		require.Nil(t, phase)
		unchanged(t)
	})
	t.Run("missing-interpretation-capability", func(t *testing.T) {
		x.owner.args.Source = x.source
		t.Cleanup(func() { x.owner.args.Source = interpretation })
		before := refSource.calls
		phase, err := call()
		require.ErrorIs(t, err, errCurrentLocalDependency)
		require.Nil(t, phase)
		require.Equal(t, before, refSource.calls)
		unchanged(t)
	})
	t.Run("non-comparable-interpretation-owner", func(t *testing.T) {
		x.owner.args.Source = qualX24NonComparableInterpretation{qualPre10S04ErrorInterpretation: interpretation}
		t.Cleanup(func() { x.owner.args.Source = interpretation })
		refuse(t, errCurrentLocalDependency, 0)
	})
	malformedBodyEnvelope, err := (&pendingFinalRecords{codec: w.c}).encode(pendingFinalCandidate{
		key: key, body: []byte{0xff}, origin: original,
	})
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		want error
		edit func(*d01EnrollmentReplicaCoordinates)
	}{
		{"malformed-final-envelope", errD01Enrollment, func(c *d01EnrollmentReplicaCoordinates) {
			c.envelope = []byte{0xff}
		}},
		{"malformed-enrollment-body", errInvalidRegistrationRecord, func(c *d01EnrollmentReplicaCoordinates) {
			c.envelope = malformedBodyEnvelope
			c.target = w.c.hasher.Compute(string(c.envelope))
		}},
		{"different-original-execution", errD01Enrollment, func(c *d01EnrollmentReplicaCoordinates) {
			c.original = w.c.hasher.Compute("different execution")
		}},
		{"different-authority-version", errD01Enrollment, func(c *d01EnrollmentReplicaCoordinates) {
			c.authorities[1].Version = []byte("different version")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := *coords
			t.Cleanup(func() { *coords = saved })
			tc.edit(coords)
			assessmentReads, interpretationReads := w.source.reads, interpretation.calls
			phase, err := call()
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, phase)
			require.Equal(t, assessmentReads, w.source.reads)
			require.Equal(t, interpretationReads, interpretation.calls)
			unchanged(t)
		})
	}
	t.Run("rejected-assessment", func(t *testing.T) {
		// Invalidate the authenticated material while retaining the signed body.
		assessmentReads, referenceReads := w.source.reads, refSource.calls
		material := w.source.qualD01AssessmentMaterial
		w.source.qualD01AssessmentMaterial = &qualD01AssessmentMaterial{
			statement: body.statement,
			material:  w.material([]byte("different statement")),
		}
		t.Cleanup(func() { w.source.qualD01AssessmentMaterial = material })
		phase, err := call()
		require.ErrorIs(t, err, errD01Enrollment)
		require.Nil(t, phase)
		require.Equal(t, assessmentReads+1, w.source.reads)
		require.Equal(t, referenceReads, refSource.calls)
		unchanged(t)
	})
	t.Run("missing-assessment-reference-material", func(t *testing.T) {
		saved := refSource.refs
		ref := saved[0]
		ref.Version = []byte("unretained version")
		refSource.refs = []LocalDependencyReference{ref}
		t.Cleanup(func() { refSource.refs = saved })
		refuse(t, errCurrentLocalDependency, 0)
	})
	t.Run("interpretation-source-error", func(t *testing.T) {
		fault := errors.New("interpretation reference read failed")
		interpretation.fault = fault
		t.Cleanup(func() { interpretation.fault = nil })
		refuse(t, fault, 1)
	})
	t.Run("missing-schema-material", func(t *testing.T) {
		saved := interpretation.refs.Schema
		interpretation.refs.Schema.Version = []byte("unretained version")
		t.Cleanup(func() { interpretation.refs.Schema = saved })
		refuse(t, errCurrentLocalDependency, 1)
	})
	t.Run("wrong-required-shard-set", func(t *testing.T) {
		saved := coords.requiredSet
		coords.requiredSet = w.c.hasher.Compute("different required shard roster")
		t.Cleanup(func() { coords.requiredSet = saved })
		refuse(t, errD01Enrollment, 1)
	})
	t.Run("manifest-native-refusals", func(t *testing.T) {
		// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
		// These changes leave the already authenticated native parent and
		// protected reference records intact. Each refusal must be read-only.
		refusal := func(want error) {
			t.Helper()
			phase, e := call()
			require.Nil(t, phase)
			if want == nil {
				require.Error(t, e)
			} else {
				require.ErrorIs(t, e, want)
			}
			unchanged(t)
		}
		t.Run("assessment-owner-missing", func(t *testing.T) {
			saved := p.evidence
			p.evidence = (*d01EnrollmentAssessmentOwner)(nil)
			refusal(errD01Enrollment)
			p.evidence = saved
			control(t)
		})
		t.Run("interpretation-owner-missing", func(t *testing.T) {
			saved := x.owner.args.Source
			x.owner.args.Source = x.source
			refusal(errCurrentLocalDependency)
			x.owner.args.Source = saved
			control(t)
		})
		t.Run("malformed-final-envelope", func(t *testing.T) {
			saved := coords.envelope
			coords.envelope = []byte("SYNTHETIC malformed final envelope")
			refusal(errD01Enrollment)
			coords.envelope = saved
			control(t)
		})
		t.Run("malformed-enrollment-body", func(t *testing.T) {
			savedEnvelope, savedTarget := coords.envelope, coords.target
			bad, e := (&pendingFinalRecords{codec: p.gate.codec}).encode(pendingFinalCandidate{
				key: coords.key, body: []byte("SYNTHETIC malformed enrollment body"), origin: coords.original,
			})
			require.NoError(t, e)
			coords.envelope, coords.target = bad, p.gate.codec.hasher.Compute(string(bad))
			refusal(nil)
			coords.envelope, coords.target = savedEnvelope, savedTarget
			control(t)
		})
		t.Run("wrong-target", func(t *testing.T) {
			saved := coords.target
			coords.target = p.gate.codec.hasher.Compute("SYNTHETIC wrong target")
			refusal(errD01Enrollment)
			coords.target = saved
			control(t)
		})
		t.Run("wrong-authority", func(t *testing.T) {
			saved := coords.authorities[0]
			coords.authorities[0].Hash = p.gate.codec.hasher.Compute("SYNTHETIC wrong authority")
			refusal(errD01Enrollment)
			coords.authorities[0] = saved
			control(t)
		})
		t.Run("unresolved-assessment-reference", func(t *testing.T) {
			saved := refSource.refs
			missing := saved[0]
			missing.ID = []byte("SYNTHETIC absent reference")
			refSource.refs = []LocalDependencyReference{missing}
			refusal(errCurrentLocalDependency)
			refSource.refs = saved
			control(t)
		})
		t.Run("unresolved-interpretation-reference", func(t *testing.T) {
			saved := interpretation.refs
			interpretation.refs.Schema.ID = []byte("SYNTHETIC absent schema")
			refusal(errCurrentLocalDependency)
			interpretation.refs = saved
			control(t)
		})
	})
	control(t)
}

// Inject a native leaf-decoder error at the actual balanced data-tracker
// read, not at the preceding account/root or logical envelope decoder.
type qualPre10S04PriorLeafFault struct {
	marshal.Marshalizer
	fault error
	calls int
}

func (m *qualPre10S04PriorLeafFault) Unmarshal(v interface{}, raw []byte) error {
	if _, ok := v.(*dataTrieValue.TrieLeafData); ok {
		m.calls++
		if m.fault != nil {
			return m.fault
		}
	}
	return m.Marshalizer.Unmarshal(v, raw)
}

var qualPre10S04PriorReadFault = errors.New("labelled native selected parent leaf read failed")

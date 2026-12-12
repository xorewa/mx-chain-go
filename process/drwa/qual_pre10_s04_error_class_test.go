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
}

func (s *qualPre10S04ErrorInterpretation) ReadAuthenticatedD01EnrollmentInterpretationAt(_ *HeaderTimeContext, _ [32]byte, _ []byte) (D01EnrollmentInterpretationReferences, error) {
	s.calls++
	if s.afterRead != nil {
		s.afterRead()
	}
	return s.refs, nil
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
	unchanged := func() {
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
	control := func() {
		before := interpretation.calls
		phase, err := call()
		require.NoError(t, err)
		require.NotNil(t, phase)
		require.Equal(t, expected, phase.dependencies)
		require.Equal(t, coords.target, phase.target)
		require.Equal(t, w.c.hasher.Compute(string(raw)), phase.enrollmentHash)
		require.Equal(t, before+1, interpretation.calls)
		unchanged()
	}
	refuse := func(want error, reads int) {
		beforeRef, beforeInterpretation := refSource.calls, interpretation.calls
		phase, err := call()
		require.ErrorIs(t, err, want)
		require.Nil(t, phase)
		unchanged()
		require.Equal(t, beforeRef+1, refSource.calls)
		require.Equal(t, beforeInterpretation+reads, interpretation.calls)
	}
	control()
	t.Run("assessment-reference-read", func(t *testing.T) {
		native := fmt.Errorf("labelled native missing-set error: %w", vm.ErrDRWAValidatorSetUnavailable)
		refSource.fault = native
		refuse(native, 0)
		refSource.fault = errD01Enrollment
		refuse(errD01Enrollment, 0)
		refSource.fault = nil
		saved := refSource.refs
		refSource.refs = nil
		refuse(errD01Enrollment, 0)
		refSource.refs = saved
		control()
	})
	// The existing SP2-58 native active reader normalizes ALL errors
	// internally except its explicit shard-history hold. Test exactly the
	// error it can return at each of the two S04 observations. A future
	// owner-side correction must not be masked by another S04 conversion.
	t.Run("first-native-profile-read", func(t *testing.T) {
		x.source.err = vm.ErrDRWAValidatorSetUnavailable
		refuse(ErrFinalityImport, 0)
		x.source.err = ErrInitialShardCanonicalHistoryUnavailable
		refuse(ErrInitialShardCanonicalHistoryUnavailable, 0)
		x.source.err = nil
		saved := x.input.ProfileParams
		x.input.ProfileParams = nil
		refuse(errCurrentLocalDependency, 0)
		x.input.ProfileParams = saved
		control()
	})
	t.Run("second-native-profile-read", func(t *testing.T) {
		// The interpretation callback is reached only after the first
		// native profile read succeeded with the exact configured pin.
		interpretation.afterRead = func() { x.source.err = vm.ErrDRWAValidatorSetUnavailable }
		refuse(ErrFinalityImport, 1)
		x.source.err = nil
		interpretation.afterRead = func() { x.source.err = ErrInitialShardCanonicalHistoryUnavailable }
		refuse(ErrInitialShardCanonicalHistoryUnavailable, 1)
		x.source.err, interpretation.afterRead = nil, nil
		control()
	})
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

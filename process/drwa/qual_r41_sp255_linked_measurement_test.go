package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

// Read-only measurement of the exact existing P11 class plans, independent
// of class admission or signatures. The complete CEB is retained; no opaque
// fixture plan is substituted and no nested operation is executed.
func TestQualR41SP255ActualPlanFootprint(t *testing.T) {
	for _, roles := range [][]string{{scopedPA}, {scopedPR}, {scopedPA, scopedPR}} {
		f := newQualRecovery(t, "OPEN", roles...)
		class, err := f.p.classForPayload(f.payload)
		require.NoError(t, err)
		p := f.w.proposal(string(class), sp238SToken, f.payload)
		envelope, digest, id := f.w.identity(p)
		key, err := f.w.g.key("action", f.w.g.domain, id)
		require.NoError(t, err)
		framed, err := batch.New(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil).Marshal()
		require.NoError(t, err)
		fields, err := f.w.g.codec.unframe(f.payload, 2)
		require.NoError(t, err)
		linked, err := batch.New(fields[0], fields[1], id).Marshal()
		require.NoError(t, err)
		p.payload = linked
		envelope, digest, id = f.w.identity(p)
		linkedKey, err := f.w.g.key("action", f.w.g.domain, id)
		require.NoError(t, err)
		linkedRecord, err := batch.New(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil).Marshal()
		require.NoError(t, err)
		flatBytes, linkedBytes := uint64(len(key)+len(framed)), uint64(len(linkedKey)+len(linkedRecord))
		t.Logf("P11 class=%s CEB=%d plan=%d flat record=%d linked record=%d", class, len(f.target.raw), len(fields[1]), flatBytes, linkedBytes)
		require.Equal(t, protectedDependencyAggregate, f.w.g.aggregateFootprint.totalBytes)
		require.Greater(t, linkedBytes, flatBytes)
		require.False(t, protectedReservationFits(flatBytes, linkedBytes, protectedDependencyRecords))
	}
}

func TestQualR41SP255LinkedPlanReadOnly(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	c := f.node.codec
	old, err := decodeProgrammeRecoveryPayload(c, f.payload)
	require.NoError(t, err)
	require.Empty(t, old.parent)
	parent := sp226Hash([]byte("detached parent identity"))
	linked := qualRecordFrame(qualRecordFrame(old.roles...), old.plan, parent)
	body, err := decodeProgrammeRecoveryPayload(c, linked)
	require.NoError(t, err)
	require.Equal(t, parent, body.parent)
	require.Equal(t, old.plan, body.plan)
	class, err := f.p.classForPayload(linked)
	require.NoError(t, err)
	require.Equal(t, qualRecoveryClasses.pa, class)
	plan, deps, raw, err := f.p.plan(f.genesis.body.token, linked)
	require.NoError(t, err)
	require.Equal(t, old.plan, raw)
	require.Equal(t, f.target.raw, plan.targetBody)
	require.NotEmpty(t, deps)
	// The read-only parser does not make a linked plan write-eligible.
	require.False(t, f.p.matchesClass(class, linked))
	_, err = f.p.classForPayload(qualRecordFrame(qualRecordFrame([]byte("unallocated role")), old.plan))
	require.Error(t, err)
	_, err = f.p.classForPayload(nil)
	require.Error(t, err)
	for _, malformed := range [][]byte{
		nil,
		qualRecordFrame(qualRecordFrame(old.roles...), nil),
		qualRecordFrame(nil, old.plan),
		qualRecordFrame(qualRecordFrame(old.roles...), old.plan, []byte("short")),
		qualRecordFrame(qualRecordFrame([]byte(scopedPA), []byte(scopedPR)), old.plan, parent),
	} {
		_, err = decodeProgrammeRecoveryPayload(c, malformed)
		require.Error(t, err)
	}
}

func TestQualR41SP255NativeDependencyPhaseRead(t *testing.T) {
	f := newQualRecovery(t, "WIND_DOWN_SEALED", scopedPA)
	f.startRecovery()
	parent, _, _, err := f.w.g.load(f.action)
	require.NoError(t, err)
	h := f.w.g.host.(*protectedAdmissionHost)
	reader, ok := h.recoveryDependencyReader(parent.proposal.class)
	require.True(t, ok)
	require.Same(t, f.p, reader)
	// Detached child identity: this test exercises only the authoritative
	// phase reader, not child admission, signatures or an effect.
	req := protectedRecoveryDependencyRequest{
		parent: parent.id, parentDigest: parent.digest, token: parent.proposal.token,
		child: sp226Hash([]byte("detached child document")), childDigest: sp226Hash([]byte("detached child digest")),
		target: scopedSA,
	}
	rootBefore, err := f.w.store.RootHash()
	require.NoError(t, err)
	journal := f.w.store.JournalLen()
	_, err = reader.ReadProtectedRecoveryDependency(req)
	require.Error(t, err, "no driver-phase authority fact")
	f.rh.essentialRole, f.rh.essentialPhase = scopedSA, "FENCED"
	fact, err := reader.ReadProtectedRecoveryDependency(req)
	require.NoError(t, err)
	require.Equal(t, parent.id, fact.parent)
	require.Equal(t, req.child, fact.child)
	require.Equal(t, scopedSA, fact.essentialRole)
	require.True(t, fact.cannotExpire && fact.cannotCancel)
	for _, alter := range []func(*protectedRecoveryDependencyRequest){
		func(r *protectedRecoveryDependencyRequest) { r.parent = nil },
		func(r *protectedRecoveryDependencyRequest) { r.parent = sp226Hash([]byte("absent document")) },
		func(r *protectedRecoveryDependencyRequest) { r.target = scopedFCA },
		func(r *protectedRecoveryDependencyRequest) { r.target = scopedPR },
	} {
		bad := req
		alter(&bad)
		_, err = reader.ReadProtectedRecoveryDependency(bad)
		require.Error(t, err)
	}
	withoutGAS := *f.p
	requal := *f.p.requal
	requal.gas = nil
	withoutGAS.requal = &requal
	_, err = withoutGAS.ReadProtectedRecoveryDependency(req)
	require.Error(t, err)
	withoutPolicy := *f.p
	withoutPolicy.host = struct{ programmeRecoveryHost }{f.rh}
	_, err = withoutPolicy.ReadProtectedRecoveryDependency(req)
	require.Error(t, err)
	rootAfter, err := f.w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootBefore, rootAfter)
	require.Equal(t, journal, f.w.store.JournalLen())

	// Detached/isolated test store missing a mandatory native record. The
	// read-only producer must not manufacture the absent phase or reservation.
	headKey, err := f.p.key(req.token)
	require.NoError(t, err)
	headRaw := f.node.value(headKey)
	f.node.put(headKey, nil)
	_, err = reader.ReadProtectedRecoveryDependency(req)
	require.Error(t, err)
	f.node.put(headKey, headRaw)
	_, reservationKey, err := f.p.requal.epochKeys(req.token, 2)
	require.NoError(t, err)
	reservation := f.node.value(reservationKey)
	f.node.put(reservationKey, nil)
	_, err = reader.ReadProtectedRecoveryDependency(req)
	require.Error(t, err)
	f.node.put(reservationKey, reservation)
}

func TestQualR41SP255NoUnboundFenceOrAttestation(t *testing.T) {
	var gate *LocalDependencyGate
	require.Error(t, gate.VerifyRecoveryClosureFence(nil, 0, nil))
	_, err := gate.ReadRecoveryTerminalAttestation(nil, 0, nil)
	require.Error(t, err)
}

// Compare the installed P11 class roster with the existing independent
// authority table as ordinary data, without signatures or transitions.
// The generic D03 dependency tested in SP2-28 is not itself a P11 plan.
func TestQualR41SP255P11RoleComposition(t *testing.T) {
	parentRows := [][]string{{scopedPA}, {scopedPR}, {scopedPA, scopedPR}}
	essentialPairs, independentPairs := 0, 0
	for _, parent := range parentRows {
		root, err := recoveryRoles(parent)
		require.NoError(t, err)
		for _, child := range []string{scopedPA, scopedPR} {
			if !root[child] {
				continue
			}
			essentialPairs++
			row, err := scopedRecoveryRowFor([]string{child}, true)
			require.NoError(t, err)
			roles := append([]string{row.proposer, row.admission}, row.execution...)
			independent := true
			for _, missing := range parent {
				for _, signer := range roles {
					independent = independent && signer != missing
				}
			}
			if independent {
				independentPairs++
			}
		}
	}
	require.Equal(t, 2, essentialPairs)
	require.Zero(t, independentPairs)
	t.Logf("P11 only: %d essential cross-role pairs, %d independently eligible while root target remains unavailable", essentialPairs, independentPairs)
}

package drwa

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type x49D01PublicRoster struct {
	Role          string   `json:"role"`
	TestRosterID  string   `json:"test_roster_id"`
	SetIDHex      string   `json:"set_id_hex"`
	NativeBodyHex string   `json:"native_body_hex"`
	NativeHashHex string   `json:"native_body_hash_hex"`
	PublicKeysHex []string `json:"ordered_public_keys_hex"`
	Threshold     uint64   `json:"threshold"`
	Version       uint64   `json:"version"`
}

type x49D01PublicRosterPacket struct {
	Label     string               `json:"label"`
	SeedLabel string               `json:"public_seed_label"`
	Tree      string               `json:"source_tree"`
	Programme string               `json:"programme_label_for_component_test"`
	OwnerHex  string               `json:"owner_hex"`
	Rosters   []x49D01PublicRoster `json:"rosters"`
}

// The admitted R1 recipe is wholly public. Private halves exist only in this
// test process; this fixture supplies no owner-199 possession or appointment.
func x49D01ComponentRoster(t *testing.T, packet x49D01PublicRosterPacket,
	roster x49D01PublicRoster, owner []byte) (qualSP227Binding, []ed25519.PrivateKey, []byte) {
	t.Helper()
	require.Equal(t, uint64(0), roster.Version)
	require.Equal(t, uint64(3), roster.Threshold)
	require.Len(t, roster.PublicKeysHex, 5)
	require.Equal(t, fmt.Sprintf("%s|%s", packet.SeedLabel, roster.Role), roster.TestRosterID)
	setID, err := hex.DecodeString(roster.SetIDHex)
	require.NoError(t, err)
	require.Equal(t, sp226Hash([]byte(roster.TestRosterID)), setID)
	binding := qualSP227Binding{ID: roster.TestRosterID, Programme: packet.Programme,
		Role: roster.Role, Threshold: roster.Threshold}
	keys := make([]ed25519.PrivateKey, 5)
	for i, expected := range roster.PublicKeysHex {
		preimage := fmt.Sprintf("%s|%s|%s|member-%d", packet.SeedLabel, packet.Tree, roster.Role, i)
		seed := sha256.Sum256([]byte(preimage))
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		public := keys[i].Public().(ed25519.PublicKey)
		require.Equal(t, expected, hex.EncodeToString(public))
		binding.Members = append(binding.Members, bytes.Clone(public))
	}
	raw := qualD01AuthorityBody(binding, owner)
	require.Equal(t, roster.NativeBodyHex, hex.EncodeToString(raw))
	require.Equal(t, roster.NativeHashHex, hex.EncodeToString(sp226Hash(raw)))
	return binding, keys, raw
}

func x49D01ComponentProof(keys []ed25519.PrivateKey, digest []byte, indices ...int) []byte {
	entries := make([][]byte, len(indices))
	for i, index := range indices {
		entries[i] = qualRecordFrame(certificateNumber(uint64(index)), ed25519.Sign(keys[index], digest))
	}
	return qualRecordFrame(entries...)
}

// R1 ADMIT is limited to this in-process threshold component. The exact
// owner-199 production selection must continue to reject both test rosters.
func TestX49D01SyntheticP2ThresholdComponent(t *testing.T) {
	raw, err := os.ReadFile("testdata/x49_d01_synthetic_p2_roster.json")
	require.NoError(t, err)
	require.Equal(t, "67dd8397ec2de6da269da4139f12e6b1a23058c4e8562d15cbdbe737798c7ab6",
		fmt.Sprintf("%x", sha256.Sum256(raw)), "exact X41-admitted public packet")
	var packet x49D01PublicRosterPacket
	require.NoError(t, json.Unmarshal(raw, &packet))
	require.Equal(t, "SYNTHETIC TEST ONLY; PUBLICLY DERIVABLE; NO AUTHENTIC POSSESSION", packet.Label)
	require.Equal(t, "DRWA/X49/D01/P2-COMPONENT-TEST-ONLY/v1", packet.SeedLabel)
	require.Equal(t, "8e7397144c5fe88aac26436228d5b74642ce41b5", packet.Tree)
	require.Equal(t, syntheticC01Programme, packet.Programme)
	require.Len(t, packet.Rosters, 2)
	owner, err := hex.DecodeString(packet.OwnerHex)
	require.NoError(t, err)
	w := qualClaudeR31D01NewWorld(t, packet.Programme)
	component, err := newD01EnrollmentProducer(w.gate, w.boundary, w.time, &qualD01Evidence{},
		w.domain, w.bounds, RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	cda, cdaKeys, cdaRaw := x49D01ComponentRoster(t, packet, packet.Rosters[0], owner)
	fca, fcaKeys, fcaRaw := x49D01ComponentRoster(t, packet, packet.Rosters[1], owner)
	require.Equal(t, scopedCDA, cda.Role)
	require.Equal(t, scopedFCA, fca.Role)
	body, err := component.enrollmentBody(cdaRaw, fcaRaw)
	require.NoError(t, err)
	assessment := []byte("TEST-ONLY independently assessed case placeholder")
	digest, err := component.controlDigest(body.statement, assessment)
	require.NoError(t, err)
	cdaProof := x49D01ComponentProof(cdaKeys, digest, 0, 1, 2)
	fcaProof := x49D01ComponentProof(fcaKeys, digest, 0, 1, 2)
	encoded, err := component.checkedRecord(body, assessment, cdaProof, fcaProof)
	require.NoError(t, err)
	require.NotEmpty(t, encoded)
	require.LessOrEqual(t, len(encoded), component.gate.codec.maxBytes)

	for name, proofs := range map[string][2][]byte{
		"missing_CDA_possession": {nil, fcaProof},
		"missing_FCA_possession": {cdaProof, nil},
		"two_CDA_members":        {x49D01ComponentProof(cdaKeys, digest, 0, 1), fcaProof},
		"repeated_CDA_index":     {x49D01ComponentProof(cdaKeys, digest, 0, 0, 1), fcaProof},
		"wrong_role":             {fcaProof, cdaProof},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := component.checkedRecord(body, assessment, proofs[0], proofs[1])
			require.Error(t, err)
		})
	}
	_, err = component.checkedRecord(body, []byte("TEST-ONLY changed assessment"), cdaProof, fcaProof)
	require.Error(t, err)
	changed := cda
	changed.Members = append([][]byte(nil), cda.Members...)
	changed.Members[0], changed.Members[1] = changed.Members[1], changed.Members[0]
	changedBody, err := component.enrollmentBody(qualD01AuthorityBody(changed, owner), fcaRaw)
	require.NoError(t, err)
	_, err = component.checkedRecord(changedBody, assessment, cdaProof, fcaProof)
	require.Error(t, err, "the reordered roster changes indexed possession")
	_, err = component.checkedRecord(body, bytes.Repeat([]byte{1}, component.gate.codec.maxBytes), cdaProof, fcaProof)
	require.Error(t, err, "over-limit record cannot be encoded")

	require.False(t, matchesD01AssessmentSelection(body), "production still pins owner-199")
	reads := w.source.reads
	productionProof := w.admit(t, body.statement)
	require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, productionProof), errD01Enrollment)
	require.Equal(t, reads, w.source.reads, "production refuses before the assessment source")
	require.False(t, selectedC01ScopeData(holderCurrentEnrollmentBinding{control: HolderAppliedPlaneBinding{CEBEpoch: 1},
		programme: []byte(packet.Programme), owner: owner,
		cda: holderEnrollmentReference(body.cda), fca: holderEnrollmentReference(body.fca)}),
		"the holder production scope still pins owner-199")
}

package drwa

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Owner211's exact M199 public material remains fixture data. Neither the
// selected keys, programme nor body commitments are product policy. The
// native class remains held until its competent owning profile is admitted.
func TestQualF5Owner211BootstrapPublicMaterialAndClass(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_owner211_public_bootstrap_rosters.json")
	require.NoError(t, err)
	var input struct {
		Source string `json:"source_sha256"`
		Issuer string `json:"issuer_public_address_hex"`
		Origin string `json:"origin_public_address_hex"`
		Supply string `json:"supply_authority_body_hex"`
		Bodies []struct {
			Role, Body string
		} `json:"public_roster_bodies"`
	}
	require.NoError(t, json.Unmarshal(raw, &input))
	require.Equal(t, "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1", input.Source)
	store := qualRegistrationStore(t, 0)
	records, err := newRegistrationRecords(store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	codec, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	require.Len(t, input.Bodies, 3)
	decoded := make(map[string]*authorityBody)
	for _, entry := range input.Bodies {
		material, err := hex.DecodeString(entry.Body)
		require.NoError(t, err)
		body, err := codec.decode(material)
		require.NoError(t, err)
		require.Equal(t, entry.Role, string(body.role))
		require.Equal(t, uint64(3), body.threshold)
		require.Len(t, body.members, 5)
		decoded[entry.Role] = body
	}
	a, pa, ira := decoded[scopedIPAA], decoded[scopedPA], decoded[scopedIRA]
	require.NotNil(t, a)
	require.NotNil(t, pa)
	require.NotNil(t, ira)
	require.Equal(t, a.owner, pa.owner)
	require.Equal(t, a.owner, ira.owner)
	require.Equal(t, a.programme, pa.programme)
	require.Equal(t, a.programme, ira.programme)
	require.True(t, bootstrapAuthoritiesDisjoint(a, pa))
	require.True(t, bootstrapAuthoritiesDisjoint(a, ira))
	require.True(t, bootstrapAuthoritiesDisjoint(pa, ira))
	require.True(t, nativeBootstrapIndependentPurposeHeld(ira.role))
	require.False(t, nativeBootstrapIndependentPurposeHeld([]byte(scopedPR)))
	require.False(t, nativeBootstrapIndependentPurposeHeld(a.role))
	require.False(t, nativeBootstrapIndependentPurposeHeld(pa.role))
	// These exact public bodies are not the class owner. The existing
	// native legacy policy must not alias any of these named roles.
	for _, role := range [][]byte{a.role, pa.role, ira.role, []byte(scopedCDA), []byte(scopedFCA)} {
		_, err := nativeBootstrapClassRole(role)
		require.Error(t, err)
	}

	// Read actual native current purpose heads without any appointment or
	// proof installation. The public bodies cannot establish currentness.
	clock := qualHeaderTimeOwner(t)
	context, err := clock.Begin(&block.MetaBlockV3{Epoch: 10, TimestampMs: 100})
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	admissions, err := newScopedAdmissionRecords(store, boundary, records.marshaller, records.hasher, []byte("component-domain"),
		scopedAdmissionLimits{4096, 100, 1 << 20, 100}, registrationNoMandate{}, qualClockSource(clock, store))
	require.NoError(t, err)
	reader, err := newAuthorityBodyCodec(admissions.codec, codec.bounds)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	for _, request := range []struct {
		purpose string
		role    []byte
	}{{registrationAdmissionPurpose, a.role}, {registrationPurposeIndependent, ira.role}} {
		current, reference, err := admissions.readAuthorityPurposeHead(context, a.owner, a.programme, request.purpose, request.role, reader)
		require.Error(t, err)
		require.Nil(t, current)
		require.Nil(t, reference)
	}

	// The shared current typed owner must not supply a class from a public
	// candidate, or return a current legacy result for an unappointed scope.
	for _, role := range [][]byte{ira.role, []byte(scopedPR)} {
		current, err := admissions.readBootstrapIndependentPurpose(context, a.owner, a.programme, role, reader)
		require.Error(t, err)
		require.Nil(t, current.body)
		require.Nil(t, current.lineage)
		require.Empty(t, current.classRole)
	}

	// The existing native one-certificate owners explicitly hold the IRA
	// selection rather than infer a new approval. No payload or state is
	// supplied; the role comes from the decoded public fixture.
	ingress := &RegistrationIngress{args: ArgsRegistrationIngress{IndependentRole: ira.role}}
	for _, construct := range []func(uint64, uint64) (LeaseOperation, error){ingress.AdmissionOperation, ingress.IntentCancellationOperation} {
		operation, err := construct(1, 1)
		require.NoError(t, err)
		output, err := operation(LeaseOperationCall{})
		require.ErrorIs(t, err, errInvalidAuthoritySignatures)
		require.Nil(t, output)
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

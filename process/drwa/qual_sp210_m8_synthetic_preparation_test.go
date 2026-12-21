//go:build drwa_d16_qualification

package drwa

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// This detached test candidate re-pins one source lock after the R-8 key
// constant move. It has no keygen, addresses, signatures, store, provisioning,
// startup or native state. Independent requalification remains pending.
func TestQualM8OrdinarySyntheticPreparation(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp210_m8_synthetic_preparation.json")
	require.NoError(t, err)
	const digest = "57538f427699e4dcd3872b072a139b10ff81323b3350b34cb27cd61df4810712"
	got, err := ReadM8SyntheticPreparation(raw, digest)
	require.NoError(t, err)
	require.Equal(t, digest, got.FixtureSHA256)
	require.Equal(t, map[RootLineage]uint64{
		RootDrwaAuthAdmin: 4, RootRecoveryAuthority: 6, RootNetworkGovernance: 6,
	}, got.RootCounts)
	require.Equal(t, map[RootLineage]uint64{
		RootDrwaAuthAdmin: 3, RootRecoveryAuthority: 5, RootNetworkGovernance: 4,
	}, got.ProposedThresholds)
	require.Equal(t, uint64(4), got.RootCeremoniesMatched)
	require.Equal(t, "M8-SYNTHETIC-PUBLIC-V0", got.ProposedProfileReference)
	require.Equal(t, uint64(2), got.ProposedSchemaCount)
	require.Equal(t, "606e9e2ecffc6aa24176d4708d154a82a3c4eeeb53a5d53cbd2e9e91e8c07a84", got.DetachedReferenceCommitmentHex)

	var doc m8PreparationDocument
	require.NoError(t, json.Unmarshal(raw, &doc))
	for path, label := range map[string]string{
		"rootEffectivity.go":                   "root_effectivity_source_sha256",
		"rootSuccessionRequirements.go":        "root_succession_source_sha256",
		"bootstrapReadiness.go":                "bootstrap_profile_owner_source_sha256",
		"minimumGenesis.go":                    "minimum_genesis_source_sha256",
		"../../config/drwaInitialProgramme.go": "minimum_genesis_input_source_sha256",
	} {
		source, err := os.ReadFile(path)
		require.NoError(t, err)
		hash := sha256.Sum256(source)
		require.Equal(t, doc.SourceLocks[label], hex.EncodeToString(hash[:]), label)
	}
	require.Equal(t, "c1a38d47987ca691349f64266d4b3f6e7a5b97a6", doc.SourceLocks["node_parent_commit"])
	require.Equal(t, "PROPOSED-FOR-EXACT-OWNER-ACCEPTANCE", doc.Disposition)
	require.Len(t, doc.Unresolved, 7)
	for _, key := range []string{
		"technical_root_authority_body_and_pointer_format",
		"technical_root_enrolled_public_key_roster_and_cold_conditions",
		"technical_root_current_and_successor_proofs_and_timing",
		"network_governance_constitutional_consent_and_adopter",
		"complete_release_public_data_registry_and_canonical_format",
		"native_genesis_root_and_public_schema_loader_and_readback",
		"owner_exact_artifact_acceptance",
	} {
		require.Contains(t, doc.Unresolved, key)
		require.Nil(t, doc.Unresolved[key])
	}
	require.Equal(t, []string{"ROUTE_RESTRICTED", "ELIGIBILITY_RESTRICTED", "COMPLIANCE_RESTRICTED", "OPERATION_RESTRICTED"}, doc.Profile.Schemas[1].Fields[0].Enum)
	require.Equal(t, "PROGRAM_ADMIN_MUTABLE", doc.Profile.Schemas[0].Fields[1].Mutation)
	require.Equal(t, uint64(1000), *doc.Profile.Schemas[0].Fields[2].MaxUnsigned)
	require.Empty(t, doc.Profile.CompatibilityEdges)
	// Independently framed expected commitment used by the existing owner,
	// not an assertion that the profile content or genesis installation is verified.
	authority, err := hex.DecodeString(doc.Reference.Authority)
	require.NoError(t, err)
	reference := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"),
		authority, []byte(doc.Reference.Creation), []byte(doc.Profile.Reference), []byte(doc.Reference.Network)))
	require.Equal(t, got.DetachedReferenceCommitmentHex, hex.EncodeToString(reference))
}

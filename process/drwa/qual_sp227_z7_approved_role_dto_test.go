package drwa

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Positive, synthetic DTO readback of the already adopted R03 writer policy.
// Consume actual SP2-03 symbolic roster DTOs without generating keys, signing,
// installing authority, or invoking an admission/effect host. This checks the
// decoded request's owned fields and the existing policy plan, not real authority.
func TestQualSP227Z7ApprovedWriterRoleDTO(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_27_synthetic_rosters.json")
	require.NoError(t, err)
	var fixture struct {
		Synthetic bool              `json:"synthetic_only"`
		Rosters   []qualSP227Roster `json:"programme_authority_roster_fixtures"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.True(t, fixture.Synthetic)
	require.Len(t, fixture.Rosters, 60)
	programmes := map[string]map[string]qualSP227Roster{}
	for _, roster := range fixture.Rosters {
		if programmes[roster.Programme] == nil {
			programmes[roster.Programme] = map[string]qualSP227Roster{}
		}
		programmes[roster.Programme][roster.Role] = roster
	}
	require.Len(t, programmes, 6)
	ids := make([]string, 0, len(programmes))
	for id := range programmes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// R03 (owner-adopted synthetic policy r4) selects the two mandatory
	// decision writers and a separate optional reconciliation writer.
	roles := []string{scopedCDA, scopedFCA, scopedIRA}
	for _, id := range ids {
		id := id
		t.Run(id, func(t *testing.T) {
			rosters := programmes[id]
			require.Len(t, rosters, 10)
			for _, role := range roles {
				roster, ok := rosters[role]
				require.True(t, ok)
				require.Equal(t, id, roster.Programme)
				require.Equal(t, role, roster.Role)
				t.Run(role, func(t *testing.T) {
					// These labels are only local decoded DTO data, not a native
					// identity, appointment, proof, key or authorization request.
					r := scopedAuthorityRequest{
						use: scopedDecisionWriter, phase: scopedDirect, purpose: roster.Role, locus: core.MetachainShardId,
						domain: []byte("synthetic DTO readback"), scope: []byte(roster.Programme), subject: []byte("ordinary DTO subject"),
						action: []byte("ordinary DTO action"), owner: []byte("ordinary DTO label"), digest: []byte("ordinary DTO digest"),
					}
					cloned := r.clone()
					require.Equal(t, r, cloned)
					for _, pair := range [][2][]byte{{r.domain, cloned.domain}, {r.scope, cloned.scope}, {r.subject, cloned.subject}, {r.action, cloned.action}, {r.owner, cloned.owner}, {r.digest, cloned.digest}} {
						require.True(t, bytes.Equal(pair[0], pair[1]))
						require.NotSame(t, &pair[0][0], &pair[1][0])
					}
					require.Nil(t, cloned.nonce, "no approved native nonce for this synthetic DTO")
					ceb := []byte("ordinary synthetic CEB label")
					view := scopedAuthorityView{request: cloned.clone(), memberRule: scopedSyntheticThresholdOnly, reconciliationEnabled: true,
						writer: &scopedWriterContext{subject: bytes.Clone(cloned.subject), digest: bytes.Clone(cloned.digest), ceb: bytes.Clone(ceb), currentCEB: bytes.Clone(ceb)}}
					proofs, bindings, err := scopedAuthorityPlan(cloned, view)
					require.NoError(t, err)
					require.Equal(t, []scopedAuthorityRequirement{{role: role, kind: "writer", source: scopedCurrent}}, proofs)
					want := make([]scopedAuthorityRequirement, 0, len(roles))
					for _, writer := range roles {
						want = append(want, scopedAuthorityRequirement{role: writer, kind: "writer", source: scopedCurrent})
					}
					require.Equal(t, want, bindings)
					require.Equal(t, r, cloned, "ordinary planning does not alter decoded DTO")
				})
			}
		})
	}
}

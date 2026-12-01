package drwa

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Additional adopted experimental rows introduced after the independent
// original P01-P17 model. Check only positive decoded plan DTOs; no native
// authority, key creation, signature or installation is involved.
func TestQualF4SP227AdoptedSyntheticControlMatrix(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_27_synthetic_rosters.json")
	require.NoError(t, err)
	var fixture struct {
		Synthetic bool              `json:"synthetic_only"`
		Rosters   []qualSP227Roster `json:"programme_authority_roster_fixtures"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.True(t, fixture.Synthetic)
	byProgramme := map[string]map[string]qualSP227Roster{}
	for _, record := range fixture.Rosters {
		if byProgramme[record.Programme] == nil {
			byProgramme[record.Programme] = map[string]qualSP227Roster{}
		}
		require.NotContains(t, byProgramme[record.Programme], record.Role)
		byProgramme[record.Programme][record.Role] = record
	}
	require.Len(t, byProgramme, 6)
	rows := []struct {
		name, lifecycle, activation, role, kind string
		use                                     scopedAuthorityUse
	}{
		{"setup seal", "SETUP", "Active", scopedPA, "approval", scopedSetupSeal},
		{"setup open", "SETUP_SEALED", "Active", scopedPA, "approval", scopedSetupOpen},
		{"admission decision", "ACTIVE", "BootstrapDeny", scopedIPAA, "admission", scopedAdmissionDecisionRecord},
	}
	cells, approvals := 0, uint64(0)
	for programme, rosters := range byProgramme {
		for _, row := range rows {
			t.Run(programme+"/"+row.name, func(t *testing.T) {
				c := qualSP227Healthy(row.use, scopedDirect, "", false, false, false)
				c.lrc, c.activation = row.lifecycle, row.activation
				request := qualSP227Request(c, programme)
				view := qualSP227View(c, request)
				wants := []scopedAuthorityRequirement{{role: row.role, kind: row.kind, source: scopedCurrent}}
				proofs, bindings, err := scopedAuthorityPlan(request, view)
				require.NoError(t, err)
				require.Equal(t, wants, proofs)
				require.Equal(t, wants, bindings)
				roster, ok := rosters[row.role]
				require.True(t, ok)
				require.Len(t, roster.Members, 5)
				require.Equal(t, uint64(3), roster.Threshold)
				cells++
				approvals += roster.Threshold
			})
		}
	}
	require.Equal(t, 18, cells)
	require.Equal(t, uint64(54), approvals)
}

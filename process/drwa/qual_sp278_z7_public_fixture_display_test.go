package drwa

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// This test only projects descriptive labels from the existing experimental
// fixture. It does not read or produce signing material, or establish an
// authority, a certificate wire format, a state value or admission.
func TestQualSP278Z7ExperimentalFixtureDisplayReadback(t *testing.T) {
	var fixture struct {
		Experimental bool `json:"experimental"`
		Scoped       struct {
			Kind        string `json:"kind"`
			Phase       uint64 `json:"phase"`
			TargetShard uint64 `json:"target_shard"`
			NotBefore   uint64 `json:"not_before"`
			Until       uint64 `json:"until"`
			Use         uint64 `json:"use"`
		} `json:"scoped_authority"`
		Supply struct {
			Family           uint64 `json:"family"`
			CEBEpoch         uint64 `json:"ceb_epoch"`
			OriginShard      uint64 `json:"origin_shard"`
			CumulativeIssued uint64 `json:"cumulative_issued"`
			LiveSupply       uint64 `json:"live_supply"`
			NextSupplyNonce  uint64 `json:"next_supply_nonce"`
		} `json:"supply_evidence"`
		Transfer struct {
			CEBEpoch   uint64 `json:"ceb_epoch"`
			NotBefore  uint64 `json:"not_before"`
			Until      uint64 `json:"until"`
			Quantity   uint64 `json:"quantity"`
			TokenNonce uint64 `json:"token_nonce"`
		} `json:"transfer_authorization"`
	}
	raw, err := os.ReadFile("testdata/sp2_78_experimental_fixtures.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.True(t, fixture.Experimental)
	decimal := func(v uint64) string { return strconv.FormatUint(v, 10) }
	for _, tc := range []struct {
		name   string
		fields []string
		want   string
	}{
		{"scoped_labels", []string{fixture.Scoped.Kind, decimal(fixture.Scoped.Phase), decimal(fixture.Scoped.TargetShard), decimal(fixture.Scoped.NotBefore), decimal(fixture.Scoped.Until), decimal(fixture.Scoped.Use)}, `["add","1","1","100","120","17"]`},
		{"supply_labels", []string{decimal(fixture.Supply.Family), decimal(fixture.Supply.CEBEpoch), decimal(fixture.Supply.OriginShard), decimal(fixture.Supply.CumulativeIssued), decimal(fixture.Supply.LiveSupply), decimal(fixture.Supply.NextSupplyNonce)}, `["0","3","1","1000000","999000","12"]`},
		{"transfer_labels", []string{decimal(fixture.Transfer.CEBEpoch), decimal(fixture.Transfer.NotBefore), decimal(fixture.Transfer.Until), decimal(fixture.Transfer.Quantity), decimal(fixture.Transfer.TokenNonce)}, `["3","1000","1060","1500","7"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(tc.fields)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(encoded))
			var restored []string
			require.NoError(t, json.Unmarshal(encoded, &restored))
			require.Equal(t, tc.fields, restored)
			t.Logf("display %s %s", tc.name, encoded)
		})
	}
}

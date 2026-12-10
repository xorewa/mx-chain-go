package processing

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Ordinary installed metachain routes only. Each batch runs through the native
// pool, preprocessor and SC processor; compare complete result bytes, not just
// the error string or an empty state-root delta.
func TestQualR41SP223OrdinaryMetachainResults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls []string
	}{
		{"unknown", []string{"ordinaryUnknown@01", "ordinaryOther"}},
		{"issuer", []string{"issue@01", "issueSemiFungible@01", "registerMetaESDT@01"}},
		{"management", []string{"setSpecialRole@414141@00@01", "pause@414141", "transferOwnership@414141@00", "wipe@414141@00"}},
		{"transfer_names", []string{"ESDTTransfer@414141@01", "ESDTNFTTransfer@414141@01@01@00", "MultiESDTNFTTransfer@00@01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native, configured := qualSP223Denial(t, false), qualSP223Denial(t, true)
			a, b := native.miniBlock(t, 0, tc.calls...), configured.miniBlock(t, 0, tc.calls...)
			require.Equal(t, a, b)
			left, err := native.process(a)
			require.NoError(t, err)
			right, err := configured.process(b)
			require.NoError(t, err)
			require.Equal(t, len(tc.calls)-1, left)
			require.Equal(t, left, right)
			require.NotEmpty(t, native.outcome(t))
			require.Equal(t, native.outcome(t), configured.outcome(t))
			require.Len(t, configured.results, len(native.results))
			for i, r := range native.results {
				expected, err := native.codec.Marshal(r)
				require.NoError(t, err)
				actual, err := configured.codec.Marshal(configured.results[i])
				require.NoError(t, err)
				require.Equal(t, expected, actual)
			}
		})
	}
}

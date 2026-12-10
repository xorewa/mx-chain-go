package processing

import (
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native construction, installed before enforcement, and installed at the
// enforcement epoch must agree for the same ordinary asset. The transaction
// changes ordinary state in every mode; equality of unchanged roots alone is
// not sufficient.
func TestQualR41SP222OrdinaryActivationBoundary(t *testing.T) {
	var expected *vmcommon.VMOutput
	var expectedRoot []byte
	var observed []qualFresh19CallTranscript
	for i, tc := range []struct {
		name       string
		configured bool
		epoch      uint32
	}{
		{"native", false, 12}, {"configured_before", true, 11}, {"configured_at", true, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := qualSP222ShardNode(t, tc.configured)
			require.NoError(t, n.hook.SetCurrentHeader(&block.Header{Epoch: tc.epoch, Round: 440, Nonce: 5}))
			if tc.configured {
				require.NoError(t, n.handler.BeginExecution())
			}
			before, err := n.store.RootHash()
			require.NoError(t, err)
			balanceBefore := n.balance(t, n.sender, qualSP225Ordinary)
			input := n.routes(qualSP225Ordinary)["transfer"]
			out, err := n.hook.ProcessBuiltInFunction(input)
			require.NoError(t, err)
			require.NotNil(t, out)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			root, err := n.store.Commit()
			require.NoError(t, err)
			require.NotEqual(t, before, root)
			balanceAfter := n.balance(t, n.sender, qualSP225Ordinary)
			require.Equal(t, balanceBefore-10, balanceAfter)
			observed = append(observed, qualFresh19Transcript(t, "transfer", tc.epoch, input, before, root, balanceBefore, balanceAfter, out, nil))
			if i == 0 {
				expected, expectedRoot = out, root
				return
			}
			require.Equal(t, expected, out)
			require.Equal(t, expectedRoot, root)
		})
	}
	require.Len(t, observed, 3)
	want, err := os.ReadFile("testdata/fresh19_sp222_activation_upstream_5123176d1f.json")
	require.NoError(t, err)
	require.Equal(t, want, qualFresh19TranscriptBytes(t, observed[:2]))
	require.Equal(t, want, qualFresh19TranscriptBytes(t, []qualFresh19CallTranscript{observed[2], observed[1]}))
}

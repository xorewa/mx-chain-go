package processing

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// The four selected-transition drivers are registered by a distinct source
// API. Raw encoded calls without an admitted selected transition still follow
// the ordinary failed-transaction path and leave the committed token intact.
func TestY19SP268SelectedDriversRefuseRawEncodedCalls(t *testing.T) {
	for _, function := range []string{
		drwa.RootAckCreditFunctionName,
		drwa.RootGasStartFunctionName,
		drwa.RootGasAdvanceFunctionName,
		drwa.RootGasRetryFunctionName,
	} {
		for _, args := range [][][]byte{nil, {bytes.Repeat([]byte{0x42}, 32), {0x01}}} {
			name, arguments := function, args
			t.Run(name+"/args="+string(rune('0'+len(arguments))), func(t *testing.T) {
				regulated := qualSP268MetaToken(true, "F")
				enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				ordinary := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				beforeRoot, err := enabled.user.RootHash()
				require.NoError(t, err)
				beforeRecord := qualSP268MetaRecord(t, enabled, regulated)
				input := qualSP225ESDTCall(name, arguments...)
				input.CallerAddr = bytes.Repeat([]byte{0x09}, 32)

				refused := qualSP268RunMeta(t, enabled, input)
				require.NoError(t, refused.err)
				require.NotEqual(t, vmcommon.Ok, refused.code)
				require.Equal(t, beforeRoot, refused.root)
				require.Equal(t, beforeRecord, qualSP268MetaRecord(t, enabled, regulated))

				unknown := qualSP268RunMeta(t, ordinary, input)
				require.NoError(t, unknown.err)
				require.Equal(t, unknown.code, refused.code)
			})
		}
	}
}

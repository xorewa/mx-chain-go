package processing

import (
	"bytes"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Compare ordinary raw burn calls through independently built native and
// classified shard hooks. No regulated identifiers or admission are used.
func TestQualR41SP222OrdinaryRawBurnEquivalence(t *testing.T) {
	var nativeTranscript, configuredTranscript []qualFresh19CallTranscript
	for _, tc := range qualFresh19RawBurnCases() {
		t.Run(tc.name, func(t *testing.T) {
			native := qualSP222ShardNode(t, false)
			enabled := qualSP222ShardNode(t, true)
			require.NoError(t, enabled.handler.BeginExecution())
			root, err := native.store.RootHash()
			require.NoError(t, err)
			other, err := enabled.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, other)
			cloneArgs := func() [][]byte {
				if tc.args == nil {
					return nil
				}
				args := make([][]byte, len(tc.args))
				for i, arg := range tc.args {
					args[i] = bytes.Clone(arg)
				}
				return args
			}
			nativeRecipient, configuredRecipient := native.sender, enabled.sender
			if tc.systemRecipient {
				nativeRecipient, configuredRecipient = core.ESDTSCAddress, core.ESDTSCAddress
			}
			before := native.balance(t, native.sender, qualSP225Ordinary)
			enabledBefore := enabled.balance(t, enabled.sender, qualSP225Ordinary)
			require.EqualValues(t, 100, before)
			require.Equal(t, before, enabledBefore)
			nativeJournal, enabledJournal := native.store.JournalLen(), enabled.store.JournalLen()
			original := native.call(core.BuiltInFunctionESDTBurn, nativeRecipient, cloneArgs()...)
			configured := enabled.call(core.BuiltInFunctionESDTBurn, configuredRecipient, cloneArgs()...)
			a, ae := native.hook.ProcessBuiltInFunction(original)
			aBalance := native.balance(t, native.sender, qualSP225Ordinary)
			aLive, err := native.store.RootHash()
			require.NoError(t, err)
			qualFresh19AssertRawBurn(t, tc, a, ae, before, aBalance, root, aLive, nativeJournal, native.store.JournalLen())
			b, be := enabled.hook.ProcessBuiltInFunction(configured)
			bBalance := enabled.balance(t, enabled.sender, qualSP225Ordinary)
			bLive, err := enabled.store.RootHash()
			require.NoError(t, err)
			qualFresh19AssertRawBurn(t, tc, b, be, enabledBefore, bBalance, other, bLive, enabledJournal, enabled.store.JournalLen())
			require.Equal(t, original.Arguments, configured.Arguments)
			require.Equal(t, ae, be)
			require.Equal(t, a, b)
			if ae != nil {
				require.Error(t, be)
			} else {
				require.NotNil(t, a)
			}
			ar, err := native.store.Commit()
			require.NoError(t, err)
			br, err := enabled.store.Commit()
			require.NoError(t, err)
			require.Equal(t, ar, br)
			require.Equal(t, aLive, ar)
			require.Equal(t, bLive, br)
			nativeTranscript = append(nativeTranscript, qualFresh19Transcript(t, tc.name, 12, original, root, ar, before, aBalance, a, ae))
			configuredTranscript = append(configuredTranscript, qualFresh19Transcript(t, tc.name, 12, configured, other, br, enabledBefore, bBalance, b, be))
		})
	}
	want, err := os.ReadFile("testdata/fresh19_sp222_raw_burn_upstream_5123176d1f.json")
	require.NoError(t, err)
	require.Equal(t, want, qualFresh19TranscriptBytes(t, nativeTranscript))
	require.Equal(t, want, qualFresh19TranscriptBytes(t, configuredTranscript))
}

package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary positive differential at the metachain processor, with the same
// extended committed pre-state in both worlds. This uses the existing paired
// factory test worlds; it does not assert installed B OPEN or live-chain credit.
func TestQualSP218OrdinaryIssuerPositiveNativeDifferential(t *testing.T) {
	native := qualLanetP43MetaNode(t, false)
	enabled := qualLanetP43MetaNode(t, true)
	require.Nil(t, native.owner)
	require.NoError(t, enabled.owner.BeginExecution())
	initial, err := native.user.RootHash()
	require.NoError(t, err)
	enabledInitial, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, initial, enabledInitial)
	nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
	enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
	run := func(name string, input *vmcommon.ContractCallInput) []*vmcommon.LogEntry {
		t.Helper()
		n, err := native.user.LoadAccount(input.CallerAddr)
		require.NoError(t, err)
		a, err := enabled.user.LoadAccount(input.CallerAddr)
		require.NoError(t, err)
		require.Equal(t, n.GetNonce(), a.GetNonce(), name)
		fromResults, fromLogs := len(nativeOut.results), len(nativeOut.logs)
		require.Equal(t, fromResults, len(enabledOut.results))
		require.Equal(t, fromLogs, len(enabledOut.logs))
		want, wantErr := nativeTx(qualLanetP43TxOf(input, n.GetNonce()))
		got, gotErr := enabledTx(qualLanetP43TxOf(input, a.GetNonce()))
		require.NoError(t, wantErr, name)
		require.NoError(t, gotErr, name)
		require.Equal(t, vmcommon.Ok, want, name)
		require.Equal(t, want, got, name)
		require.Equal(t, nativeOut.results[fromResults:], enabledOut.results[fromResults:], name)
		require.Equal(t, nativeOut.logs[fromLogs:], enabledOut.logs[fromLogs:], name)
		return nativeOut.logs[fromLogs:]
	}
	for _, ticker := range []string{"ORDONE", "ORDTWO"} {
		issue := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte(ticker), big.NewInt(1000).Bytes(), []byte{2}, []byte("canPause"), []byte("true"))
		issue.CallValue = big.NewInt(1000)
		logs := run("issue", issue)
		id := qualLanetP43TokenFromLogs(logs, "issue")
		require.NotEmpty(t, id)
		for _, action := range []struct{ call, log string }{{"pause", core.BuiltInFunctionESDTPause}, {"unPause", core.BuiltInFunctionESDTUnPause}} {
			logs = run(action.call, qualSP225ESDTCall(action.call, []byte(id)))
			require.Equal(t, id, qualLanetP43TokenFromLogs(logs, action.log))
		}
		expected, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(id)))
		require.NoError(t, err)
		actual, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(id)))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, expected.ReturnCode)
		require.Equal(t, expected, actual, "complete ordinary native query VM output including gas and output accounts")
	}
	wantRoot, err := native.user.Commit()
	require.NoError(t, err)
	gotRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.NotEqual(t, initial, wantRoot)
	require.Equal(t, wantRoot, gotRoot, "ordinary state including account/fee effects matches the native world")
	require.NoError(t, enabled.owner.Committed())
}

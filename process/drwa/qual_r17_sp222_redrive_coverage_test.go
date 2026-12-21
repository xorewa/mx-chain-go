package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Both redrive paths are read-only. Measure the actual native account reads
// on the admitted delivery and fail each of them in turn, preserving the
// recorded or settled member and never manufacturing an ACK.
func r17AssertRegistryRedriveReadFaults(t *testing.T, w *registrySettlementWorld, in *vmcommon.ContractCallInput, settled bool) {
	t.Helper()
	root := w.root()
	journal := w.store.JournalLen()
	w.faults.totals = make(map[string]int)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	if settled {
		require.Equal(t, in.Arguments[:2], out.ReturnData)
	} else {
		require.Empty(t, out.ReturnData)
	}
	totals := w.faults.totals
	w.faults.totals = nil
	for _, kind := range []string{"load", "read"} {
		require.Positive(t, totals[kind], kind)
		for at := 1; at <= totals[kind]; at++ {
			w.faults.kind, w.faults.at, w.faults.count = kind, at, 0
			out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			w.faults.kind = ""
			require.Error(t, err, "%s %d", kind, at)
			require.Nil(t, out)
			require.Equal(t, root, w.root())
			require.Equal(t, journal, w.store.JournalLen())
			// Round 57: a missing trie node at the same read or load keeps
			// the node-local class and its cause.
			w.faults.kind, w.faults.at, w.faults.count, w.faults.failure = kind, at, 0, r57Missing()
			out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			w.faults.kind, w.faults.failure = "", nil
			requireR57NodeLocal(t, err, "registry delta %s %d", kind, at)
			require.Nil(t, out)
			require.Equal(t, root, w.root())
			require.Equal(t, journal, w.store.JournalLen())
		}
	}
}

package drwa

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/stretchr/testify/require"
)

// Lane E's stated limit of the defect-28 correction (4cd522fda6): a raw
// SetCurrentHeader by another owner between the before-enforcement begin and
// its end does not clear the before-enforcement marker
// (process/smartContract/hooks/evaluatedHeaderTime.go beginDRWAHeaderEvaluation
// stores the marker; SetCurrentHeader in blockChainHook.go only invalidates the
// active operation). This file measures what a lease-bound registration does in
// that window on the world's own hook: block A (before enforcement) has begun,
// then block B (enforced) is installed raw by an owner other than A's
// evaluation. It changes no product code.
//
// Reachability, as read on 9b09331d57: no transaction-driven path calls
// SetCurrentHeader. Its non-test callers are the block processors
// (process/block/metablock.go L241, L839; shardblock.go L258, L1157), the
// query service (process/smartContract/scQueryService.go L225) and the
// transaction simulator (process/transactionEvaluator/transactionSimulator.go
// L133). The latter two run on the API's own hooks (factory/api/apiResolverFactory.go
// L507, L552), not the block processor's (factory/processing/blockProcessorCreator.go
// L1528, L1624). So the window below is reachable only by the block processor's
// own sequencing, not by transaction content.

type lanetWindowResult struct {
	Case               string              `json:"case"`
	HeaderContextError string              `json:"header_context_error_in_window"`
	BeforeMarkerError  bool                `json:"error_is_before_enforcement"`
	InactiveError      bool                `json:"error_is_inactive"`
	Attempts           []*lanetBlockResult `json:"attempts"`
}

func lanetWindowBlock(t *testing.T, label string, endBeforeRaw bool) *lanetWindowResult {
	t.Helper()
	b := lanetBlockBuildWith(t, func(b *lanetBlock) {
		w := b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
	}, lanetEnforcedAt)
	w := b.bw.w
	w.end()
	impl, isImpl := w.hook.(*hooks.BlockChainHookImpl)
	require.True(t, isImpl)
	headerA := &block.MetaBlockV3{Epoch: lanetEnforcementEpoch - 1, Round: lanetEnforcementRound, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
	headerB := &block.MetaBlockV3{Epoch: lanetEnforcementEpoch, Round: lanetEnforcementRound, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
	install, end, err := impl.BeginDRWAHeaderEvaluationForHeader(headerA)
	require.NoError(t, err)
	t.Cleanup(end)
	require.NoError(t, install(headerA))
	if endBeforeRaw {
		end()
	}
	// Another owner installs block B raw, while A's before-enforcement marker
	// (unless ended) is still stored.
	require.NoError(t, impl.SetCurrentHeader(headerB))
	res := &lanetWindowResult{Case: label}
	if _, ctxErr := w.hook.EvaluatedHeaderTimeContext(); ctxErr != nil {
		res.HeaderContextError = ctxErr.Error()
		res.BeforeMarkerError = errors.Is(ctxErr, ErrHeaderTimeBeforeEnforcement)
		res.InactiveError = errors.Is(ctxErr, ErrInactiveHeaderTime)
	}
	snapshot := w.store.JournalLen()
	first := b.run(t, 1)
	require.NoError(t, w.store.RevertToSnapshot(snapshot))
	second := b.run(t, 2)
	res.Attempts = []*lanetBlockResult{first, second}
	out, _ := json.MarshalIndent(res, "", " ")
	t.Logf("LANET_WINDOW %s", out)
	return res
}

// TestQualLanetHeaderWindowRawSetCurrentHeader measures the window. The pins
// state what the processor does on 9b09331d57.
func TestQualLanetHeaderWindowRawSetCurrentHeader(t *testing.T) {
	t.Run("marker live: block B installed raw inside A's before-enforcement window", func(t *testing.T) {
		r := lanetWindowBlock(t, "marker live", false)
		// The marker survives the raw installation: the context reader reports
		// "before enforcement" although the installed header is the enforced B.
		require.True(t, r.BeforeMarkerError, r.HeaderContextError)
		for _, a := range r.Attempts {
			// The lease answers "before enforcement" as the not-executable
			// denial (owner decision 77 rule A): the miniblock is processed,
			// the intent stays OPEN and the ordinary transaction executes.
			require.Empty(t, a.Err, "attempt %d", a.Attempt)
			require.False(t, a.IsDRWA, "attempt %d", a.Attempt)
			require.Equal(t, 1, a.Index, "attempt %d", a.Attempt)
			require.Equal(t, "OPEN", a.IntentStatus, "attempt %d", a.Attempt)
			require.Equal(t, "successor (transferOwnership executed)", a.AAAOwner, "attempt %d", a.Attempt)
		}
	})
	t.Run("for comparison: A's evaluation ended, then block B installed raw", func(t *testing.T) {
		r := lanetWindowBlock(t, "marker ended", true)
		require.False(t, r.BeforeMarkerError, r.HeaderContextError)
		require.True(t, r.InactiveError, r.HeaderContextError)
		for _, a := range r.Attempts {
			// Measured: with no evaluation and no marker, the raw installation
			// leaves no header time and the registration ends in the fatal
			// class, as an "evaluation ended" context does.
			require.True(t, a.IsDRWA, "attempt %d: %s", a.Attempt, a.Err)
			require.Equal(t, -1, a.Index, "attempt %d", a.Attempt)
			require.Equal(t, "OPEN", a.IntentStatus, "attempt %d", a.Attempt)
			require.Equal(t, "sender (unchanged)", a.AAAOwner, "attempt %d", a.Attempt)
		}
	})
}

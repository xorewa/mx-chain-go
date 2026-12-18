package processing

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// EXT-4 shutdown helpers for the fix: block work is admitted through the
// window owner's gate and the shutdown closes process components (which
// drain the gate) before storage. On 9767e760 the same test runs with the
// pre-fix helpers (no gate; process close does not wait); see REPRODUCTION.md.

func claudeExt4AdmitBlockWork(t *testing.T, n *claudeExt4Node) func() {
	t.Helper()
	release, err := n.e.EnterNativeSave()
	require.NoError(t, err)
	return release
}

func claudeExt4CloseProcessComponents(t *testing.T, n *claudeExt4Node) {
	t.Helper()
	require.NoError(t, (&processComponents{drwaNativeSaves: n.e}).Close())
}

// claudeExt4AwaitCloseStarted returns once the shutdown has begun refusing
// new block work (or has fully closed storage).
func claudeExt4AwaitCloseStarted(t *testing.T, n *claudeExt4Node, closed <-chan struct{}) {
	t.Helper()
	require.Eventually(t, func() bool {
		select {
		case <-closed:
			return true
		default:
		}
		n.e.saveGate.mu.Lock()
		defer n.e.saveGate.mu.Unlock()
		return n.e.saveGate.closing
	}, 5*time.Second, time.Millisecond)
}

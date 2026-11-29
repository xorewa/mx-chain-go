package transaction_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// restart models a node restart: the verified-transactions whitelist, the
// intercepted-data verifier and the transaction pool are in memory, so all three
// start empty (config.toml [WhiteListerVerifiedTxs], [InterceptedDataVerifier];
// the pool is a cache). The signed original and the node's keys are unchanged.
func (f *lanetReceiptRouteFixture) restart() {
	f.t.Helper()
	cache, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(f.cfg.WhiteListerVerifiedTxs))
	require.NoError(f.t, err)
	f.t.Cleanup(func() { cache.Clear(); require.NoError(f.t, cache.Close()) })
	whiteList, err := interceptors.NewWhiteListDataVerifier(cache, 0)
	require.NoError(f.t, err)
	f.whiteList = whiteList
	f.source.VerifiedTransactions = whiteList
}

// Lane T measurement (DEFECTS 25, receipt route ii), restart then request with
// the verified-transactions whitelist empty: the node saw the broadcast before
// the restart, restarts, and then receives the original as the response to its
// own request.
func TestQualLanetReceiptRouteRestartThenRequested(t *testing.T) {
	f := lanetReceiptRouteNew(t)
	before := f.step("1 broadcast before the restart, not requested", f.verifier(), f.pool(), false, p2p.Broadcast)
	require.Equal(t, int64(1), before.SignatureChecks)
	require.True(t, f.whiteList.IsWhiteListed(f.intercepted()), "before the restart the whitelist holds the hash")

	f.restart()
	require.False(t, f.whiteList.IsWhiteListed(f.intercepted()), "after the restart the whitelist is empty")
	after := f.step("2 restarted, requested, response arrives direct", f.verifier(), f.pool(), true, p2p.Direct)
	require.Empty(t, after.VerifyErr)
	require.Equal(t, int64(1), after.SignatureChecks, "nothing remembered the original: CheckValidity ran the signature check")
	require.True(t, after.ReceiptOnObject)
	require.True(t, after.StoredInPool)
	require.True(t, after.PoolReceiptForProcess, "the pooled transaction carries its receipt")
}

// The same restart, but the node sees the broadcast again before its request
// is answered: the ordinary arrival order resumes and so does the route.
func TestQualLanetReceiptRouteRestartThenBroadcastThenRequested(t *testing.T) {
	f := lanetReceiptRouteNew(t)
	f.step("1 broadcast before the restart, not requested", f.verifier(), f.pool(), false, p2p.Broadcast)

	f.restart()
	v := f.verifier()
	pool := f.pool()
	again := f.step("2 restarted, broadcast seen again, not requested", v, pool, false, p2p.Broadcast)
	require.Equal(t, int64(1), again.SignatureChecks)
	require.False(t, again.StoredInPool)
	response := f.step("3 requested, response arrives direct within the verifier span", v, pool, true, p2p.Direct)
	require.Empty(t, response.VerifyErr)
	require.Zero(t, response.SignatureChecks)
	require.False(t, response.ReceiptOnObject)
	require.True(t, response.StoredInPool)
	require.False(t, response.PoolReceiptForProcess, "after the restart the pooled transaction again has no receipt")
}

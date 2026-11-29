package state

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/trie/statistics"
	"github.com/stretchr/testify/require"
)

type ordinarySnapshotPrintCounter struct {
	common.TriesStatisticsCollector
	prints int
}

func (c *ordinarySnapshotPrintCounter) Print() {
	c.prints++
	c.TriesStatisticsCollector.Print()
}

// This exercises only the isolated telemetry holder and supplied numerical
// statistics. No snapshot, synchronization worker, database, or trie is opened.
func TestQualSP218Z2OrdinarySnapshotStatisticsReport(t *testing.T) {
	t.Parallel()

	report := newSnapshotStatistics(1, 1)
	require.False(t, report.IsInterfaceNil())
	var absent *snapshotStatistics
	require.True(t, absent.IsInterfaceNil())
	require.Zero(t, report.GetSnapshotNumNodes())

	main := statistics.NewTrieStatistics()
	main.AddBranchNode(1, 16)
	main.AddExtensionNode(2, 24)
	data := statistics.NewTrieStatistics()
	data.AddBranchNode(3, 32)

	report.AddTrieStats(main, common.MainTrie)
	report.AddTrieStats(data, common.DataTrie)
	require.Equal(t, uint64(3), report.GetSnapshotNumNodes())

	report.IncrementThrottlerWaits()
	report.IncrementThrottlerWaits()
	require.Equal(t, int64(2), report.numThrottlerWaits.Get())

	// Bound duration by neighbouring reads of the same monotonic clock, not a
	// sleep or scheduling deadline. Durations are reported in whole seconds.
	report.startTime = time.Now().Add(-5*time.Second - 250*time.Millisecond)
	lower := int64(time.Since(report.startTime).Seconds())
	got := report.GetSnapshotDuration()
	upper := int64(time.Since(report.startTime).Seconds())
	require.GreaterOrEqual(t, got, lower)
	require.LessOrEqual(t, got, upper)

	collector := &ordinarySnapshotPrintCounter{TriesStatisticsCollector: report.trieStatisticsCollector}
	report.trieStatisticsCollector = collector
	report.PrintStats("ordinary-report", []byte("local-metadata"))
	require.Equal(t, 1, collector.prints)
	require.Equal(t, uint64(3), report.GetSnapshotNumNodes())

	// Balance the local holder's counters before waiting; no worker starts.
	report.NewSnapshotStarted()
	report.SnapshotFinished()
	report.SnapshotFinished()
	report.WaitForSnapshotsToFinish()
	report.SyncFinished()
	report.WaitForSyncToFinish()
}

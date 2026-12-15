package drwa

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Supernova's HeaderV3 cannot carry scheduled transactions. The native
// scheduled prepass therefore does not install a time context or execute a
// transaction; the subsequent proposal pass owns the evaluated V3 header.
// This bounds the scheduled part of Architecture 550-568 without inferring
// authorization for a running SP2-13 validator or a canonical SP2-22 result.
// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement
// (entry 296). The test reuses the existing SP2-24 F06 fixture values.
func TestQualX48SP224SupernovaScheduledPrepassAndProposalTime(t *testing.T) {
	c, _ := qualSP224F06Consumer(t, "consume")
	header := qualSP224PassHeader(c, 111)
	require.False(t, header.HasScheduledSupport())

	coreComponents, dataComponents, bootstrap, status := qualSP224BlockCreateComponentHolderMocks()
	shards := testscommon.NewMultiShardsCoordinatorMock(3)
	shards.CurrentShard = c.shard
	bootstrap.Coordinator = shards
	args := qualSP224BlockCreateMockArguments(coreComponents, dataComponents, bootstrap, status)
	args.BlockChainHook = c.hook
	executed := 0
	args.ScheduledTxsExecutionHandler = &testscommon.ScheduledTxsExecutionStub{
		ExecuteAllCalled: func(func() time.Duration) error { executed++; return nil },
	}
	processor, err := blproc.NewShardProcessor(args)
	require.NoError(t, err)
	before, beforeJournal := qualSP224State(t, c.store)
	require.NoError(t, processor.ProcessScheduledBlock(header, &block.Body{}, func() time.Duration { return time.Second }))
	require.Zero(t, executed)
	_, err = c.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, before, after)
	require.Equal(t, beforeJournal, afterJournal)

	pass := qualSP224RunPass(t, c, header, true)
	require.Equal(t, 1, pass.ran)
	require.NoError(t, pass.inside)
	require.NoError(t, pass.result)
	_, err = c.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
}

package processing_test

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// Read only native object identity; no reflection writes or replacement owners.
func cStateOwnerField(t *testing.T, v reflect.Value, name string) reflect.Value {
	t.Helper()
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		require.False(t, v.IsNil(), name)
		v = v.Elem()
	}
	require.Equal(t, reflect.Struct, v.Kind(), name)
	f := v.FieldByName(name)
	require.True(t, f.IsValid(), name)
	return f
}

func cStateOwnerSame(t *testing.T, a, b reflect.Value, name string) {
	t.Helper()
	for a.Kind() == reflect.Interface {
		require.False(t, a.IsNil(), name)
		a = a.Elem()
	}
	for b.Kind() == reflect.Interface {
		require.False(t, b.IsNil(), name)
		b = b.Elem()
	}
	require.Equal(t, a.Type(), b.Type(), name)
	require.Equal(t, reflect.Ptr, a.Kind(), name)
	require.False(t, a.IsNil(), name)
	require.False(t, b.IsNil(), name)
	require.Equal(t, a.Pointer(), b.Pointer(), name)
}

func TestQualPre10CStateInstalledOwnership(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shard uint32
	}{{"shard", 0}, {"meta", common.MetachainShardId}} {
		t.Run(tc.name, func(t *testing.T) {
			coord := mock.NewMultiShardsCoordinatorMock(2)
			coord.CurrentShard = tc.shard
			args := components.GetProcessComponentsFactoryArgs(coord)
			t.Cleanup(func() {
				for _, v := range []interface{}{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents, args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
					if closer, ok := v.(interface{ Close() error }); ok {
						require.NoError(t, closer.Close())
					}
				}
			})
			if tc.shard == common.MetachainShardId {
				coord.ComputeIdCalled = func(address []byte) uint32 {
					protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
					require.NoError(t, err)
					if bytes.Equal(protocol, address) {
						return 0
					}
					return tc.shard
				}
				fundGenesisWallets(t, args)
			}
			factory, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			managed, err := processComp.NewManagedProcessComponents(factory)
			require.NoError(t, err)
			require.NoError(t, managed.Create())
			t.Cleanup(func() { require.NoError(t, managed.Close()) })
			bp := managed.BlockProcessor()
			scheduler := managed.ScheduledTxsExecutionHandler()
			manager := managed.ExecutionManager()
			b, s, m := reflect.ValueOf(bp), reflect.ValueOf(scheduler), reflect.ValueOf(manager)
			fld := func(v reflect.Value, n string) reflect.Value { return cStateOwnerField(t, v, n) }
			same := func(a, b reflect.Value, n string) { cStateOwnerSame(t, a, b, n) }

			same(fld(b, "blockProcessor"), b, "processor self")
			same(fld(b, "scheduledTxsExecutionHandler"), s, "processor scheduler")
			same(fld(b, "executionManager"), m, "processor execution manager")
			txc := fld(b, "txCoordinator")
			same(fld(s, "txCoordinator"), txc, "scheduler transaction coordinator")
			same(fld(txc, "scheduledTxsExecutionHandler"), s, "coordinator scheduler")
			if tc.shard != common.MetachainShardId {
				pre := fld(fld(txc, "preProcExecution"), "txPreProcessors").MapIndex(reflect.ValueOf(block.TxBlock))
				same(fld(pre, "scheduledTxsExecutionHandler"), s, "preprocessor scheduler")
				same(fld(pre, "txProcessor"), fld(s, "txProcessor"), "preprocessor transaction processor")
			}
			storer, err := args.Data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
			require.NoError(t, err)
			same(fld(s, "storer"), reflect.ValueOf(storer), "scheduler native storer")
			ex := fld(m, "headersExecutor")
			same(fld(ex, "blockProcessor"), b, "executor block processor")
			same(fld(ex, "blocksCache"), fld(m, "blocksCache"), "execution cache")
			same(fld(ex, "executionTracker"), fld(m, "executionResultsTracker"), "execution tracker")
			same(fld(ex, "blockChain"), fld(m, "blockChain"), "execution chain")
			require.Equal(t, fld(ex, "signalProcessCompletionChan").Pointer(), reflect.ValueOf(manager.GetSignalProcessCompletionChan()).Pointer())
			require.NotZero(t, fld(ex, "signalProcessCompletionChan").Pointer())

			accounts := fld(b, "accountsDB")
			user, peer := args.State.AccountsAdapter(), args.State.PeerAccounts()
			same(accounts.MapIndex(reflect.ValueOf(state.UserAccountsState)), reflect.ValueOf(user), "user creator")
			same(accounts.MapIndex(reflect.ValueOf(state.PeerAccountsState)), reflect.ValueOf(peer), "peer creator")
			same(fld(b, "accountsProposal"), reflect.ValueOf(args.State.AccountsAdapterProposal()), "proposal creator")
			same(fld(b, "processStatusHandler"), reflect.ValueOf(args.CoreData.ProcessStatusHandler()), "process status owner")

			userRoot, err := user.RootHash()
			require.NoError(t, err)
			userRoot = bytes.Clone(userRoot)
			peerRoot, err := peer.RootHash()
			require.NoError(t, err)
			peerRoot = bytes.Clone(peerRoot)
			uj, pj := user.JournalLen(), peer.JournalLen()
			unchanged := func() {
				ur, err := user.RootHash()
				require.NoError(t, err)
				require.Equal(t, userRoot, ur)
				require.Equal(t, uj, user.JournalLen())
				pr, err := peer.RootHash()
				require.NoError(t, err)
				require.Equal(t, peerRoot, pr)
				require.Equal(t, pj, peer.JournalLen())
			}
			marker := args.CoreData.Hasher().Compute("ordinary prior local scheduled checkpoint")
			require.NotEqual(t, userRoot, marker)
			scheduler.SetScheduledRootHash(marker)
			beforeFees := scheduler.GetScheduledGasAndFees()
			haveTime := func() time.Duration { return time.Second }
			require.ErrorIs(t, bp.ProcessScheduledBlock(nil, &block.Body{}, haveTime), process.ErrNilBlockHeader)
			require.Equal(t, marker, scheduler.GetScheduledRootHash())
			require.Equal(t, beforeFees, scheduler.GetScheduledGasAndFees())
			unchanged()
			if tc.shard == common.MetachainShardId {
				require.NoError(t, bp.ProcessScheduledBlock(&block.MetaBlock{}, &block.Body{}, haveTime))
				require.Equal(t, marker, scheduler.GetScheduledRootHash())
				require.Equal(t, beforeFees, scheduler.GetScheduledGasAndFees())
			} else {
				require.NoError(t, bp.ProcessScheduledBlock(&block.HeaderV2{Header: &block.Header{ShardID: tc.shard}}, &block.Body{}, haveTime))
				require.Equal(t, userRoot, scheduler.GetScheduledRootHash())
				require.Equal(t, process.GetZeroGasAndFees(), scheduler.GetScheduledGasAndFees())
			}
			unchanged()
			t.Logf("CSTATE-OWNERSHIP %s user=%x peer=%x journals=%d/%d scheduled=%x fees=%v", tc.name, userRoot, peerRoot, uj, pj, scheduler.GetScheduledRootHash(), scheduler.GetScheduledGasAndFees())
		})
	}
}

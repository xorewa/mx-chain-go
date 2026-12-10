package block_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

type r22PruneCall struct {
	Operation  string
	Root       []byte
	Identifier state.TriePruningIdentifier
}

type r22NativePruneSnapshot struct {
	Calls      []r22PruneCall
	LastHeader []byte
}

func r22NativePruneTranscript(t *testing.T, attach func(*blproc.ArgShardProcessor)) r22NativePruneSnapshot {
	t.Helper()
	previousHash := []byte("ordinary previous header")
	previous := &block.HeaderV3{Nonce: 7, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{RootHash: []byte("ordinary root 9")},
	}}
	h := &block.HeaderV3{Nonce: 8, PrevHash: previousHash, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{RootHash: []byte("ordinary root 11")},
	}}
	require.NoError(t, h.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{
		&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{RootHash: []byte("ordinary root 10")}},
		&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{RootHash: []byte("ordinary root 11")}},
	}))
	hash := []byte("ordinary settled header")
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	args := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	var snap r22NativePruneSnapshot
	args.AccountsDB[state.UserAccountsState] = &stateMock.AccountsStub{
		IsPruningEnabledCalled: func() bool { return true },
		CancelPruneCalled: func(root []byte, id state.TriePruningIdentifier) {
			snap.Calls = append(snap.Calls, r22PruneCall{"cancel", bytes.Clone(root), id})
		},
		PruneTrieCalled: func(root []byte, id state.TriePruningIdentifier, _ state.PruningHandler) {
			snap.Calls = append(snap.Calls, r22PruneCall{"prune", bytes.Clone(root), id})
		},
	}
	dataPool := initDataPool()
	dataPool.HeadersCalled = func() dataRetriever.HeadersPool {
		return &mock.HeadersCacherStub{GetHeaderByHashCalled: func(got []byte) (data.HeaderHandler, error) {
			switch {
			case bytes.Equal(hash, got):
				return h, nil
			case bytes.Equal(previousHash, got):
				return previous, nil
			default:
				return nil, storage.ErrKeyNotFound
			}
		}}
	}
	dataComponents.DataPool = dataPool
	args.ForkDetector = &mock.ForkDetectorMock{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
		return h.Nonce, hash
	}}
	if attach != nil {
		attach(&args)
	}
	bp, err := blproc.NewShardProcessor(args)
	require.NoError(t, err)
	require.Nil(t, bp.GetLastPrunedHash())
	bp.PruneTrieAsyncHeader()
	require.NotEmpty(t, snap.Calls)
	snap.LastHeader = bytes.Clone(bp.GetLastPrunedHash())
	require.Equal(t, hash, snap.LastHeader)
	count := len(snap.Calls)
	bp.PruneTrieAsyncHeader()
	require.Len(t, snap.Calls, count, "same settled header cannot prune twice")
	return snap
}

func r22WritePruneTranscript(t *testing.T, snapshot r22NativePruneSnapshot) {
	t.Helper()
	if path := os.Getenv("R22_SP222_NATIVE_PRUNE_TRANSCRIPT"); path != "" {
		raw, err := json.Marshal(snapshot)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
}

func TestQualR22SP222NativePruneTranscript(t *testing.T) {
	r22WritePruneTranscript(t, r22NativePruneTranscript(t, nil))
}

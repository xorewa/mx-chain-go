package drwa

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func y11RegiCause(t *testing.T, got, cause error) {
	t.Helper()
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
}

func TestY11RegistrationApplicationAuthorizationCause(t *testing.T) {
	for _, at := range []string{"prepare", "commit", "settlement"} {
		t.Run(at, func(t *testing.T) {
			w := newClaudeRegackPendingWorld(t)
			c := w.app()
			cause := errors.New("test-only local role read failed")
			fault := vm.DRWALocalRecordFault("test-only registration role", cause)
			original := c.authorize
			t.Cleanup(func() { c.authorize = original })
			if at == "commit" {
				require.NoError(t, c.prepare(w.next, w.nextHash))
				_, err := w.store.Commit()
				require.NoError(t, err)
				require.NoError(t, w.registry.Committed())
			}
			c.authorize = func() error { return fault }
			var err error
			switch at {
			case "prepare":
				err = c.prepare(w.next, w.nextHash)
				require.False(t, c.prepared)
			case "commit":
				err = c.commit(w.next, w.nextHash)
			case "settlement":
				err = c.reconcileCurrentApplicationSettlement(context.Background())
			}
			y11RegiCause(t, err, cause)
		})
	}
}

func TestY11RegistrationLateApplicationAuthorizationCause(t *testing.T) {
	w := newClaudeRegackPendingWorld(t)
	c := w.app()
	cause := errors.New("test-only late application role unavailable")
	fault := vm.DRWALocalRecordFault("test-only late application role", cause)
	previous := c.authorize
	defer func() { c.authorize = previous }()
	calls := 0
	c.authorize = func() error {
		calls++
		if calls == 3 {
			return fault
		}
		return nil
	}
	err := c.prepare(w.next, w.nextHash)
	y11RegiCause(t, err, cause)
	require.Equal(t, 3, calls)
	require.False(t, c.prepared)
}

func TestY11RegistrationRestartRecheckAuthorizationCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	cause := errors.New("test-only restart recheck role unavailable")
	fault := vm.DRWALocalRecordFault("test-only restart role", cause)
	previous := c.authorize
	defer func() { c.authorize = previous }()
	calls := 0
	c.authorize = func() error {
		calls++
		if calls == 4 {
			return fault
		}
		return nil
	}
	err := c.reconcileCurrentApplicationSettlement(context.Background())
	y11RegiCause(t, err, cause)
	require.Equal(t, 4, calls, "fault must arise from the snapshot/currentness callback")
	require.Zero(t, w.observer.releaseCalls)
}

func TestY11RegistrationSelectionAndTerminalAuthorizationCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	cause := errors.New("test-only local original role unavailable")
	c.authorize = func() error { return vm.DRWALocalRecordFault("test-only original role", cause) }
	_, err := w.selection.SelectRetained(context.Background(), w.token, w.ref.Effect)
	y11RegiCause(t, err, cause)
	c.local = &registrationLocalSource{}
	y11RegiCause(t, c.reconcileTerminal(context.Background()), cause)
	y11RegiCause(t, c.reconcileTerminalReference(context.Background(), w.ref), cause)
	require.Zero(t, w.observer.releaseCalls)
}

func TestY11RegistrationHistoricalSelectionLateAuthorizationCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	_, ioCause := os.ReadFile(filepath.Join(t.TempDir(), "removed-original-role"))
	require.Error(t, ioCause)
	fault := registrationLocalReadFault("selected original role", ioCause)
	prior := c.authorize
	defer func() { c.authorize = prior }()
	calls := 0
	c.authorize = func() error {
		calls++
		if calls == 2 {
			return fault
		}
		return nil
	}
	_, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.Equal(t, 2, calls, "fault must occur after the historical selection read")
	y11RegiCause(t, err, ioCause)
	require.Zero(t, w.observer.releaseCalls)
}

func TestY11RegistrationHoldRecorderCause(t *testing.T) {
	cause := errors.New("test-only local hold record write unavailable")
	retention := &ext6HoldRecorder{result: vm.DRWALocalRecordFault("test-only hold journal", cause)}
	c := &registrationAckShardApplication{retention: retention}
	err := c.holdFault(&block.HeaderV3{ShardID: 1, Nonce: 9}, ErrRegistrationAckUnavailable)
	y11RegiCause(t, err, cause)
	require.False(t, c.failed)
	require.Len(t, retention.seen, 1)
}

func TestY11RegistrationOwnedNativeReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	s := &RegistrationAckWitnessService{selection: &RegistrationAckSelection{owner: w.owner}}
	cause := errors.New("test-only owned header read unavailable")
	w.source.failure = cause
	_, _, err := s.ownedHeader(w.ref.Shard, w.hash)
	y11RegiCause(t, err, cause)
	w.source.failure = nil
	_, err = s.ownedProof(w.ref.Shard, []byte("missing-test-only-proof"))
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

// The selected native root exists, but its nodes are absent from this
// invocation's private retained cache. This is a local retention fault.
func TestY11RegistrationRetainedTrieReadCause(t *testing.T) {
	w := newClaudeRegackPendingWorld(t)
	item := w.app().items[0]
	root, err := w.store.RootHash()
	require.NoError(t, err)
	reader, err := NewResultAccountReader(ArgsResultAccountReader{
		StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)},
		Marshaller:     w.owner.args.Marshaller, Hasher: w.owner.args.Hasher,
		EnableEpochsHandler:  &recipientSourceEpochFlags{EnableEpochsHandler: w.owner.args.RecipientProofFlags, epoch: w.next.GetEpoch()},
		MaxTrieLevelInMemory: w.owner.args.RecipientProofTrieDepth,
	})
	require.NoError(t, err)
	_, err = readRegistrationProofPath(reader, selectedRegistrationAck{key: item.key, expected: item.value},
		nativeRegistrationAppliedSource{hash: w.nextHash, nonce: w.next.GetNonce()}, root, 65536)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Contains(t, err.Error(), "registration ACK retained source root")
	pathRoot, accountNodes, dataNodes, err := w.store.ReadRegistrationApplicationPaths(item.key, 65536)
	require.NoError(t, err)
	require.Equal(t, root, pathRoot)
	allNodes := append(append([][]byte(nil), accountNodes...), dataNodes...)
	for _, kind := range []string{"registration ACK retained source account", "registration ACK retained source data"} {
		found := false
		for missing := range allNodes {
			cache := &convergenceProofCache{nodes: make(map[string][]byte)}
			for i, node := range allNodes {
				if i == missing {
					continue
				}
				hash := w.owner.args.Hasher.Compute(string(node))
				require.NoError(t, cache.Put(hash, node))
			}
			probe, e := NewResultAccountReader(ArgsResultAccountReader{
				StorageManager: cache, Marshaller: w.owner.args.Marshaller, Hasher: w.owner.args.Hasher,
				EnableEpochsHandler:  &recipientSourceEpochFlags{EnableEpochsHandler: w.owner.args.RecipientProofFlags, epoch: w.next.GetEpoch()},
				MaxTrieLevelInMemory: w.owner.args.RecipientProofTrieDepth,
			})
			require.NoError(t, e)
			_, e = readRegistrationProofPath(probe, selectedRegistrationAck{key: item.key, expected: item.value},
				nativeRegistrationAppliedSource{hash: w.nextHash, nonce: w.next.GetNonce()}, root, 65536)
			if e != nil && strings.Contains(e.Error(), kind) {
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
				found = true
				break
			}
		}
		require.True(t, found, "a real retained trie node must reach %s", kind)
	}
}

func TestY11RegistrationHeldApplicationTrieReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	copy := *w.settled.BaseExecutionResult
	copy.RootHash = w.root // the earlier native root is absent from this held selection
	err := w.app().verifyApplicationRoot(w.ref, &block.ExecutionResult{BaseExecutionResult: &copy}, w.records)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Contains(t, err.Error(), "registration ACK held application root")
	for _, kind := range []string{"registration ACK held application account", "registration ACK held application data"} {
		found := false
		for i := range w.records {
			if w.records[i].Unit != dataRetriever.UserAccountsUnit || bytes.Equal(w.records[i].Hash, w.laterRoot) {
				continue
			}
			held := append([]RegistrationAckRecordSnapshot(nil), w.records[:i]...)
			held = append(held, w.records[i+1:]...)
			fault := w.app().verifyApplicationRoot(w.ref, w.settled, held)
			if fault != nil && strings.Contains(fault.Error(), kind) {
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
				found = true
				break
			}
		}
		require.True(t, found, "a real held record must reach %s", kind)
	}
}

func TestY11RegistrationTerminalNativeReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	x := w.terminal(t)
	cause := errors.New("test-only terminal native header read unavailable")
	w.source.failure = cause
	err := w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual)
	y11RegiCause(t, err, cause)
	w.source.failure = nil
	delete(w.source.proofs, string(x.hashes[len(x.hashes)-1]))
	err = w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY11RegistrationSelectedFinalReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	cause := errors.New("test-only original final header unavailable")
	w.source.failure = cause
	_, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	y11RegiCause(t, err, cause)
	require.Zero(t, w.observer.releaseCalls)
}

type y11FirstFaultSource struct {
	registrationSourceOwner
	fault error
}

func (s *y11FirstFaultSource) readFirstRetained(context.Context, uint32, []byte, []byte, []byte, int) (RegistrationAckShardTarget, nativeRegistrationAppliedSource, error) {
	return RegistrationAckShardTarget{}, nativeRegistrationAppliedSource{}, s.fault
}

func TestY11RegistrationFirstRetainedReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	cause := errors.New("test-only first retained source unavailable")
	s := &RegistrationAckWitnessService{
		selection: &RegistrationAckSelection{owner: w.owner},
		host:      &ConvergenceHost{args: ArgsConvergenceHost{EvidenceBytes: 65536}},
		source:    &y11FirstFaultSource{fault: vm.DRWALocalRecordFault("test-only first source", cause)},
	}
	_, err := s.firstRegistrationSource(context.Background(), w.token, selectedRegistrationAck{target: RegistrationAckTarget{Shard: 0}})
	y11RegiCause(t, err, cause)
}

type y11BoundHeaderSource struct {
	context  *HeaderTimeContext
	accounts state.AccountsAdapter
}

func (s *y11BoundHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.context, nil
}
func (s *y11BoundHeaderSource) GetAccountsAdapter() state.AccountsAdapter { return s.accounts }
func (s *y11BoundHeaderSource) IsInterfaceNil() bool                      { return s == nil }

func TestY11RegistrationCancellationLeaseCause(t *testing.T) {
	x := qualT46New(t, core.FungibleESDT)
	defer x.f.end()
	clock, _ := qualHeaderTimeOwnerAndFlags(t)
	cause := errors.New("test-only local header lease unavailable")
	fault := vm.DRWALocalRecordFault("test-only native header lease", cause)
	calls := 0
	context, err := clock.BeginBound(qualT42Header(core.MetachainShardId, 100), func() (func(), error) {
		calls++
		if calls == 2 {
			return nil, fault
		}
		return func() {}, nil
	}, func() error { return nil })
	require.NoError(t, err)
	x.c.source = &y11BoundHeaderSource{context: context, accounts: x.f.store}
	cancel, err := x.c.prepareBootstrapCancellation(x.token, x.f.owner.id, x.pa, x.co, x.state,
		func(state.AccountsAdapter, []byte, []byte, []byte) ([]byte, error) { return nil, nil })
	require.NoError(t, err)
	_, err = cancel(context)
	y11RegiCause(t, err, cause)
	require.Equal(t, 2, calls)
}

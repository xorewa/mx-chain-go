package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Test-only journal observation hook; no records are written by this adapter.
type dep2Round29ReadTransition struct {
	*registrationAckSourceObserver
	read func()
}

func (r *dep2Round29ReadTransition) RegistrationAckReferences() ([]RegistrationAckReferenceSnapshot, error) {
	r.read()
	return r.registrationAckSourceObserver.RegistrationAckReferences()
}

// A historical dependency returning an unrelated local observation must
// refuse. This test-only supplier cannot attest that any result is final.
type dep2Round29UnrelatedHistory struct {
	*registrationAckSourceObserver
	anchor common.BlockInfo
	result data.BaseExecutionResultHandler
	reads  int
}

func (r *dep2Round29UnrelatedHistory) ReadFinalizedRegistrationResult(_ context.Context, _ RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
	r.reads++
	return r.anchor, r.result, nil
}

func dep2Round29CheckRetainedSelection(t *testing.T, selection *RegistrationAckShardSelection, source *registrationAckApplicationTestSource,
	provider *testscommon.BlockInfoProviderStub, header *block.HeaderV3, result *block.ExecutionResult, ref RegistrationAckReferenceSnapshot,
	token, root, hash []byte) {
	t.Helper()
	// The preceding test used the original producer and actual committed
	// account root. This follows the local read-only handoff of those bytes.
	// The current-result provider is a labelled synthetic component fixture,
	// never canonical finality, an ACK or a sealed role.
	owner := selection.owner
	c := owner.registrationApplication
	retention := source.registrationAckSourceObserver
	mar := owner.args.Marshaller
	raw, err := mar.Marshal(result)
	require.NoError(t, err)
	source.headers = map[string]data.HeaderHandler{string(hash): header}
	source.results = map[string][]byte{string(hash): raw}
	source.resultEpoch = map[string]uint32{string(hash): header.Epoch}
	first := holders.NewBlockInfo(hash, header.Nonce, root)
	provider.GetBlockInfoCalled = func() common.BlockInfo { return first }

	actual, records := retention.selected.Snapshot()
	require.Equal(t, ref, actual)
	beforeJournal := owner.args.Accounts.JournalLen()
	assertHeld := func(t *testing.T) {
		t.Helper()
		after, rs := retention.selected.Snapshot()
		require.Equal(t, actual, after)
		require.Equal(t, records, rs)
		require.Zero(t, retention.releaseCalls)
		now, e := owner.args.Accounts.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, now)
		require.Equal(t, beforeJournal, owner.args.Accounts.JournalLen())
	}
	refuse := func(t *testing.T, want error) {
		t.Helper()
		got, e := selection.SelectRetained(context.Background(), token, ref.Effect)
		require.ErrorIs(t, e, want)
		require.Empty(t, got)
		assertHeld(t)
	}
	got, err := selection.SelectRetained(context.Background(), token, ref.Effect)
	require.NoError(t, err)
	require.Equal(t, RegistrationAckShardTarget{EffectID: ref.Effect, Shard: ref.Shard, FinalNonce: header.Nonce, FinalHash: hash, FinalRoot: root}, got)
	assertHeld(t)

	t.Run("retention lookup unavailable", func(t *testing.T) {
		offline := errors.New("test-only local journal unavailable")
		retention.refsErr = offline
		defer func() { retention.refsErr = nil }()
		refuse(t, offline)
	})
	t.Run("duplicate owner references", func(t *testing.T) {
		retention.refs = []RegistrationAckReferenceSnapshot{ref, ref}
		defer func() { retention.refs = []RegistrationAckReferenceSnapshot{ref} }()
		refuse(t, ErrRegistrationAckUnavailable)
	})
	t.Run("reference for another token", func(t *testing.T) {
		other := ref
		other.Token = []byte("OTHER-abcdef")
		retention.refs = []RegistrationAckReferenceSnapshot{other}
		defer func() { retention.refs = []RegistrationAckReferenceSnapshot{ref} }()
		refuse(t, ErrRegistrationAckUnavailable)
	})
	t.Run("current account has no requested token", func(t *testing.T) {
		got, e := selection.SelectRetained(context.Background(), []byte("OTHER-abcdef"), ref.Effect)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Empty(t, got)
		assertHeld(t)
	})
	t.Run("permission lost before returning coordinates", func(t *testing.T) {
		allow := c.authorize
		defer func() { c.authorize = allow }()
		calls := 0
		c.authorize = func() error {
			calls++
			if calls > 1 {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}
		refuse(t, ErrRegistrationAckUnavailable)
		require.Equal(t, 2, calls)
	})

	// Another test-only current tuple references the same actual local
	// account root, but a different execution result. It supplies no older
	// history. It must not select the earlier journal record by inference.
	later := &block.HeaderV3{Nonce: header.Nonce + 1, Round: header.Round, Epoch: header.Epoch, ShardID: header.ShardID,
		ChainID: bytes.Clone(header.ChainID), PrevHash: bytes.Clone(hash), LastExecutionResult: &block.ExecutionResultInfo{}}
	laterRaw, err := mar.Marshal(later)
	require.NoError(t, err)
	laterHash := owner.args.Hasher.Compute(string(laterRaw))
	laterResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: laterHash, HeaderNonce: later.Nonce, HeaderRound: later.Round, HeaderEpoch: later.Epoch, RootHash: root,
	}}
	laterResultRaw, err := mar.Marshal(laterResult)
	require.NoError(t, err)
	source.headers[string(laterHash)] = later
	source.results[string(laterHash)] = laterResultRaw
	source.resultEpoch[string(laterHash)] = later.Epoch
	laterInfo := holders.NewBlockInfo(laterHash, later.Nonce, root)
	t.Run("current observation changes after journal selection", func(t *testing.T) {
		defer func() { c.retention = source; provider.GetBlockInfoCalled = func() common.BlockInfo { return first } }()
		c.retention = &dep2Round29ReadTransition{registrationAckSourceObserver: retention, read: func() {
			provider.GetBlockInfoCalled = func() common.BlockInfo { return laterInfo }
		}}
		refuse(t, ErrRegistrationAckUnavailable)
	})
	t.Run("older result without historical source", func(t *testing.T) {
		provider.GetBlockInfoCalled = func() common.BlockInfo { return laterInfo }
		defer func() { c.retention = source; provider.GetBlockInfoCalled = func() common.BlockInfo { return first } }()
		c.retention = retention // exact journal bytes, but no history interface
		refuse(t, ErrRegistrationAckUnavailable)
		c.retention = source // existing unit source expressly refuses history
		refuse(t, ErrRegistrationAckUnavailable)
	})
	t.Run("historical observation does not match held result", func(t *testing.T) {
		provider.GetBlockInfoCalled = func() common.BlockInfo { return laterInfo }
		defer func() { c.retention = source; provider.GetBlockInfoCalled = func() common.BlockInfo { return first } }()
		wrong := &dep2Round29UnrelatedHistory{registrationAckSourceObserver: retention, anchor: laterInfo, result: laterResult}
		c.retention = wrong
		refuse(t, ErrRegistrationAckUnavailable)
		require.Equal(t, 1, wrong.reads)
	})
	t.Run("terminal observer rejects wrong or unavailable native selection", func(t *testing.T) {
		// The local source is unbound. Every refusal below occurs before
		// the private live-role read, which is neither invoked nor supplied.
		defer func() { c.local = nil }()
		c.local = &registrationLocalSource{}
		bad := ref
		bad.Shard++
		require.ErrorIs(t, c.reconcileTerminalReference(context.Background(), bad), ErrRegistrationAckUnavailable)
		assertHeld(t)
		bad = ref
		bad.Consumer = owner.args.Hasher.Compute("unrelated test-only consumer")
		require.ErrorIs(t, c.reconcileTerminalReference(context.Background(), bad), ErrRegistrationAckUnavailable)
		assertHeld(t)
		offline := errors.New("test-only local retained store unavailable")
		retention.recordsErr = offline
		require.ErrorIs(t, c.reconcileTerminalReference(context.Background(), ref), offline)
		retention.recordsErr = nil
		assertHeld(t)
		offline = errors.New("test-only native finalized header unavailable")
		source.failure = offline
		require.ErrorIs(t, c.reconcileTerminalReference(context.Background(), ref), offline)
		source.failure = nil
		assertHeld(t)
	})
	again, err := selection.SelectRetained(context.Background(), token, ref.Effect)
	require.NoError(t, err)
	require.Equal(t, got, again)
	assertHeld(t)
}

package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). The world is the
// labelled synthetic component fixture of qual_claude_regack_world_synthetic_test.go.
func TestQualClaudeRegackSyntheticSelectRetained(t *testing.T) {
	w := newClaudeRegackWorld(t)
	held, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.NoError(t, err)
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, w.store, func() error {
		_, e := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
		return e
	}, "registration ACK SelectRetained")
	require.Equal(t, w.ids[1], held.EffectID)
	require.Equal(t, w.next.Nonce, held.FinalNonce)
	require.Equal(t, w.nextHash, held.FinalHash)
	require.Equal(t, w.laterRoot, held.FinalRoot)
	refusal := func(name string) {
		t.Helper()
		got, e := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
		require.Error(t, e, name)
		require.Empty(t, got, name)
		ref, records := w.observer.selected.Snapshot()
		require.Equal(t, w.ref, ref, name)
		require.Equal(t, w.records, records, name)
	}

	// Inputs and owner state.
	_, err = w.selection.SelectRetained(nil, w.token, w.ids[1]) //nolint:staticcheck // synthetic nil context refusal
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = (&RegistrationAckShardSelection{}).SelectRetained(context.Background(), w.token, w.ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	authorize := w.app().authorize
	w.app().authorize = func() error { return ErrRegistrationAckUnavailable }
	refusal("authorization refused")
	w.app().authorize = authorize
	application := w.owner.registrationApplication
	w.owner.registrationApplication = nil
	refusal("no application owner")
	w.owner.registrationApplication = application

	// A different token is not selected.
	_, err = w.selection.SelectRetained(context.Background(), []byte("OTHER-abcd12"), w.ids[1])
	require.Error(t, err)

	// Journal reference read fails.
	w.observer.refsErr = errors.New("synthetic journal unavailable")
	refusal("references unavailable")
	w.observer.refsErr = nil

	// No reference for the LEG.
	refs := w.observer.refs
	w.observer.refs = nil
	refusal("no reference")
	// A second reference for the same consumer is ambiguous.
	w.observer.refs = []RegistrationAckReferenceSnapshot{w.ref, w.ref}
	refusal("duplicate consumer")
	// The single reference names another token, effect, LEG or shard.
	for _, edit := range []func(*RegistrationAckReferenceSnapshot){
		func(r *RegistrationAckReferenceSnapshot) { r.Token = []byte("OTHER-abcd12") },
		func(r *RegistrationAckReferenceSnapshot) { r.Effect = w.ids[0] },
		func(r *RegistrationAckReferenceSnapshot) { r.Leg = 1 },
		func(r *RegistrationAckReferenceSnapshot) { r.Shard = 1 },
	} {
		changed := claudeRegackCloneRef(w.ref)
		edit(&changed)
		w.observer.refs = []RegistrationAckReferenceSnapshot{changed}
		refusal("mismatched reference")
	}
	w.observer.refs = refs

	// The held source records are unavailable.
	w.observer.recordsErr = errors.New("synthetic records unavailable")
	refusal("records unavailable")
	w.observer.recordsErr = nil

	// The current final tuple's stored result is unavailable.
	w.source.failure = errors.New("synthetic source unavailable")
	refusal("final records unavailable")
	w.source.failure = nil

	// An unrelated reference for another consumer is skipped.
	unrelated := claudeRegackCloneRef(w.ref)
	unrelated.Consumer = bytes.Repeat([]byte{9}, len(w.ref.Consumer))
	w.observer.refs = []RegistrationAckReferenceSnapshot{unrelated, w.ref}
	again, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.NoError(t, err)
	require.Equal(t, held, again)
	w.observer.refs = refs

	// The admin domain becomes unavailable after the current selection.
	domain := w.destination.args.Domain
	domainCalls := 0
	w.destination.args.Domain = func() []byte {
		domainCalls++
		if domainCalls > 1 {
			return nil
		}
		return domain()
	}
	refusal("domain unavailable after the current read")
	require.Equal(t, 2, domainCalls)
	w.destination.args.Domain = domain

	// The finalized tuple moves between the current selection and the
	// committed-record read, or after it.
	current, previous := w.info, holders.NewBlockInfo(w.hash, w.header.Nonce, w.root)
	total := 0
	w.provider.GetBlockInfoCalled = func() common.BlockInfo { total++; return current }
	_, err = w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.NoError(t, err)
	require.Greater(t, total, 2)
	for moveAfter := 1; moveAfter < total; moveAfter++ {
		reads := 0
		w.provider.GetBlockInfoCalled = func() common.BlockInfo {
			reads++
			if reads > moveAfter {
				return previous
			}
			return current
		}
		refusal("finalized tuple moved")
	}
	w.provider.GetBlockInfoCalled = func() common.BlockInfo { return w.info }

	again, err = w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.NoError(t, err)
	require.Equal(t, held, again)
}

// The settled application is older than the current finalized tuple; only
// the same journal's finalized history answer can select it.
func TestQualClaudeRegackSyntheticSelectRetainedHistory(t *testing.T) {
	w := newClaudeRegackWorld(t)
	later, laterHash := w.advance(t)
	current := w.info
	// Without a history capability the older settlement is not selectable.
	w.app().retention = &claudeRegackPlainRetention{registrationAckSourceObserver: w.observer}
	got, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)

	retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
	w.app().retention = retention
	// The history source refuses.
	got, err = w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)

	anchor := holders.NewBlockInfo(laterHash, later.Nonce, w.laterRoot)
	cases := []struct {
		name    string
		history func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error)
	}{
		{"nil anchor", func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			return nil, w.settled, nil
		}},
		{"other anchor", func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			return holders.NewBlockInfo(w.nextHash, w.next.Nonce, w.laterRoot), w.settled, nil
		}},
		{"nil result", func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			return anchor, nil, nil
		}},
		{"other result", func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			other := *w.settled.BaseExecutionResult
			other.HeaderRound++
			return anchor, &other, nil
		}},
		{"current tuple moves during the historical read", func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			w.info = holders.NewBlockInfo(w.nextHash, w.next.Nonce, w.laterRoot)
			return anchor, w.settled, nil
		}},
	}
	for _, tc := range cases {
		w.info = current
		retention.history = tc.history
		got, err = w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable, tc.name)
		require.Empty(t, got, tc.name)
	}
	w.info = current
	// A result view that the native marshaller cannot encode is refused.
	retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
		return anchor, &claudeRegackUnencodable{BaseExecutionResultHandler: w.settled}, nil
	}
	got, err = w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.Error(t, err)
	require.Empty(t, got)
	// Cancellation during the historical read refuses after the read.
	ctx, cancel := context.WithCancel(context.Background())
	retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
		cancel()
		return anchor, w.settled, nil
	}
	got, err = w.selection.SelectRetained(ctx, w.token, w.ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)

	// The exact journal answer selects the settled first application.
	var asked []RegistrationAckReferenceSnapshot
	retention.history = func(_ context.Context, ref RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
		asked = append(asked, ref)
		return anchor, w.settled, nil
	}
	held, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.NoError(t, err)
	require.Equal(t, w.next.Nonce, held.FinalNonce)
	require.Equal(t, w.nextHash, held.FinalHash)
	require.Equal(t, w.laterRoot, held.FinalRoot)
	require.Equal(t, []RegistrationAckReferenceSnapshot{w.ref}, asked)
}

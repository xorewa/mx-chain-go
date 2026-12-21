package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The actual native origin read uses persisted header/index/result units,
// the native chain owner and evaluated header. All header/commit history
// here is labelled synthetic metadata; it is not an authentic D01 transition.
func qualR24S03NativeSelectedOrigin(t *testing.T, source *drwaFinalityEvidence, accounts *state.AccountsDB,
	header data.HeaderHandler, origin, originRoot, parent, parentRoot, domain []byte, balanced bool) {
	t.Helper()
	require.NoError(t, header.SetTimeStamp(header.GetRound()))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	clock, err := drwa.NewEvaluatedHeaderTime(flags, source.marshaller, source.hasher)
	require.NoError(t, err)
	ctx, err := clock.BeginBound(header, func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	defer clock.Reset()
	binding := drwa.HolderAppliedPlaneBinding{Shard: header.GetShardID(), Predecessor: parent,
		PredecessorRoot: parentRoot, NetworkDomain: domain}
	source.history.localActivation = func(epoch uint32, round uint64) (bool, error) {
		return epoch == header.GetEpoch() && round > 0 && round <= header.GetRound(), nil
	}
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	unchanged := func(t *testing.T) {
		t.Helper()
		now, e := accounts.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, now)
		require.Equal(t, journal, accounts.JournalLen())
	}
	system, err := accounts.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user, ok := system.(state.UserAccountHandler)
	require.True(t, ok)
	key := []byte("committed selected parent")
	value, _, err := user.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, []byte("native fixture value"), value)
	wantVersion := core.NotSpecified
	if balanced {
		key = source.hasher.Compute(string(key))
		wantVersion = core.AutoBalanceEnabled
	}
	child, ok := user.DataTrie().(common.Trie)
	require.True(t, ok)
	leaf, _, version, err := child.GetWithVersion(key)
	require.NoError(t, err)
	require.NotEmpty(t, leaf)
	require.Equal(t, uint32(wantVersion), version)
	unchanged(t)

	var native drwa.NativeD01SelectedHistorySource = source
	refuse := func(t *testing.T, c *drwa.HeaderTimeContext, b drwa.HolderAppliedPlaneBinding, hash []byte) {
		t.Helper()
		out, e := native.ReadNativeD01SelectedHistory(c, b, hash)
		require.ErrorIs(t, e, drwa.ErrFinalityImport)
		require.Nil(t, out)
		unchanged(t)
	}
	refuseStates := func(t *testing.T, c *drwa.HeaderTimeContext, b drwa.HolderAppliedPlaneBinding) {
		t.Helper()
		states, remaining, err := source.ReadNativeD01SelectedStates(c, b)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, states)
		require.Zero(t, remaining)
		unchanged(t)
	}
	if binding.Shard == core.MetachainShardId {
		refuseStates(t, ctx, binding)
		refuse(t, ctx, binding, origin)
		return
	}
	accepted := func(t *testing.T) {
		t.Helper()
		out, e := native.ReadNativeD01SelectedHistory(ctx, binding, nil)
		require.NoError(t, e)
		require.Nil(t, out, "ancestry alone does not establish an origin")
		unchanged(t)
		out, e = native.ReadNativeD01SelectedHistory(ctx, binding, origin)
		require.NoError(t, e)
		require.Equal(t, originRoot, out)
		require.NotEqual(t, parentRoot, out)
		out[0] ^= 1 // the native source never lends a mutable root alias
		unchanged(t)
		states, remaining, e := source.ReadNativeD01SelectedStates(ctx, binding)
		require.NoError(t, e)
		require.Positive(t, remaining)
		require.Less(t, remaining, source.history.maxBytes)
		require.Equal(t, []drwa.NativeD01SelectedState{
			{Header: parent, Root: parentRoot, Nonce: 2, Active: true, V3: true},
			{Header: origin, Root: originRoot, Nonce: 1, Active: true, V3: true},
			{Header: source.history.genesisHash, Root: source.history.chain.GetGenesisHeader().GetRootHash(), Nonce: 0, Genesis: true},
		}, states)
		states[0].Root[0] ^= 1
		unchanged(t)
	}
	accepted(t)
	for _, test := range []struct {
		name string
		edit func(*drwa.HolderAppliedPlaneBinding)
	}{
		{"other execution shard", func(b *drwa.HolderAppliedPlaneBinding) { b.Shard++ }},
		{"other parent", func(b *drwa.HolderAppliedPlaneBinding) { b.Predecessor = origin }},
		{"other root", func(b *drwa.HolderAppliedPlaneBinding) { b.PredecessorRoot = originRoot }},
		{"other network", func(b *drwa.HolderAppliedPlaneBinding) {
			b.NetworkDomain = source.hasher.Compute("other synthetic domain")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := binding
			test.edit(&bad)
			refuse(t, ctx, bad, origin)
			refuseStates(t, ctx, bad)
			accepted(t)
		})
	}
	for _, badOrigin := range [][]byte{parent, {1}, source.hasher.Compute("unheld origin")} {
		refuse(t, ctx, binding, badOrigin)
		accepted(t)
	}
	refuseStates(t, nil, binding)
	refuse(t, nil, binding, origin)
	accepted(t)
	savedActivation := source.history.localActivation
	for _, activation := range []func(uint32, uint64) (bool, error){
		nil,
		func(uint32, uint64) (bool, error) { return false, nil },
		func(uint32, uint64) (bool, error) { return false, errors.New("fixture activation unavailable") },
	} {
		source.history.localActivation = activation
		refuseStates(t, ctx, binding)
		refuse(t, ctx, binding, origin)
		source.history.localActivation = savedActivation
		accepted(t)
	}
	// The executing header is active, but its historical activation
	// observation is unavailable. The selected-state read must refuse.
	source.history.localActivation = func(epoch uint32, round uint64) (bool, error) {
		if round != header.GetRound() {
			return false, errors.New("fixture historical activation unavailable")
		}
		return savedActivation(epoch, round)
	}
	refuseStates(t, ctx, binding)
	source.history.localActivation = savedActivation
	accepted(t)
	// A persisted writer outage must not be replaced by the carried hash
	// or the current in-memory chain result.
	stored := source.storage
	writerFault := errors.New("synthetic native writer unavailable")
	source.storage = &r22HistoryUnitUnavailable{StorageService: stored, failure: writerFault}
	out, err := native.ReadNativeD01SelectedHistory(ctx, binding, origin)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, writerFault)
	require.Nil(t, out)
	unchanged(t)
	source.storage = stored
	accepted(t)
	qualR24S04SelectedHistoryDiagnostics(t, source, accounts, ctx, binding, origin)
	storer, err := stored.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	raw, err := storer.GetFromEpoch(origin, header.GetEpoch())
	require.NoError(t, err)
	require.NoError(t, storer.Remove(origin))
	refuse(t, ctx, binding, origin)
	states, remaining, err := source.ReadNativeD01SelectedStates(ctx, binding)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, states)
	require.Zero(t, remaining)
	unchanged(t)
	require.NoError(t, storer.PutInEpoch(origin, raw, header.GetEpoch()))
	accepted(t)

	// A change in the actual native header lifetime while storage is read
	// must refuse after the otherwise successful selected path.
	closed := false
	source.storage = &nativeHistoryReadInterruption{StorageService: stored, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
		if !closed && unit == dataRetriever.GetHeadersDataUnit(binding.Shard) && bytes.Equal(key, origin) {
			closed = true
			clock.Reset()
		}
	}}
	refuse(t, ctx, binding, origin)
	require.True(t, closed)
	source.storage = stored
	refuse(t, ctx, binding, origin)
	ctx, err = clock.BeginBound(header, func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	accepted(t)

	// Every fixture fault is checked independently on the original owner.
	t.Run("native decoder unavailable", func(t *testing.T) {
		original := source.marshaller
		metaRaw := source.history.deployment().Header()
		hit := false
		source.marshaller = &qualR24S03MarshalFault{Marshalizer: original, unmarshalFault: func(raw []byte) bool {
			hit = bytes.Equal(raw, metaRaw)
			return hit
		}}
		defer func() { source.marshaller = original }()
		refuseStates(t, ctx, binding)
		require.True(t, hit)
		source.marshaller = original
		accepted(t)
	})
	t.Run("selected header hash unavailable after canonical decode", func(t *testing.T) {
		original := source.marshaller
		calls := map[data.HeaderHandler]int{}
		hit := false
		source.marshaller = &qualR24S03MarshalFault{Marshalizer: original, marshalFault: func(value interface{}) bool {
			h, ok := value.(data.HeaderHandler)
			if !ok || h.GetShardID() != binding.Shard || h.GetNonce() != 1 {
				return false
			}
			calls[h]++
			// The first encoding is the exact persisted-header comparison;
			// the second is the independent callback's canonical hash.
			hit = calls[h] == 2
			return hit
		}}
		defer func() { source.marshaller = original }()
		refuseStates(t, ctx, binding)
		require.True(t, hit)
		source.marshaller = original
		accepted(t)
	})
	t.Run("missing owners", func(t *testing.T) {
		var absent *drwaFinalityEvidence
		states, remaining, err := absent.ReadNativeD01SelectedStates(ctx, binding)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, states)
		require.Zero(t, remaining)
		unchanged(t)
		owner := source.history
		source.history = nil
		refuseStates(t, ctx, binding)
		// Lane I item 3: no installed history is this node's construction
		// (node-local), at the D01 production entry.
		_, _, unbound := source.ReadNativeD01SelectedStates(ctx, binding)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(unbound))
		require.ErrorContains(t, unbound, "native accepted history not installed: D01 selected history")
		source.history = owner
		accepted(t)
		identity := owner.deployment
		owner.deployment = func() *drwa.DeploymentIdentity { return nil }
		refuseStates(t, ctx, binding)
		// Lane I item 3: this node's own identity unit (node-local).
		_, _, identityErr := source.ReadNativeD01SelectedStates(ctx, binding)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(identityErr))
		owner.deployment = identity
		accepted(t)
		shard := owner.shard
		owner.shard++
		refuseStates(t, ctx, binding)
		owner.shard = shard
		accepted(t)
	})
	t.Run("native selected parent coordinates", func(t *testing.T) {
		chain := source.history.chain
		actual, id, actualRoot := chain.GetLastExecutedBlockHeaderAndInfo()
		require.NotNil(t, actual)
		for _, tc := range []struct {
			name   string
			change func(data.HeaderHandler) data.HeaderHandler
		}{
			{"absent", func(data.HeaderHandler) data.HeaderHandler { return nil }},
			{"nonce", func(h data.HeaderHandler) data.HeaderHandler {
				require.NoError(t, h.SetNonce(header.GetNonce()))
				return h
			}},
			{"epoch", func(h data.HeaderHandler) data.HeaderHandler {
				require.NoError(t, h.SetEpoch(header.GetEpoch()+1))
				return h
			}},
			{"round", func(h data.HeaderHandler) data.HeaderHandler {
				require.NoError(t, h.SetRound(header.GetRound()))
				return h
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				other := tc.change(actual.ShallowClone())
				source.history.chain = &qualR24S03SelectedChain{nativeAcceptedHistoryChain: chain, prior: other, id: id, root: actualRoot}
				defer func() { source.history.chain = chain }()
				refuseStates(t, ctx, binding)
				source.history.chain = chain
				accepted(t)
			})
		}
	})
	t.Run("stale selected-state read", func(t *testing.T) {
		interrupted := false
		source.storage = &nativeHistoryReadInterruption{StorageService: stored, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
			if !interrupted && unit == dataRetriever.GetHeadersDataUnit(binding.Shard) && bytes.Equal(key, origin) {
				interrupted = true
				clock.Reset()
			}
		}}
		refuseStates(t, ctx, binding)
		require.True(t, interrupted)
		source.storage = stored
		ctx, err = clock.BeginBound(header, func() (func(), error) { return func() {}, nil }, func() error { return nil })
		require.NoError(t, err)
		accepted(t)
	})
	t.Run("zero executing nonce", func(t *testing.T) {
		zero := header.ShallowClone()
		require.NoError(t, zero.SetNonce(0))
		other, err := clock.BeginBound(zero, func() (func(), error) { return func() {}, nil }, func() error { return nil })
		require.NoError(t, err)
		refuseStates(t, other, binding)
		ctx, err = clock.BeginBound(header, func() (func(), error) { return func() {}, nil }, func() error { return nil })
		require.NoError(t, err)
		accepted(t)
	})
	t.Run("captured coordinate correspondence", func(t *testing.T) {
		selected, err := source.selectD01History(ctx, binding)
		require.NoError(t, err)
		require.NoError(t, selected.recheck(ctx))
		unchanged(t)
		for _, edit := range []func(*d01HistorySelection){
			func(s *d01HistorySelection) { s.binding.Shard++ },
			func(s *d01HistorySelection) { s.epoch++ },
			func(s *d01HistorySelection) { s.nonce++ },
			func(s *d01HistorySelection) { s.round++ },
			func(s *d01HistorySelection) { s.binding.Executing = source.hasher.Compute("other synthetic execution") },
		} {
			bad := selected
			edit(&bad)
			require.ErrorIs(t, bad.recheck(ctx), drwa.ErrFinalityImport)
			unchanged(t)
			require.NoError(t, selected.recheck(ctx))
			unchanged(t)
		}
	})
}

type qualR24S03MarshalFault struct {
	marshal.Marshalizer
	marshalFault   func(interface{}) bool
	unmarshalFault func([]byte) bool
}

func (f *qualR24S03MarshalFault) Marshal(value interface{}) ([]byte, error) {
	if f.marshalFault != nil && f.marshalFault(value) {
		return nil, errors.New("synthetic native encoding unavailable")
	}
	return f.Marshalizer.Marshal(value)
}
func (f *qualR24S03MarshalFault) Unmarshal(value interface{}, raw []byte) error {
	if f.unmarshalFault != nil && f.unmarshalFault(raw) {
		return errors.New("synthetic native decoding unavailable")
	}
	return f.Marshalizer.Unmarshal(value, raw)
}

type qualR24S03SelectedChain struct {
	nativeAcceptedHistoryChain
	prior    data.HeaderHandler
	id, root []byte
}

func (c *qualR24S03SelectedChain) GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte) {
	return c.prior, c.id, c.root
}

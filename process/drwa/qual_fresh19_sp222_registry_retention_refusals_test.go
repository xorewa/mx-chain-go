package drwa

import (
	"encoding/binary"
	"testing"

	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Malformed detached fixture data is authenticated as trie bytes only. None
// of these fixtures is a registry enrollment or production origin.
func TestQualFresh19SP222RegistryRetentionRejectsIncompleteInventory(t *testing.T) {
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	token := []byte("TOKEN-abcdef")
	for _, tc := range []struct {
		name   string
		values map[string][]byte
		budget int
	}{
		{"malformed-applied-count", map[string][]byte{localMembershipCountKey: {1}}, 1 << 16},
		{"malformed-recorded-count", map[string][]byte{registryRecordedCountKey: {1}}, 1 << 16},
		{"recorded-below-applied", map[string][]byte{localMembershipCountKey: u64(1), registryRecordedCountKey: u64(0)}, 1 << 16},
		{"recorded-over-bound", map[string][]byte{registryRecordedCountKey: u64(9)}, 1 << 16},
		{"missing-ordinal", map[string][]byte{registryRecordedCountKey: u64(1)}, 1 << 16},
		{"missing-pending-record", map[string][]byte{registryRecordedCountKey: u64(1), string(registryPendingOrdinalKey(0)): token}, 1 << 16},
		{"unexpected-marker", map[string][]byte{registryRecordedCountKey: u64(1), string(registryPendingOrdinalKey(0)): token, string(shardMemberKey(token)): {1}}, 1 << 16},
		{"missing-final-marker", map[string][]byte{localMembershipCountKey: u64(1), registryRecordedCountKey: u64(1), string(localMembershipEntryKey(0)): token}, 1 << 16},
		{"bounded-read", map[string][]byte{registryRecordedCountKey: u64(1)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistrySettlementWorld(t, true)
			w.imp.args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			w.imp.args.RecipientProofTrieDepth = 5
			w.imp.args.RecipientEvidenceBytes = tc.budget
			read := w.registry.settlement.retentionOriginReader()
			require.NotNil(t, read)
			before, journal := w.root(), w.store.JournalLen()
			// No registry records in the ordinary committed root is a valid
			// complete empty inventory, not an admitted protected record.
			got, err := read(before)
			require.NoError(t, err)
			require.Empty(t, got)
			require.Equal(t, before, w.root())
			require.Equal(t, journal, w.store.JournalLen())
			for key, value := range tc.values {
				qualRecordPut(t, w.store, []byte(key), value)
			}
			root, err := w.store.Commit()
			require.NoError(t, err)
			journal = w.store.JournalLen()
			got, err = read(root)
			require.ErrorIs(t, err, ErrInvalidRegistryDelta)
			require.Nil(t, got)
			require.Equal(t, root, w.root())
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
}

type fresh19RefusingRegistryRetentionOwner struct {
	*sp222Source
	called bool
}

func (o *fresh19RefusingRegistryRetentionOwner) BindRegistryOriginRetention(_ func([]byte) (map[string]struct{}, error)) error {
	o.called = true
	return ErrInvalidRegistryDelta
}

type fresh19LastUseBindingOwner struct {
	*sp222Source
	origin, last        func([]byte) (map[string]struct{}, error)
	refuse, readyCalled bool
}

func (o *fresh19LastUseBindingOwner) BindRegistryOriginRetention(read func([]byte) (map[string]struct{}, error)) error {
	o.origin = read
	return nil
}

func (o *fresh19LastUseBindingOwner) BindRegistryLastUse(read func([]byte) (map[string]struct{}, error)) error {
	o.last = read
	if o.refuse {
		return ErrInvalidRegistryDelta
	}
	return nil
}

func (o *fresh19LastUseBindingOwner) RegistrySettlementReady() error {
	o.readyCalled = true
	return ErrInvalidRegistryDelta
}

func TestQualFresh19SP222RegistryRetentionConstructionRefusals(t *testing.T) {
	n := newSP222Node(t, 0, true)
	root, journal := n.root(), n.store.JournalLen()
	unchanged := func() {
		t.Helper()
		require.Equal(t, root, n.root())
		require.Equal(t, journal, n.store.JournalLen())
	}
	args := n.imp.args
	pool := pools.CreatePoolsHolder(1, 0)
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	args.RecipientPools = pool
	args.RecipientEvidenceBytes = 1 << 16
	args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args.RecipientProofTrieDepth = 5
	r, err := NewShardRegistry(n.faults, 0)
	require.NoError(t, err)
	refusing := &fresh19RefusingRegistryRetentionOwner{sp222Source: n.src}
	args.Source = refusing
	f, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.ErrorIs(t, f.BindRegistrySettlement(r, 8), ErrInvalidRegistryDelta)
	require.True(t, refusing.called)
	require.Nil(t, r.settlement)
	require.NotContains(t, f.args.Classes, registryFinalityClass)
	unchanged()
	refusingLast := &fresh19LastUseBindingOwner{sp222Source: n.src, refuse: true}
	args.Source = refusingLast
	f, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.ErrorIs(t, f.BindRegistrySettlement(r, 8), ErrInvalidRegistryDelta)
	require.NotNil(t, refusingLast.origin)
	require.NotNil(t, refusingLast.last)
	require.Nil(t, r.settlement)
	require.NotContains(t, f.args.Classes, registryFinalityClass)
	unchanged()
	acceptingLast := &fresh19LastUseBindingOwner{sp222Source: n.src}
	args.Source = acceptingLast
	f, err = NewFinalityImport(args)
	require.NoError(t, err)
	acceptedRegistry, err := NewShardRegistry(n.faults, 0)
	require.NoError(t, err)
	require.NoError(t, f.BindRegistrySettlement(acceptedRegistry, 8))
	require.NotNil(t, acceptingLast.origin)
	require.NotNil(t, acceptingLast.last)
	require.NotNil(t, acceptedRegistry.settlement)
	require.ErrorIs(t, acceptedRegistry.settlement.requireReady(), ErrInvalidRegistryDelta)
	require.True(t, acceptingLast.readyCalled)
	unchanged()
	args.Source = n.src
	args.Classes = map[string]FinalityRecordClass{"registry-": n.class}
	f, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.ErrorIs(t, f.BindRegistrySettlement(r, 8), ErrInvalidRegistryDelta)
	require.Nil(t, r.settlement)
	unchanged()
	args.Classes = map[string]FinalityRecordClass{"class/": n.class}
	f, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, f.BindRegistrySettlement(r, 8))
	require.NotNil(t, r.settlement)
	reader := r.settlement.retentionOriginReader()
	require.NotNil(t, reader)
	got, err := reader(root)
	require.NoError(t, err)
	require.Empty(t, got)
	unchanged()
	// Missing configuration cannot manufacture a reader.
	f.args.RecipientProofFlags = nil
	require.Nil(t, r.settlement.retentionOriginReader())
	unchanged()
	f.args.RecipientProofFlags = args.RecipientProofFlags
	f.args.MaxRecordBytes = 0
	require.Nil(t, r.settlement.retentionOriginReader())
	unchanged()
}

func TestQualX60RegistryLastUseReaderRefusesMissingConstructorInputsAndRoot(t *testing.T) {
	w := newRegistrySettlementWorld(t, true)
	class := w.registry.settlement
	before, journal := w.root(), w.store.JournalLen()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	w.imp.args.RecipientProofFlags = nil
	require.Nil(t, class.retentionLastUseReader(), "the original proof flags are required")
	w.imp.args.RecipientProofFlags = flags
	maxBytes := w.imp.args.MaxRecordBytes
	w.imp.args.MaxRecordBytes = 0
	require.Nil(t, class.retentionLastUseReader(), "the original bounded decoder is required")
	w.imp.args.MaxRecordBytes = maxBytes
	read := class.retentionLastUseReader()
	require.NotNil(t, read)
	got, err := read([]byte{1})
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, got)
	require.Equal(t, before, w.root())
	require.Equal(t, journal, w.store.JournalLen())
}

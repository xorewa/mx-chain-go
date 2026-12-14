package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestX10RegistrySettlementWaitsForHistory(t *testing.T) {
	const token = "TOKEN-abcdef"
	w, delivery, input := r17RegistryCoverageWorld(t)
	var readiness error = ErrFinalityImport
	w.registry.settlement.readiness = func() error { return readiness }
	w.beginRegistry(delivery)
	root, journal := w.root(), w.store.JournalLen()
	t.Run("delivery", func(t *testing.T) {
		out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Nil(t, out)
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.store.JournalLen())
	})

	readiness = nil
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(delivery)

	readiness = ErrFinalityImport
	registered, err := w.registry.ClassifyToken([]byte(token))
	require.True(t, registered)
	require.ErrorIs(t, err, ErrFinalityImport)
	registered, err = w.registry.ClassifyToken([]byte("ORDINARY-abcdef"))
	require.False(t, registered)
	require.NoError(t, err)

	readiness = nil
	carry := w.next(true)
	w.beginRegistry(carry)
	w.commitRegistry(carry)
	meta := w.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{delivery})
	for _, ref := range [][]byte{meta, w.meta(nil, nil)} {
		h := w.next(false, ref)
		w.beginRegistry(h)
		w.commitRegistry(h)
	}
	promoting := w.next(false, w.meta(nil, nil))
	root, journal = w.root(), w.store.JournalLen()
	readiness = ErrFinalityImport
	t.Run("canonical-promotion", func(t *testing.T) {
		err = w.begin(promoting)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.store.JournalLen(), "refused promotion adds no journal writes")
	})
	w.revert()

	readiness = nil
	w.beginRegistry(promoting)
	w.status(token, true, true)
	w.commitRegistry(promoting)
}

func TestX10PendingRegistryDoesNotStopOrdinaryImport(t *testing.T) {
	w, delivery, input := r17RegistryCoverageWorld(t)
	w.beginRegistry(delivery)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(delivery)
	calls := 0
	w.registry.settlement.readiness = func() error { calls++; return ErrFinalityImport }
	ordinary := w.next(true)
	w.beginRegistry(ordinary)
	registered, err := w.registry.ClassifyToken([]byte("ORDINARY-abcdef"))
	require.False(t, registered)
	require.NoError(t, err)
	require.Zero(t, calls, "unrelated pending work must not hold the ordinary block")
	seal, err := w.imp.get(finalitySealKind, w.hash(delivery))
	require.NoError(t, err)
	require.NotEmpty(t, seal, "the ordinary block still seals its predecessor")
	w.commitRegistry(ordinary)
}

type x10RegistryReadinessSource struct {
	*sp222Source
	readiness error
}

func (s *x10RegistryReadinessSource) RegistrySettlementReady() error { return s.readiness }

func TestX10RegistrySettlementBindsReadinessFromSource(t *testing.T) {
	node := newSP222Node(t, 0, true)
	source := &x10RegistryReadinessSource{sp222Source: node.src, readiness: ErrFinalityImport}
	node.imp.args.Source = source
	recipient := pools.CreatePoolsHolder(1, 0)
	t.Cleanup(func() { require.NoError(t, recipient.Close()) })
	node.imp.args.RecipientPools, node.imp.args.RecipientEvidenceBytes = recipient, 1<<16
	registry, err := NewShardRegistry(node.faults, 0)
	require.NoError(t, err)
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
		Accounts: node.faults, Marshaller: node.mar, Hasher: node.imp.args.Hasher, RecordBytes: 4096,
	})
	require.NoError(t, err)
	require.NoError(t, gate.requireRegistryHistory(), "a gate without a registry has no shard history dependency")
	require.ErrorIs(t, gate.BindRegistryHistory(nil), ErrInvalidRegistryDelta)
	foreign, err := NewShardRegistry(newSP222Node(t, 1, true).faults, 1)
	require.NoError(t, err)
	require.ErrorIs(t, gate.BindRegistryHistory(foreign), ErrInvalidRegistryDelta)
	require.NoError(t, gate.BindRegistryHistory(registry))
	require.ErrorIs(t, gate.BindRegistryHistory(registry), ErrInvalidRegistryDelta)
	require.NoError(t, gate.requireRegistryHistory(), "legacy registry has no persisted history dependency")
	require.NoError(t, node.imp.BindRegistrySettlement(registry, 8))
	require.ErrorIs(t, gate.requireRegistryHistory(), vm.ErrDRWAExecution)
	source.readiness = nil
	require.NoError(t, gate.requireRegistryHistory())
}

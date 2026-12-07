package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Two independently retained local LEG metadata fixtures share the same
// actual native header record. These storage checks grant no ACK authority.
func TestQualR22SharedNativeHeaderRetainsEveryConsumer(t *testing.T) {
	hash, mar := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() {
		if chain != nil {
			require.NoError(t, chain.CloseAll())
		}
	})
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	header := &block.HeaderV3{Nonce: 17, Round: 17, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Hash: hash.Compute(string(raw)), Record: raw}
	ref := func(name string) drwa.RegistrationAckReferenceSnapshot {
		return drwa.RegistrationAckReferenceSnapshot{
			Consumer: hash.Compute("consumer " + name), Token: []byte("fixture token"), Effect: hash.Compute("effect " + name), Outcome: hash.Compute("outcome " + name),
		}
	}
	a, b := ref("first"), ref("second")
	if bytes.Compare(a.Consumer, b.Consumer) > 0 {
		a, b = b, a
	}
	// Insert in reverse native identity order, then read the exact detached
	// complete reference set and retain the shared record for both.
	require.NoError(t, pins.retainRegistrationAck(b, []drwa.RegistrationAckRecordSnapshot{record}))
	require.NoError(t, pins.retainRegistrationAck(a, []drwa.RegistrationAckRecordSnapshot{record}))
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	refs, err := source.RegistrationAckReferences()
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckReferenceSnapshot{a, b}, refs)
	refs[0].Token[0] = 'X'
	refs, err = source.RegistrationAckReferences()
	require.NoError(t, err)
	require.Equal(t, a, refs[0])
	require.NoError(t, pins.releaseRegistrationAck(a.Consumer, a.Outcome))
	require.NoError(t, chain.CloseAll())
	chain = nil
	chain = dataRetriever.NewChainStorer()
	pins, err = openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	source.retention = pins
	refs, err = source.RegistrationAckReferences()
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckReferenceSnapshot{b}, refs)
	records, err := source.RegistrationAckSourceRecords(b)
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckRecordSnapshot{record}, records)

	// The released first reference no longer names source records, although
	// the same actual header remains held for the second consumer.
	absent, err := source.RegistrationAckSourceRecords(a)
	require.NoError(t, err)
	require.Empty(t, absent)
	// Header-record references do not pin user-account trie nodes.
	nodes, err := source.registrationAckPruningNodes(b.Shard)
	require.NoError(t, err)
	require.Empty(t, nodes)
	_, err = (*drwaFinalityEvidence)(nil).RegistrationAckSourceRecords(b)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	// Native store failure propagates to all scoped read views instead of
	// silently presenting an empty consumer set or pruning-node set.
	storageFailure := errors.New("controlled native store read failure")
	pins.failure = storageFailure
	_, err = source.RegistrationAckReferences()
	require.ErrorIs(t, err, storageFailure)
	_, err = source.RegistrationAckSourceRecords(b)
	require.ErrorIs(t, err, storageFailure)
	_, err = source.registrationAckPruningNodes(0)
	require.ErrorIs(t, err, storageFailure)
	pins.failure = nil
	_, err = (*drwaFinalityEvidence)(nil).RegistrationAckReferences()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = (*drwaFinalityEvidence)(nil).registrationAckPruningNodes(0)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

// Uninstalled optional owners are ordinary construction states. The actual
// methods must remain no-op or unavailable without a native owner.
func TestQualR22UnboundRetentionOwners(t *testing.T) {
	require.NoError(t, (*drwaMetaFinalityImport)(nil).ReconcileDRWARegistrationAckRetention())
	require.NoError(t, (&drwaMetaFinalityImport{}).ReconcileDRWARegistrationAckRetention())
	require.ErrorIs(t, (*drwaFinalityEvidence)(nil).RetainRegistrationAck(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, (*drwaFinalityEvidence)(nil).ReleaseRegistrationAck(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, (&drwaFinalityEvidence{}).RetainRegistrationAck(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, (&drwaFinalityEvidence{}).ReleaseRegistrationAck(nil), drwa.ErrFinalityImport)
}

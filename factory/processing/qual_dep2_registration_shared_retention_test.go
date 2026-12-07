package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Local retention storage contract only. The native header is an ordinary
// fixture and the storage reference labels are test suppliers, not proofs,
// authority appointments or finalized outcomes.
func TestDep2RegistrationRetentionSharedRecordLifetime(t *testing.T) {
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	raw, err := mar.Marshal(&block.HeaderV3{ShardID: 0, Nonce: 3, Round: 4, LastExecutionResult: &block.ExecutionResultInfo{}})
	require.NoError(t, err)
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Hash: hash.Compute(string(raw)), Record: raw}
	first := drwa.RegistrationAckReferenceSnapshot{
		Consumer: hash.Compute("local storage consumer A"), Effect: hash.Compute("local storage item A"),
		Token: []byte("local storage token"), Outcome: hash.Compute("local storage label A"),
	}
	second := drwa.RegistrationAckReferenceSnapshot{
		Consumer: hash.Compute("local storage consumer B"), Effect: hash.Compute("local storage item B"),
		Token: []byte("local storage token"), Outcome: hash.Compute("local storage label B"),
	}
	ordinary := hash.Compute("ordinary storage consumer")
	require.NoError(t, pins.retain(record.Unit, record.Epoch, record.Hash, raw, ordinary))
	require.NoError(t, pins.retainRegistrationAck(first, []drwa.RegistrationAckRecordSnapshot{record}))
	require.NoError(t, pins.retainRegistrationAck(second, []drwa.RegistrationAckRecordSnapshot{record}))
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	read := func(ref drwa.RegistrationAckReferenceSnapshot, expected []drwa.RegistrationAckRecordSnapshot) {
		t.Helper()
		got, err := source.RegistrationAckSourceRecords(ref)
		require.NoError(t, err)
		require.Equal(t, expected, got)
	}
	read(first, []drwa.RegistrationAckRecordSnapshot{record})
	read(second, []drwa.RegistrationAckRecordSnapshot{record})
	require.NoError(t, pins.dismissRegistrationAckApplication(first, record.Hash))
	read(first, nil)
	read(second, []drwa.RegistrationAckRecordSnapshot{record})
	require.NoError(t, chain.CloseAll())
	chain = dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	pins, err = openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	source.retention = pins
	read(first, nil)
	read(second, []drwa.RegistrationAckRecordSnapshot{record})
	require.NoError(t, pins.dismissRegistrationAckApplication(second, record.Hash))
	read(second, nil)
	require.Len(t, pins.entries, 1)
	require.Equal(t, [][]byte{ordinary}, pins.entries[0].Consumers)
	require.Empty(t, pins.entries[0].Registration)
	require.Equal(t, raw, pins.entries[0].Record)
	require.NoError(t, pins.release(record.Unit, record.Hash, ordinary))
	require.Empty(t, pins.entries)
}

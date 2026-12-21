package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func laneI3RequireNodeLocal(t *testing.T, err, cause error, name string) {
	t.Helper()
	require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
	if cause != nil {
		require.ErrorIs(t, err, cause, name)
	}
}

// Lane I item 3 (Y02 High 1): the FinalityImport Source readers. A store
// error other than a miss is this node's own (node-local, cause kept); a
// miss is returned unchanged for the consumer, which decides it
// (nativeSourceReadFault); a retained metachain header read is always this
// node's own retained record.
func TestQualLaneI3Item3SourceReaderClasses(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	key := hash.Compute("lane I item 3 source reader")
	io := errors.New("SYNTHETIC: native store I/O")
	miss := storage.ErrKeyNotFound
	t.Run("proof", func(t *testing.T) {
		for name, tc := range map[string]struct {
			get   func() ([]byte, error)
			local bool
			cause error
		}{
			"miss":        {get: func() ([]byte, error) { return nil, miss }, cause: miss},
			"I/O":         {get: func() ([]byte, error) { return nil, io }, local: true, cause: io},
			"undecodable": {get: func() ([]byte, error) { return []byte{0xff, 0xff, 0xff}, nil }, local: true},
		} {
			source := &drwaFinalityEvidence{marshaller: mar, hasher: hash,
				proofs: &dataRetrieverMock.ProofsPoolMock{GetProofCalled: func(uint32, []byte) (data.HeaderProofHandler, error) {
					return nil, errors.New("not in pool")
				}},
				storage: &storageMock.ChainStorerStub{GetCalled: func(unit dataRetriever.UnitType, k []byte) ([]byte, error) {
					require.Equal(t, dataRetriever.ProofsUnit, unit)
					return tc.get()
				}}}
			proof, err := source.Proof(0, key)
			require.Nil(t, proof, name)
			if tc.local {
				laneI3RequireNodeLocal(t, err, tc.cause, name)
				continue
			}
			require.Equal(t, tc.cause, err, name)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution, name)
		}
	})
	t.Run("execution result", func(t *testing.T) {
		for name, tc := range map[string]struct {
			err   error
			local bool
		}{"miss": {err: miss}, "I/O": {err: io, local: true}} {
			source := &drwaFinalityEvidence{storage: &storageMock.ChainStorerStub{GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
				return &storageMock.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) { return nil, tc.err }}, nil
			}}}
			raw, err := source.ExecutionResult(key, 2)
			require.Nil(t, raw, name)
			if tc.local {
				laneI3RequireNodeLocal(t, err, tc.err, name)
				continue
			}
			require.Equal(t, tc.err, err, name)
			require.True(t, drwa.NativeHistoryNotHeld(err), name)
		}
		unit := errors.New("SYNTHETIC: no execution result unit")
		source := &drwaFinalityEvidence{storage: &storageMock.ChainStorerStub{GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
			return nil, unit
		}}}
		_, err := source.ExecutionResult(key, 2)
		laneI3RequireNodeLocal(t, err, unit, "unit")
	})
	t.Run("retained metachain header", func(t *testing.T) {
		chain := dataRetriever.NewChainStorer()
		t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
		pins, err := openDRWAFinalityEvidenceRetention(chain, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
		require.NoError(t, err)
		source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar, storage: chain}
		_, err = source.RetainedMetaHeader(key)
		laneI3RequireNodeLocal(t, err, miss, "not retained, no archive")
		require.True(t, drwa.NativeHistoryNotHeld(err), "a caller still tells a miss from corrupt bytes")
		durable := &qualDurableReplayStorage{StorageService: chain, available: true,
			get: func(dataRetriever.UnitType, []byte) ([]byte, error) { return nil, io }}
		source.storage = durable
		_, err = source.RetainedMetaHeader(key)
		laneI3RequireNodeLocal(t, err, io, "archive I/O")
		pins.failure = io
		_, err = source.RetainedMetaHeader(key)
		laneI3RequireNodeLocal(t, err, io, "retention read fault")
		pins.failure = nil
	})
}

// Task 1 of lane I item 3 (Y02 High 1): the ACK settlement extension reads
// this node's own execution-result writer record through the real caller
// RetainRegistrationAck. A miss while the record's header nonce is above the
// last writer publication is pending (the write-order window); at or below
// it, and for any other store error or a stored record that differs, it is
// this node's own record fault. It never becomes a refusal.
func TestQualLaneI3Item3ApplicationWriterReadClasses(t *testing.T) {
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("i3 consumer"), Token: []byte("i3 token"), Effect: hash.Compute("i3 effect"), Outcome: hash.Compute("i3 outcome"), Leg: 0, Shard: 0}
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Nonce: 11, Round: 12, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	headerHash := hash.Compute(string(headerRaw))
	headerRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Shard: 0, Epoch: 3, Hash: headerHash, Record: headerRaw}
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: headerHash, HeaderEpoch: 3, HeaderNonce: 11, HeaderRound: 12}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	resultRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: 0, Epoch: 3, Hash: headerHash, Record: resultRaw}
	io := errors.New("SYNTHETIC: writer record I/O")
	for _, tc := range []struct {
		name      string
		read      func() ([]byte, error)
		published uint64
		history   bool
		class     vm.DRWAErrorClass
		cause     error
	}{
		{name: "in flight above publication", read: func() ([]byte, error) { return nil, storage.ErrKeyNotFound }, published: 10, history: true, class: vm.DRWAPending, cause: storage.ErrKeyNotFound},
		{name: "miss at publication", read: func() ([]byte, error) { return nil, storage.ErrKeyNotFound }, published: 11, history: true, class: vm.DRWANodeLocal, cause: storage.ErrKeyNotFound},
		{name: "miss, no publication bound", read: func() ([]byte, error) { return nil, storage.ErrKeyNotFound }, class: vm.DRWANodeLocal, cause: storage.ErrKeyNotFound},
		{name: "I/O above publication", read: func() ([]byte, error) { return nil, io }, published: 10, history: true, class: vm.DRWANodeLocal, cause: io},
		{name: "closed store", read: func() ([]byte, error) { return nil, leveldb.ErrClosed }, published: 10, history: true, class: vm.DRWANodeLocal, cause: leveldb.ErrClosed},
		{name: "different stored record", read: func() ([]byte, error) { return []byte("another writer record"), nil }, history: true, class: vm.DRWANodeLocal},
		{name: "empty stored record", read: func() ([]byte, error) { return nil, nil }, history: true, class: vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := dataRetriever.NewChainStorer()
			t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
			limits := qualEvidenceLimits()
			limits.RecordBytes = 4096
			limits.AggregateBytes = 1 << 20
			pins, err := openDRWAFinalityEvidenceRetention(chain, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), limits, true)
			require.NoError(t, err)
			require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{headerRecord}))
			store := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
				return &storageMock.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) { return tc.read() }}, nil
			}}
			appShard := uint32(0)
			source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar, storage: store, registrationApplicationShard: &appShard}
			if tc.history {
				published := tc.published
				source.history = &nativeAcceptedHistory{registrationWriterPublished: func() uint64 { return published }}
			}
			err = source.RetainRegistrationAck(x52RetentionSelection(t, ref, []drwa.RegistrationAckRecordSnapshot{resultRecord}))
			require.Error(t, err)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause)
			}
			if tc.class == vm.DRWAPending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			}
			// Nothing is held for a read that did not complete.
			require.Len(t, pins.entries, 1)
		})
	}
}

// Lane I item 3 (Y02 High 1): this node's deployment identity is its own
// sealed unit. A failed read is node-local with its cause, at construction
// (drwaInitialHistoryIdentityRead) and at use (deploymentFault), and the
// genesis check keeps that class (acceptedNativeGenesis).
func TestQualLaneI3Item3DeploymentIdentityFaultClasses(t *testing.T) {
	cause := errors.New("SYNTHETIC: identity unit read")
	h := &nativeAcceptedHistory{deployment: func() *drwa.DeploymentIdentity { return nil },
		deploymentRead: func() (*drwa.DeploymentIdentity, error) {
			return nil, vm.DRWALocalRecordFault("deployment identity record", drwa.ErrDeploymentIdentity, cause)
		}}
	laneI3RequireNodeLocal(t, h.deploymentFault(), cause, "at use, with the read's cause")
	require.ErrorIs(t, h.deploymentFault(), drwa.ErrFinalityImport)
	h.deploymentRead = nil
	laneI3RequireNodeLocal(t, h.deploymentFault(), nil, "at use, no cause reported")

	source := &drwaFinalityEvidence{}
	err := source.acceptedNativeGenesis(h, drwa.NativeInitialPlaneBinding{})
	laneI3RequireNodeLocal(t, err, nil, "the genesis check keeps the identity fault")
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

// Lane I item 3: this node's rolling evidence store. An iteration or record
// read failure is node-local with its cause; an absent record is a new one.
func TestQualLaneI3Item3RollingEvidenceStoreFault(t *testing.T) {
	s, err := openRollingEvidenceStore(t.TempDir(), 10, 4, 1<<16, 32, true)
	require.NoError(t, err)
	_, err = s.preflight(1, nil)
	require.NoError(t, err)
	require.NoError(t, s.db.Close())
	_, err = s.preflight(1, nil)
	laneI3RequireNodeLocal(t, err, leveldb.ErrClosed, "closed store")
}

// Lane I item 3: the persisted registry window snapshot reads this node's
// deployment identity once its selection matches; a nil identity is
// node-local (deploymentFault), never the snapshot's refusal.
func TestQualLaneI3Item3RegistrySnapshotIdentityNodeLocal(t *testing.T) {
	hash := blake2b.NewBlake2b().Compute("i3 settled head")
	shard := uint32(1)
	e := &drwaFinalityEvidence{persistedRegistryShard: &shard,
		history: &nativeAcceptedHistory{shard: shard, deployment: func() *drwa.DeploymentIdentity { return nil },
			registrationSettledHead: func() (uint64, []byte) { return 10, hash }},
		persistedRegistryOrigins: func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil },
		persistedRegistrySelect:  func() (uint64, []byte, uint64) { return 10, hash, 1 },
	}
	_, _, err := e.persistedRegistryWindowSnapshot(10, hash)
	laneI3RequireNodeLocal(t, err, nil, "nil identity")
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The registration ACK history reader (selectedHistoryRegistrationAck) reads
// this node's own committed headers and nonce index under the per-node
// nativeReadBytes budget: a store or stored-record fault and an exhausted
// budget are node-local, a fault of hash-authenticated content is a refusal.
// The refusal-mode readers keep their earlier classes.
func TestQualLaneI3CRegistrationAckHistoryHeaderClasses(t *testing.T) {
	const shard = uint32(1)
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	index := converter.NewBigEndianConverter()
	encode := func(header *block.HeaderV3) ([]byte, []byte) {
		raw, err := codec.Marshal(header)
		require.NoError(t, err)
		return raw, hasher.Compute(string(raw))
	}
	raw, hash := encode(&block.HeaderV3{ShardID: shard, Nonce: 7, Round: 9, ChainID: []byte("ack history class"),
		LastExecutionResult: &block.ExecutionResultInfo{}})
	otherRaw, otherHash := encode(&block.HeaderV3{ShardID: shard + 1, Nonce: 7, Round: 9, ChainID: []byte("ack history class"),
		LastExecutionResult: &block.ExecutionResultInfo{}})
	undecodable := []byte("hash-authenticated bytes that are not a header")
	undecodableHash := hasher.Compute(string(undecodable))
	history := &nativeAcceptedHistory{shard: shard, nonce: index}

	type answer struct {
		raw []byte
		err error
	}
	read := func(key []byte, headerAnswer, indexAnswer answer, budget int, mode selectedHistoryFaultMode) error {
		t.Helper()
		evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: codec, storage: &storageMock.ChainStorerStub{
			GetCalled: func(unit dataRetriever.UnitType, got []byte) ([]byte, error) {
				switch unit {
				case dataRetriever.GetHeadersDataUnit(shard):
					require.Equal(t, key, got)
					return headerAnswer.raw, headerAnswer.err
				case dataRetriever.GetHdrNonceHashDataUnit(shard):
					require.Equal(t, index.ToByteSlice(7), got)
					return indexAnswer.raw, indexAnswer.err
				}
				require.Failf(t, "unexpected unit", "%v", unit)
				return nil, nil
			}}}
		remaining := budget
		header, err := evidence.readCanonicalStoredHeader(history, key, &remaining, mode)
		if err == nil {
			require.Equal(t, uint64(7), header.GetNonce())
			require.Equal(t, budget-len(headerAnswer.raw)-len(key), remaining)
		}
		return err
	}
	stored, indexed := answer{raw: raw}, answer{raw: hash}
	exact := len(raw) + len(hash) + 1
	require.NoError(t, read(hash, stored, indexed, exact, selectedHistoryRegistrationAck), "control")

	readFault := errors.New("SYNTHETIC: header store read fault")
	for name, tc := range map[string]struct {
		header, index answer
		budget        int
		cause         error
		config        bool
	}{
		"header record miss":          {header: answer{err: storage.ErrKeyNotFound}, index: indexed, cause: storage.ErrKeyNotFound},
		"header read fault":           {header: answer{err: readFault}, index: indexed, cause: readFault},
		"closing header store":        {header: answer{err: storage.ErrDBIsClosed}, index: indexed, cause: storage.ErrDBIsClosed},
		"empty stored header":         {header: answer{}, index: indexed},
		"stored bytes not committed":  {header: answer{raw: otherRaw}, index: indexed},
		"nonce index miss":            {header: stored, index: answer{err: storage.ErrKeyNotFound}, cause: storage.ErrKeyNotFound},
		"nonce index names another":   {header: stored, index: answer{raw: otherHash}},
		"per-node budget, header":     {header: stored, index: indexed, budget: len(raw) + len(hash) - 1, config: true},
		"per-node budget, no room":    {header: stored, index: indexed, budget: len(hash), config: true},
		"per-node budget, exhausted":  {header: stored, index: indexed, budget: 1, config: true},
		"closing nonce index storage": {header: stored, index: answer{err: storage.ErrDBIsClosed}, cause: storage.ErrDBIsClosed},
	} {
		t.Run(name, func(t *testing.T) {
			budget := exact
			if tc.budget != 0 {
				budget = tc.budget
			}
			err := read(hash, tc.header, tc.index, budget, selectedHistoryRegistrationAck)
			qualLaneI3BFactoryNodeLocal(t, err, name)
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause, "the store cause is kept")
			}
			if tc.config {
				require.ErrorContains(t, err, "DRWA node configuration")
				// Every other reader keeps its bound identical on every
				// node: the same overrun is its refusal.
				for _, mode := range []selectedHistoryFaultMode{selectedHistoryRefusal, selectedHistoryHolder, selectedHistoryInitialCursor} {
					qualLaneI3BFactoryPublic(t, read(hash, tc.header, tc.index, budget, mode), name)
				}
			}
		})
	}

	// Faults of hash-authenticated content are the same on every node.
	const roomy = 4096
	qualLaneI3BFactoryPublic(t, read(otherHash, answer{raw: otherRaw}, answer{raw: otherHash}, roomy, selectedHistoryRegistrationAck), "another shard's header")
	qualLaneI3BFactoryPublic(t, read(undecodableHash, answer{raw: undecodable}, indexed, roomy, selectedHistoryRegistrationAck), "undecodable committed bytes")
	qualLaneI3BFactoryPublic(t, read(hash[:len(hash)-1], stored, indexed, roomy, selectedHistoryRegistrationAck), "cursor of another length")
}

// The writer record of a walked result is read under the same per-node
// budget: an overrun is node-local configuration for the ACK reader only.
func TestQualLaneI3CRegistrationAckHistoryResultBudget(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{}}
	key := hasher.Compute("walked result")
	stored := func([]byte, uint32) ([]byte, error) { return []byte("ten bytes!"), nil }
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: key}}
	_, err := evidence.compareSelectedNativeResult(stored, key, 0, result, 9, selectedHistoryRegistrationAck)
	qualLaneI3BFactoryNodeLocal(t, err, "per-node result budget")
	require.ErrorContains(t, err, "DRWA node configuration")
	for _, mode := range []selectedHistoryFaultMode{selectedHistoryRefusal, selectedHistoryHolder, selectedHistoryInitialCursor} {
		_, err = evidence.compareSelectedNativeResult(stored, key, 0, result, 9, mode)
		qualLaneI3BFactoryPublic(t, err, "aggregate result budget")
	}
	missing := func([]byte, uint32) ([]byte, error) { return nil, storage.ErrKeyNotFound }
	_, err = evidence.compareSelectedNativeResult(missing, key, 0, result, 9, selectedHistoryRegistrationAck)
	qualLaneI3BFactoryNodeLocal(t, err, "own writer record miss")
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}

// The native settled head start of the ACK walk: a head not yet past the
// finalized anchor (or not yet produced) is pending work, retried at the next
// writer publication; a malformed head of this node's own processor is
// node-local configuration.
func TestQualLaneI3CRegistrationAckSettledHeadStart(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	size := hasher.Size()
	headHash := hasher.Compute("settled head")
	anchor := holders.NewBlockInfo(hasher.Compute("anchor"), 10, hasher.Compute("root"))
	start := func(nonce uint64, hash []byte) (uint64, []byte, error) {
		return registrationFinalizedHistoryStart(&nativeAcceptedHistory{registrationSettledHead: func() (uint64, []byte) { return nonce, hash }}, anchor, size)
	}
	nonce, hash, err := start(11, headHash)
	require.NoError(t, err)
	require.Equal(t, uint64(11), nonce)
	require.Equal(t, headHash, hash)

	for name, tc := range map[string]struct {
		nonce uint64
		hash  []byte
	}{
		"head not yet produced":    {nonce: 0},
		"head at the anchor":       {nonce: 10, hash: headHash},
		"head behind the anchor":   {nonce: 9, hash: headHash},
		"head at anchor, bad hash": {nonce: 10, hash: headHash[:1]},
	} {
		n, h, err := start(tc.nonce, tc.hash)
		require.Zero(t, n, name)
		require.Nil(t, h, name)
		require.ErrorIs(t, err, drwa.ErrFinalityImport, name)
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending, name)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err), name)
	}
	n, h, err := start(11, headHash[:size-1])
	require.Zero(t, n)
	require.Nil(t, h)
	qualLaneI3BFactoryNodeLocal(t, err, "malformed own settled head")

	// Without the settled-head owner the anchor itself starts the walk.
	nonce, hash, err = registrationFinalizedHistoryStart(&nativeAcceptedHistory{}, anchor, size)
	require.NoError(t, err)
	require.Equal(t, anchor.GetNonce(), nonce)
	require.Equal(t, anchor.GetHash(), hash)
}

// laneI3CHeaderReadFault fails one exact store read; every other read is the
// real store's.
type laneI3CHeaderReadFault struct {
	dataRetriever.StorageService
	unit dataRetriever.UnitType
	key  []byte
	err  error
}

func (s *laneI3CHeaderReadFault) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if unit == s.unit && bytes.Equal(key, s.key) {
		return nil, s.err
	}
	return s.StorageService.Get(unit, key)
}

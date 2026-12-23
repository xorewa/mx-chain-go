package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SP2-22 22.4 T4: the real factory, registry, importer, retained account trie
// and pin store of TestQualFresh19SP222RegistryRetentionInstalledOwner. The
// fork detector's selected coordinates and every header below are labelled
// synthetic ordinary data, not admitted finality or a registered-origin proof.
// The installed registry reads the genuine empty registry of the selected root.
type qualT4Owner struct {
	t            *testing.T
	mar          marshal.Marshalizer
	hasher       hashing.Hasher
	accounts     *state.AccountsDB
	root         []byte
	journal      int
	source       *drwaFinalityEvidence
	origin       *block.HeaderV3
	originHash   []byte
	frontier     *block.HeaderV3
	frontierHash []byte
	nonce        uint64
	selected     []byte
	stored       []byte
	storedErr    error
}

func newQualT4Owner(t *testing.T) *qualT4Owner {
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, accounts, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	root, err := accounts.RootHash()
	require.NoError(t, err)
	o := &qualT4Owner{t: t, accounts: accounts, root: root, journal: accounts.JournalLen()}
	hasher := pcf.coreData.Hasher()
	o.mar, o.hasher = pcf.coreData.InternalMarshalizer(), hasher
	o.origin = &block.HeaderV3{ShardID: 1, Nonce: 1, Round: 1, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	var raw []byte
	raw, o.originHash = o.encode(o.origin)
	o.frontier = &block.HeaderV3{ShardID: 1, Nonce: 3, Round: 3, Epoch: 12, TimestampMs: 1101,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 2, HeaderHash: hasher.Compute("labelled ordinary preceding result"), RootHash: root}}}
	_, o.frontierHash = o.encode(o.frontier)
	o.nonce, o.selected = o.frontier.Nonce, o.frontierHash
	fork := &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
		return o.nonce, o.selected
	}}
	handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, fork)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	o.source = importer.EvidenceRetention().(*drwaFinalityEvidence)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
	require.NotNil(t, o.source.registryOrigins)
	require.EqualValues(t, 100, o.source.windowValidity)
	require.EqualValues(t, 1, o.source.history.shard)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, o.origin, o.originHash, raw, nil, nil))
	o.capture()
	return o
}

func (o *qualT4Owner) encode(h interface{}) ([]byte, []byte) {
	o.t.Helper()
	raw, err := o.mar.Marshal(h)
	require.NoError(o.t, err)
	return raw, o.hasher.Compute(string(raw))
}

func (o *qualT4Owner) capture() {
	o.stored, o.storedErr = o.source.retention.store.Get([]byte(finalityRetentionKey))
}

func (o *qualT4Owner) accountsUnchanged() {
	o.t.Helper()
	now, err := o.accounts.RootHash()
	require.NoError(o.t, err)
	require.Equal(o.t, o.root, now)
	require.Equal(o.t, o.journal, o.accounts.JournalLen())
}

func (o *qualT4Owner) unchanged() {
	o.t.Helper()
	o.accountsUnchanged()
	got, err := o.source.retention.store.Get([]byte(finalityRetentionKey))
	require.Equal(o.t, o.storedErr, err)
	require.Equal(o.t, o.stored, got)
}

// drwaRegistryOriginRetention.go:32: a foreign-shard header selected as the
// settled head never selects the registry root.
func TestQualClaudeSP222T4SnapshotRefusesForeignSettledHeader(t *testing.T) {
	o := newQualT4Owner(t)
	foreign := *o.frontier
	foreign.ShardID = 0
	_, foreignHash := o.encode(&foreign)
	o.nonce, o.selected = foreign.Nonce, foreignHash
	// Issue 05: the selected foreign header is content, not missing local wiring.
	err := o.source.AdvanceNativeWindow(&foreign, foreignHash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	o.unchanged()
	through, origins, err := o.source.registryWindowSnapshot(&foreign, foreignHash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Zero(t, through)
	require.Nil(t, origins)
	o.unchanged()
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.NoError(t, err, "the expiring local origin is still retained")
	// Same fixture, local settled header: accepted.
	o.nonce, o.selected = o.frontier.Nonce, o.frontierHash
	through, origins, err = o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	require.NoError(t, err)
	require.EqualValues(t, 2, through)
	require.NotNil(t, origins)
	require.Empty(t, origins)
	o.unchanged()
	require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
	o.accountsUnchanged()
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "the genuine empty registry releases the ordinary expired header")
}

// drwaNativeWindowRetention.go:103: an expiring foreign-shard header is not a
// local registry candidate. It is released, not held for root coverage (its
// nonce exceeds the settled result nonce) and not converted.
func TestQualClaudeSP222T4WindowReleasesForeignShardHeader(t *testing.T) {
	o := newQualT4Owner(t)
	foreign := &block.HeaderV3{ShardID: 0, Nonce: 5, Round: 5, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, hash := o.encode(foreign)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, foreign, hash, raw, nil, nil))
	got, err := o.source.retention.read(dataRetriever.BlockHeaderUnit, foreign.Epoch, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	o.accountsUnchanged()
	require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
	o.accountsUnchanged()
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, foreign.Epoch, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "an expired foreign-shard header is released")
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "the expired local origin is released by the same advance")
	require.Empty(t, o.source.retention.entries)
}

// drwaNativeWindowRetention.go:214: beyond the rolling boundary only a local
// registry candidate is retained for classification; a foreign-shard record
// is not retained even while the registry reader is bound.
func TestQualClaudeSP222T4LatePinSkipsForeignShardRecord(t *testing.T) {
	o := newQualT4Owner(t)
	require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
	require.EqualValues(t, o.frontier.TimestampMs, o.source.windowFrontier)
	o.capture()
	o.unchanged()
	foreign := &block.HeaderV3{ShardID: 0, Nonce: 2, Round: 2, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, hash := o.encode(foreign)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, foreign, hash, raw, nil, nil))
	o.unchanged()
	_, err := o.source.retention.read(dataRetriever.BlockHeaderUnit, foreign.Epoch, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	// Same fixture, local late pin: retained for registry classification.
	local := &block.HeaderV3{ShardID: 1, Nonce: 2, Round: 2, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	localRaw, localHash := o.encode(local)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, local, localHash, localRaw, nil, nil))
	o.accountsUnchanged()
	got, err := o.source.retention.read(dataRetriever.BlockHeaderUnit, local.Epoch, localHash)
	require.NoError(t, err)
	require.Equal(t, localRaw, got)
}

// drwaRegistryOriginRetention.go:41: a settled last execution result whose
// root hash has the wrong length is refused before the registry reader is
// called. The installed reader is wrapped, unchanged, only to observe calls.
func TestQualClaudeSP222T4SnapshotRefusesWrongLengthRootBeforeRead(t *testing.T) {
	o := newQualT4Owner(t)
	installed := o.source.registryOrigins
	var roots [][]byte
	o.source.registryOrigins = func(root []byte) (map[string]struct{}, error) {
		roots = append(roots, bytes.Clone(root))
		return installed(root)
	}
	resultHash := o.hasher.Compute("labelled ordinary preceding result")
	for _, root := range [][]byte{bytes.Clone(o.root[:len(o.root)-1]), append(bytes.Clone(o.root), 0)} {
		bad := *o.frontier
		bad.LastExecutionResult = &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 2, HeaderHash: resultHash, RootHash: root}}
		_, badHash := o.encode(&bad)
		o.nonce, o.selected = bad.Nonce, badHash
		// Issue 05: malformed selected-result bytes are a deterministic refusal.
		err := o.source.AdvanceNativeWindow(&bad, badHash)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		o.unchanged()
		through, origins, err := o.source.registryWindowSnapshot(&bad, badHash)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Zero(t, through)
		require.Nil(t, origins)
		require.Empty(t, roots, "refused before the registry reader is called")
		o.unchanged()
	}
	// Same fixture, full-length settled root: read once and accepted.
	o.nonce, o.selected = o.frontier.Nonce, o.frontierHash
	through, origins, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	require.NoError(t, err)
	require.EqualValues(t, 2, through)
	require.NotNil(t, origins)
	require.Empty(t, origins)
	require.Equal(t, [][]byte{o.root}, roots)
	o.unchanged()
}

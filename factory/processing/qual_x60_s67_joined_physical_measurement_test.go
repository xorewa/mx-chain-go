package processing_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	processing "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
	"github.com/stretchr/testify/require"
)

// This R1 specimen joins the S67-SYN-1 16-token/100-record component tuple
// with separately proposed choices: one position per token, 100 total
// system-account leaves, 50 simultaneous checkpoint classes, and one child
// leaf per position with 4096-byte key and value ceilings. None is operating
// selection. The factory uses its real epoch-addressed trie and durable
// retention storer; the journal's test class receipts are synthetic.
func TestQualX60S67JoinedPhysicalChildMaximumInputMeasurement(t *testing.T) {
	dir := t.TempDir()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	for unit, name := range map[dataRetriever.UnitType]string{
		dataRetriever.UserAccountsUnit: "users", dataRetriever.PeerAccountsUnit: "peers",
		dataRetriever.BlockHeaderUnit: "headers", dataRetriever.ExecutionResultsUnit: "results",
	} {
		service.AddStorer(unit, integrationtests.CreateStorer(filepath.Join(dir, name)))
	}
	pins, err := processing.OpenDRWAFinalityEvidenceRetention(service, dir,
		config.DBConfig{MaxBatchSize: 1, BatchDelaySeconds: 1, MaxOpenFiles: 10}, hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 65_536, Records: 100, RetainedBytes: 65_536}, true)
	require.NoError(t, err)
	genesisRaw, err := mar.Marshal(&block.Header{ShardID: 0, Nonce: 0, RootHash: common.EmptyTrieHash})
	require.NoError(t, err)
	genesisConsumer := hasher.Compute("S67 joined genesis class")
	genesis, err := pins.RetainGenesisCheckpoint(mar, hasher, 0, genesisRaw, genesisConsumer)
	require.NoError(t, err)
	source := func() ([]processing.ProtectedCheckpointClaim, error) {
		return pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
	}
	// This is a generous probe limit; the exact debit is measured below.
	const probeMaxBytes = 32 << 20
	startup, err := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0,
		4096, 32, 32, 50, probeMaxBytes)
	require.NoError(t, err)
	nativeCore := factoryMock.NewCoreComponentsHolderStubFromRealComponent(componentsMock.GetCoreComponents())
	nativeCore.InternalMarshalizerCalled = func() marshal.Marshalizer { return mar }
	args := componentsMock.GetStateFactoryArgs(nativeCore, componentsMock.GetStatusCoreComponents())
	args.StorageService = service
	args.Config.StateTriesConfig.SnapshotsEnabled = false
	args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
	args.Config.StateTriesConfig.PeerStatePruningEnabled = false
	args.ChainHandler = &testscommon.ChainHandlerStub{}
	args.ProtectedChildStartup = startup
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, managed.Close())
		require.NoError(t, service.CloseAll())
	})
	require.NoError(t, managed.Create())
	writer := managed.AccountsAdapter().(*state.AccountsDB)
	frame := func(fields ...[]byte) []byte {
		var out []byte
		for _, field := range fields {
			out = append(out, 0x0a)
			out = binary.AppendUvarint(out, uint64(len(field)))
			out = append(out, field...)
		}
		return out
	}
	type position struct{ key, record, supplyKey, supplyRecord []byte }
	positions := make([]position, 16)
	system, err := writer.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	owner := system.(state.UserAccountHandler)
	var scanBytes uint64
	for i := range positions {
		token := []byte(fmt.Sprintf("TOK%02d-abcdef", i))
		identity := frame(token)
		supplyKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@supply@"), identity...)
		supply := x60S67SupplyRecord(frame, token, common.EmptyTrieHash, 0)
		require.NoError(t, owner.SaveKeyValue(supplyKey, supply))
		scanBytes += uint64(len(supplyKey) + len(supply))
		key := append([]byte(core.ProtectedKeyPrefix+"DRWA@positions@"), identity...)
		record := x60S67PositionRecord(frame, token, common.EmptyTrieHash, 0, 0)
		require.NoError(t, owner.SaveKeyValue(key, record))
		scanBytes += uint64(len(key) + len(record))
		positions[i] = position{key: key, record: record, supplyKey: supplyKey, supplyRecord: supply}
	}
	for i := 0; i < 68; i++ {
		label := []byte(fmt.Sprintf("ordinary-%02d", i))
		key := append(label, bytes.Repeat([]byte{'k'}, 4096-len(label))...)
		value := bytes.Repeat([]byte{byte(i + 1)}, 4096)
		require.NoError(t, owner.SaveKeyValue(key, value))
		scanBytes += uint64(len(key) + len(value))
	}
	require.NoError(t, writer.SaveAccount(owner))
	_, err = writer.Commit()
	require.NoError(t, err)
	checkpoints := make([]common.RootHashHolder, 0, 50)
	childRoots := make(map[string][]byte)
	var pairedRawBytes uint64
	for epoch := 1; epoch <= 50; epoch++ {
		for i := range positions {
			item := &positions[i]
			token := []byte(fmt.Sprintf("TOK%02d-abcdef", i))
			value := bytes.Repeat([]byte{byte(epoch)}, 4096)
			nonceLabel := []byte(fmt.Sprintf("nonce-%02d", i))
			nonceKey := append(nonceLabel, bytes.Repeat([]byte{'n'}, 4096-len(nonceLabel))...)
			nonceLeaf := core.TrieData{Key: nonceKey, Value: value, Version: core.AutoBalanceEnabled}
			priorSupply := bytes.Clone(item.supplyRecord)
			nextSupply, stageErr := writer.StageDerivedProtectedChildTrie(core.SystemAccountAddress,
				item.supplyKey, priorSupply, [][]byte{nonceLeaf.Key},
				func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{nonceLeaf}, nil },
				func(root []byte) ([]byte, error) {
					childRoots[string(root)] = bytes.Clone(root)
					return x60S67SupplyRecord(frame, token, root, 1), nil
				})
			require.NoError(t, stageErr)
			scanBytes -= uint64(len(item.supplyRecord))
			scanBytes += uint64(len(nextSupply))
			item.supplyRecord = nextSupply
			label := []byte(fmt.Sprintf("child-%02d", i))
			childKey := append(label, bytes.Repeat([]byte{'c'}, 4096-len(label))...)
			leaf := core.TrieData{Key: childKey, Value: value, Version: core.AutoBalanceEnabled}
			prior := bytes.Clone(item.record)
			next, stageErr := writer.StageDerivedProtectedChildTrie(core.SystemAccountAddress, item.key, prior,
				[][]byte{leaf.Key}, func([]core.TrieData) ([]core.TrieData, error) {
					return []core.TrieData{leaf}, nil
				}, func(root []byte) ([]byte, error) {
					childRoots[string(root)] = bytes.Clone(root)
					return x60S67PositionRecord(frame, token, root, 1, uint64(epoch)), nil
				})
			require.NoError(t, stageErr)
			scanBytes -= uint64(len(item.record))
			scanBytes += uint64(len(next))
			item.record = next
		}
		root, commitErr := writer.Commit()
		require.NoError(t, commitErr)
		headerRaw, encodeErr := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: uint32(epoch), Nonce: uint64(epoch),
			Round: uint64(epoch), LastExecutionResult: &block.ExecutionResultInfo{}})
		require.NoError(t, encodeErr)
		hash := hasher.Compute(string(headerRaw))
		resultRaw, encodeErr := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: hash, HeaderNonce: uint64(epoch), HeaderRound: uint64(epoch), HeaderEpoch: uint32(epoch), RootHash: root,
		}})
		require.NoError(t, encodeErr)
		_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw,
			hasher.Compute(fmt.Sprintf("S67 joined checkpoint class %d", epoch)))
		require.NoError(t, err)
		pairedRawBytes += uint64(len(headerRaw) + len(resultRaw))
		if epoch == 1 {
			require.NoError(t, pins.ReleaseGenesisCheckpoint(0, genesis.HeaderHash, genesisConsumer))
		}
		checkpoints = append(checkpoints, holders.NewRootHashHolder(root,
			core.OptionalUint32{Value: uint32(epoch), HasValue: true}))
	}
	claims, err := source()
	require.NoError(t, err)
	require.Len(t, claims, 50)
	retained := pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, pairedRawBytes)
	heldRoots, err := retained()
	require.NoError(t, err)
	require.Len(t, heldRoots, 50)
	_, err = pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, pairedRawBytes-1)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "one byte below the paired native record debit refuses")
	latest, err := writer.GetTrie(checkpoints[len(checkpoints)-1].GetRootHash())
	require.NoError(t, err)
	openLocator := func(count int, budget uint64) func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
		locate, openErr := drwa.NewNativeSupplyPositionLocator(latest, mar, hasher,
			nativeCore.EnableEpochsHandler(), retained, 4096, 32, count, 50, budget)
		require.NoError(t, openErr)
		return locate
	}
	latestCheckpoint := checkpoints[len(checkpoints)-1]
	require.EqualValues(t, 561_200, scanBytes, "pin the full native inventory debit before testing its byte bound")
	locators, err := openLocator(32, scanBytes)(latestCheckpoint)
	require.NoError(t, err)
	require.Len(t, locators, 32)
	_, boundErr := drwa.NewNativeSupplyPositionLocator(latest, mar, hasher,
		nativeCore.EnableEpochsHandler(), retained, 4096, 32, 0, 50, scanBytes)
	require.Error(t, boundErr)
	_, err = openLocator(31, scanBytes)(latestCheckpoint)
	require.ErrorIs(t, err, boundErr, "one locator below the native inventory refuses")
	locators, err = openLocator(32, scanBytes)(latestCheckpoint)
	require.NoError(t, err, "the same physical root opens with the admitted locator count")
	require.Len(t, locators, 32)
	_, err = openLocator(32, scanBytes-1)(latestCheckpoint)
	require.ErrorIs(t, err, boundErr, "one byte below the complete native scan refuses")
	locators, err = openLocator(32, scanBytes)(latestCheckpoint)
	require.NoError(t, err, "the same physical root opens with the admitted scan bytes")
	require.Len(t, locators, 32)
	_, err = pins.NativeProtectedChildCheckpoints(source, mar, hasher, 0, 32, 49, probeMaxBytes)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "an installed owner cannot be silently rebound to another checkpoint ceiling")
	tooManyHeader, err := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: 51, Nonce: 51, Round: 51,
		LastExecutionResult: &block.ExecutionResultInfo{}})
	require.NoError(t, err)
	tooManyHash := hasher.Compute(string(tooManyHeader))
	tooManyResult, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: tooManyHash, HeaderNonce: 51, HeaderRound: 51, HeaderEpoch: 51,
		RootHash: hasher.Compute("S67 checkpoint 51 root"),
	}})
	require.NoError(t, err)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, tooManyHeader, tooManyResult,
		hasher.Compute("S67 joined checkpoint class 51"))
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the selected state bound must also refuse its paired native writer")
	stillHeld, err := source()
	require.NoError(t, err)
	require.Equal(t, claims, stillHeld, "a refused extra class does not change the durable owner")
	var verifiedRefs int
	for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
		resolver := adapter.(*state.AccountsDB).ProtectedChildResolver()
		require.NotNil(t, resolver)
		for _, checkpoint := range checkpoints {
			refs, resolveErr := resolver(checkpoint)
			require.NoError(t, resolveErr)
			require.Len(t, refs, 32)
			for _, ref := range refs {
				require.NoError(t, ref.Verify())
				verifiedRefs++
			}
		}
	}
	require.Equal(t, 2*50*32, verifiedRefs, "both physical adapters must verify every locator at every retained checkpoint")
	var childBytes uint64
	store := latest.GetStorageManager()
	for _, root := range childRoots {
		raw, readErr := store.Get(root)
		require.NoError(t, readErr)
		require.NotEmpty(t, raw)
		childBytes += uint64(len(raw))
	}
	require.Len(t, childRoots, 1600)
	require.Positive(t, scanBytes)
	require.EqualValues(t, 19_676_800, childBytes, "pin the serialized aggregate measured on the pushed production base")
	require.LessOrEqual(t, childBytes, uint64(probeMaxBytes))
	exactStartup, err := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0,
		4096, 32, 32, 50, childBytes)
	require.NoError(t, err)
	exactCheckpoints, err := exactStartup.OpenCheckpoints(service, latest)
	require.NoError(t, err)
	require.Equal(t, childBytes, exactCheckpoints.MaxBytes,
		"the measured verification ceiling is passed unchanged to the original state owner")
	// PruneTrie traverses all 50 retained checkpoints with one shared node-byte
	// budget. Build a real AccountsDB over the live physical trie so a missing
	// root cannot masquerade as a bound refusal in a newly opened adapter.
	childRoot, err := drwa.NewSupplyPositionRootDecoder(mar, hasher, 4096, 32)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{
		Hasher: hasher, Marshaller: mar, EnableEpochsHandler: nativeCore.EnableEpochsHandler(), StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	probeArgs := state.ArgsAccountsDB{
		Trie: latest, Hasher: hasher, Marshaller: mar, AccountFactory: creator,
		AddressConverter: nativeCore.AddressPubKeyConverter(), SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(),
		StateAccessesCollector: collector, PruningEnabled: true, ProtectedChildRoot: childRoot,
	}
	// Capture the state guard's sentinel through its public constructor so a
	// missing physical node cannot satisfy the one-byte-below assertion.
	invalid := *exactCheckpoints
	invalid.MaxBytes = 0
	probeArgs.StoragePruningManager = &stateMock.StoragePruningManagerStub{}
	probeArgs.ProtectedChildCheckpoints = &invalid
	_, protectedBoundErr := state.NewAccountsDB(probeArgs)
	require.Error(t, protectedBoundErr)
	for _, tc := range []struct {
		name  string
		limit uint64
		allow bool
	}{
		{name: "aggregate-exact", limit: childBytes, allow: true},
		{name: "aggregate-one-byte-below", limit: childBytes - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			boundedStartup, openErr := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0,
				4096, 32, 32, 50, tc.limit)
			require.NoError(t, openErr)
			owned, openErr := boundedStartup.OpenCheckpoints(service, latest)
			require.NoError(t, openErr)
			require.Equal(t, tc.limit, owned.MaxBytes)
			owned.Locate = openLocator(32, tc.limit)
			readCalls := 0
			var readErr, nodeGetErr error
			owned.ReadNode = func(hash []byte, db common.TrieStorageInteractor) ([]common.TrieNodeData, error) {
				readCalls++
				nodes, nodeErr := trie.GetNodeDataFromHash(hash, keyBuilder.NewKeyBuilder(),
					&x60D27RecordingInteractor{TrieStorageInteractor: db, firstGetError: &nodeGetErr}, mar, hasher)
				if nodeErr != nil && readErr == nil {
					readErr = nodeErr
				}
				return nodes, nodeErr
			}
			pruned := false
			probeArgs.StoragePruningManager = &stateMock.StoragePruningManagerStub{PruneTrieCalled: func(_ []byte,
				_ state.TriePruningIdentifier, _ common.StorageManager, handler state.PruningHandler) {
				pruned = true
				keeper, ok := handler.(interface{ KeepProtectedTrieNode(string) bool })
				require.True(t, ok, "the physical prune must carry the complete protected set")
				for _, root := range childRoots {
					require.True(t, keeper.KeepProtectedTrieNode(string(root)))
				}
			}}
			probeArgs.ProtectedChildCheckpoints = owned
			probe, createErr := state.NewAccountsDB(probeArgs)
			require.NoError(t, createErr)
			require.NoError(t, probe.RecreateTrie(latestCheckpoint), "all 50 retained roots must open on the physical trie")
			refs, resolveErr := probe.ProtectedChildResolver()(latestCheckpoint)
			require.NoError(t, resolveErr)
			require.Len(t, refs, 32)
			for _, ref := range refs {
				require.NoError(t, ref.Verify())
			}
			readCalls, readErr, nodeGetErr = 0, nil, nil
			probe.PruneTrie(latestCheckpoint.GetRootHash(), state.OldRoot, state.NewPruningHandler(state.DisableDataRemoval))
			require.Equal(t, 1600, readCalls, "the aggregate path must visit every physical child root")
			require.Equal(t, tc.allow, pruned, "pruning must run exactly at the admitted aggregate byte limit")
			if tc.allow {
				require.NoError(t, readErr)
				require.NoError(t, nodeGetErr)
			} else {
				require.Error(t, readErr)
				require.ErrorIs(t, nodeGetErr, protectedBoundErr, "the refusal must come from the aggregate byte debit")
			}
			t.Logf("retained physical aggregate: checkpoints=50 child_reads=%d byte_limit=%d prune_invoked=%t", readCalls, tc.limit, pruned)
		})
	}
	t.Run("below-checkpoint-count", func(t *testing.T) {
		boundedStartup, boundErr := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0,
			4096, 32, 32, 49, childBytes)
		require.NoError(t, boundErr)
		_, boundErr = boundedStartup.OpenCheckpoints(service, latest)
		require.ErrorIs(t, boundErr, drwa.ErrFinalityImport,
			"a physical owner cannot omit one of the 50 paired native checkpoints")
		valid, validErr := exactStartup.OpenCheckpoints(service, latest)
		require.NoError(t, validErr, "the same physical owner opens all 50 checkpoints at the admitted bound")
		require.Equal(t, 50, valid.MaxCheckpoints)
	})
	t.Logf("S67-SYN-1 R1 joined physical: tokens=16 leaves=100 locators_per_checkpoint=32 checkpoints=50 paired_records=100 paired_raw_bytes=%d scan_bytes_latest=%d unique_child_nodes=%d child_verification_bytes=%d verified_references=%d", pairedRawBytes, scanBytes, len(childRoots), childBytes, verifiedRefs)
}

type x60D27RecordingInteractor struct {
	common.TrieStorageInteractor
	firstGetError *error
}

func (r *x60D27RecordingInteractor) Get(hash []byte) ([]byte, error) {
	raw, err := r.TrieStorageInteractor.Get(hash)
	if err != nil && *r.firstGetError == nil {
		*r.firstGetError = err
	}
	return raw, err
}

func x60S67PositionRecord(frame func(...[]byte) []byte, token, root []byte, quantity byte, version uint64) []byte {
	var amount []byte
	if quantity != 0 {
		amount = []byte{quantity}
	}
	return frame([]byte{0, 0, 0, 1}, token, binary.BigEndian.AppendUint32(nil, uint32(core.NonFungibleV2)),
		[]byte{1}, root, amount, binary.BigEndian.AppendUint64(nil, version))
}

func x60S67SupplyRecord(frame func(...[]byte) []byte, token, root []byte, issued byte) []byte {
	var amount []byte
	if issued != 0 {
		amount = []byte{issued}
	}
	return frame([]byte{0, 0, 0, 1}, token, binary.BigEndian.AppendUint32(nil, uint32(core.NonFungibleV2)),
		core.SystemAccountAddress, make([]byte, 4), amount, amount, root, make([]byte, 8))
}

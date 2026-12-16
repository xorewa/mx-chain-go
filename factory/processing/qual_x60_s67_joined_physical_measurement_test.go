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
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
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
	locators, err := openLocator(32, scanBytes)(latestCheckpoint)
	require.NoError(t, err)
	require.Len(t, locators, 32)
	_, err = openLocator(31, scanBytes)(latestCheckpoint)
	require.Error(t, err, "one locator below the native inventory refuses")
	_, err = openLocator(32, scanBytes-1)(latestCheckpoint)
	require.Error(t, err, "one byte below the complete native scan refuses")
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
	var childBytes uint64
	store := latest.GetStorageManager()
	for _, root := range childRoots {
		raw, readErr := store.Get(root)
		require.NoError(t, readErr)
		require.NotEmpty(t, raw)
		childBytes += uint64(len(raw))
	}
	require.Len(t, childRoots, 1600)
	require.LessOrEqual(t, childBytes, uint64(probeMaxBytes))
	exactStartup, err := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0,
		4096, 32, 32, 50, childBytes)
	require.NoError(t, err)
	exactCheckpoints, err := exactStartup.OpenCheckpoints(service, latest)
	require.NoError(t, err)
	require.Equal(t, childBytes, exactCheckpoints.MaxBytes,
		"the measured verification ceiling is passed unchanged to the original state owner")
	t.Logf("S67-SYN-1 R1 joined physical: tokens=16 leaves=100 locators_per_checkpoint=32 checkpoints=50 paired_records=100 paired_raw_bytes=%d scan_bytes_latest=%d unique_child_nodes=%d child_verification_bytes=%d verified_references=%d", pairedRawBytes, scanBytes, len(childRoots), childBytes, verifiedRefs)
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

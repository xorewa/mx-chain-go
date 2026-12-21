package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	disabledStatistics "github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/process/receipts"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/stretchr/testify/require"
)

// Metadata-only detached construction response from the existing data-owner
// contract, not an actual state observation or qualification.
type qualOriginalStorageDataOwner struct {
	*factoryMock.DataComponentsMock
	root         string
	rows         []storageFactory.OriginalStorageOrigin
	construction *storageFactory.OriginalStorageOrigins
}

func (m *qualOriginalStorageDataOwner) D16OriginalStorageOrigins(root string) ([]storageFactory.OriginalStorageOrigin, bool) {
	if m.construction != nil {
		return m.construction.Snapshot(m.StorageService(), root)
	}
	return m.rows, root == m.root
}

func TestQualD16OrdinaryOriginalOwnershipRepresentation(t *testing.T) {
	root := "/ordinary-detached-original"
	data := &qualOriginalStorageDataOwner{
		DataComponentsMock: &factoryMock.DataComponentsMock{}, root: root,
		rows: []storageFactory.OriginalStorageOrigin{
			{Unit: dataRetriever.ReceiptsUnit, Placement: storageFactory.OriginalPlacementWithin},
			{Unit: dataRetriever.UserAccountsUnit, Placement: storageFactory.OriginalPlacementWithin},
			{Unit: dataRetriever.TrieEpochRootHashUnit, Placement: storageFactory.OriginalPlacementNone},
			{Unit: dataRetriever.DRWAFinalityEvidenceRetentionUnit, Placement: storageFactory.OriginalPlacementUnknown},
		},
	}
	pcf := &processComponentsFactory{data: data, drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root}}
	o := d16qualification.PreGenesis(d16qualification.Binding{}, time.UnixMilli(1720000000000), common.EmptyTrieHash, 0)
	scopes, intents, creation := drwa.D16OriginalAccountInventory(core.MetachainShardId, common.EmptyTrieHash, true)
	o.ClassScopes = scopes
	o.Classes.Intents = *intents
	o.Classes.ImmutableCreation = *creation
	got := pcf.d16OriginalOwnership(core.MetachainShardId, o, true)
	require.True(t, got.NativeStorageRosterObserved)
	require.True(t, got.OriginalStoreObservedEmpty)
	require.True(t, got.AccountRootObservedEmpty)
	require.Len(t, got.Origins, 7)
	require.Len(t, got.Classes, 10)
	origins := make(map[string]d16qualification.OriginalOriginDisposition)
	for _, origin := range got.Origins {
		origins[origin.UnitKind] = origin
	}
	require.Equal(t, "observed_empty_native_account_scope", origins["NativeAccountRoot"].Disposition)
	require.Equal(t, "observed_empty_original_store_scope", origins["ReceiptsUnit"].Disposition)
	require.Equal(t, []string{"pending_work", "replay"}, origins["ReceiptsUnit"].ClassIDs)
	require.Equal(t, "source_explicit_not_applicable", origins["TrieEpochRootHashUnit"].Disposition)
	require.Equal(t, "unknown", origins["TrieEpochRootHashUnit"].ClassRelationship)
	require.Equal(t, "unknown", origins["DRWAFinalityEvidenceRetentionUnit"].Disposition)
	require.Equal(t, "unknown", origins["DRWAReplayHistory"].Disposition)
	require.Equal(t, "unknown", origins["DRWAReplayHistory"].Applicability)
	// Even an explicitly mapped data-factory unit is not evidence of
	// the later dedicated finality installer's ownership.
	for _, placement := range []string{storageFactory.OriginalPlacementWithin, storageFactory.OriginalPlacementNone} {
		data.rows[3].Placement = placement
		observed := pcf.d16OriginalOwnership(core.MetachainShardId, o, true)
		for _, origin := range observed.Origins {
			if origin.UnitKind == dataRetriever.DRWAFinalityEvidenceRetentionUnit.String() {
				require.Equal(t, "nativeDataStorageFactory", origin.Owner)
				require.Equal(t, "unknown", origin.Applicability)
				require.Equal(t, "unknown", origin.Disposition)
			}
		}
	}
	require.Equal(t, "unknown", origins["NativeReceiptAllocation"].Disposition)
	classes := make(map[string]d16qualification.OriginalClassOwnership)
	for _, class := range got.Classes {
		classes[class.ClassID] = class
	}
	require.Equal(t, "existing_native_empty_class_declaration", classes["intents"].Disposition)
	require.Equal(t, "existing_native_empty_class_declaration", classes["immutable_creation_properties"].Disposition)
	require.Equal(t, "unknown", classes["pending_work"].Disposition)
	require.Contains(t, classes["pending_work"].SourceKinds, "ReceiptsUnit")
	require.Contains(t, classes["pending_work"].SourceKinds, "NativeReceiptAllocation")
	require.Contains(t, classes["pending_work"].SourceKinds, "DRWAReplayHistory")
	require.Equal(t, "unknown", classes["replay"].Disposition)
	require.Contains(t, classes["replay"].SourceKinds, "DRWAReplayHistory")
	require.Equal(t, "unknown", classes["parser_references"].Disposition)
	require.Equal(t, "unknown", classes["continuation_entitlements"].Disposition)
	require.Equal(t, "unknown", classes["authority_versions_and_threshold_effectivity"].Disposition)
}

func TestQualD16ReplayArchiveSeparatePendingAndReplayOrigin(t *testing.T) {
	for _, retained := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "DRWA archive"}[retained], func(t *testing.T) {
			path, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
			require.NoError(t, err)
			cfg := testscommon.GetGeneralConfig()
			f, err := storageFactory.NewStorageServiceFactory(storageFactory.StorageServiceFactoryArgs{
				Config: cfg, ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 3),
				PathManager: path, EpochStartNotifier: &storageMock.EpochStartNotifierStub{},
				NodeTypeProvider:   &nodeTypeProviderMock.NodeTypeProviderStub{},
				StorageType:        storageFactory.ProcessStorageService,
				ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, StateStatsHandler: disabledStatistics.NewStateStatistics(),
				CaptureOriginalStorageOwnership: true, RetainDRWAReplayHistory: retained, DRWAReplayHashSize: sha256.Size,
			})
			require.NoError(t, err)
			service, err := f.CreateForShard()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
			data := &qualOriginalStorageDataOwner{
				DataComponentsMock: &factoryMock.DataComponentsMock{Storage: service},
				root:               path.DatabasePath(), construction: f.OriginalStorageOwnership(),
			}
			pcf := &processComponentsFactory{data: data, drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path.DatabasePath()}}
			o := d16qualification.PreGenesis(d16qualification.Binding{}, time.UnixMilli(1720000000000), common.EmptyTrieHash, 0)
			scopes, _, _ := drwa.D16OriginalAccountInventory(0, common.EmptyTrieHash, true)
			o.ClassScopes = scopes
			declared := pcf.d16OriginalOwnership(0, o, true)
			var archive *d16qualification.OriginalOriginDisposition
			for i := range declared.Origins {
				if declared.Origins[i].UnitKind == "DRWAReplayHistory" {
					archive = &declared.Origins[i]
				}
			}
			require.NotNil(t, archive)
			require.Equal(t, []string{"pending_work", "replay"}, archive.ClassIDs)
			if retained {
				require.Equal(t, "observed_owner", archive.Applicability)
				require.Equal(t, "observed_empty_replay_archive_scope", archive.Disposition)
			} else {
				require.Equal(t, "unknown", archive.Applicability)
				require.Equal(t, "unknown", archive.Disposition)
			}
			for _, class := range declared.Classes {
				if class.ClassID == "pending_work" || class.ClassID == "replay" {
					require.Contains(t, class.SourceKinds, "DRWAReplayHistory")
					require.Equal(t, "unknown", class.Disposition)
				}
			}
			if retained {
				require.NoError(t, storageFactory.SaveDRWAReplayRecords(service,
					[]storageFactory.DRWAReplayRecord{{Unit: dataRetriever.MetaBlockUnit, Key: make([]byte, sha256.Size), Data: []byte("staged")}},
					1, make([]byte, sha256.Size)))
				withPending := pcf.d16OriginalOwnership(0, o, true)
				for _, origin := range withPending.Origins {
					if origin.UnitKind == "DRWAReplayHistory" {
						require.Equal(t, "observed_nonempty_replay_archive_scope", origin.Disposition)
						require.Equal(t, "observed_owner", origin.Applicability)
					}
				}
			}
		})
	}
}

// Real native storage construction and receipt repository, with detached
// pre-genesis observations only. Counts from a populated receipts store are
// not exposed by the qualification metadata owner.
func TestQualD16OrdinaryReceiptOwnerPlacementJoin(t *testing.T) {
	at := time.UnixMilli(1720000000000)
	digest := strings.Repeat("a", 64)
	shards := []uint32{core.MetachainShardId, 0, 1, 2}
	names := []string{"validator0", "validator1", "validator2", "validator3"}
	var roles []map[string]string
	var observations, installations []d16qualification.Observation
	var wrongOwnership, wrongReceiptOwnership *d16qualification.OriginalOwnershipDeclaration
	var receiptFactory *processComponentsFactory
	for i, shard := range shards {
		path, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
		require.NoError(t, err)
		cfg := testscommon.GetGeneralConfig()
		cfg.ReceiptsStorage.DB.Type = string(storageunit.LvlDBSerial)
		f, err := storageFactory.NewStorageServiceFactory(storageFactory.StorageServiceFactoryArgs{
			Config: cfg, ShardCoordinator: storageMock.NewShardCoordinatorMock(shard, 3),
			PathManager: path, EpochStartNotifier: &storageMock.EpochStartNotifierStub{},
			NodeTypeProvider:   &nodeTypeProviderMock.NodeTypeProviderStub{},
			StorageType:        storageFactory.ProcessStorageService,
			ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, StateStatsHandler: disabledStatistics.NewStateStatistics(),
			CaptureOriginalStorageOwnership: true,
		})
		require.NoError(t, err)
		var service dataRetriever.StorageService
		if shard == core.MetachainShardId {
			service, err = f.CreateForMeta()
		} else {
			service, err = f.CreateForShard()
		}
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
		data := &qualOriginalStorageDataOwner{
			DataComponentsMock: &factoryMock.DataComponentsMock{Storage: service},
			root:               path.DatabasePath(), construction: f.OriginalStorageOwnership(),
		}
		pcf := &processComponentsFactory{data: data, drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path.DatabasePath()}}
		b := d16qualification.Binding{Role: names[i], StartupRecordSHA256: digest, MainConfigSHA256: digest, ReleaseBinarySHA256: digest}
		o := d16qualification.PreGenesis(b, at.Add(time.Second), common.EmptyTrieHash, 0)
		scopes, intents, creation := drwa.D16OriginalAccountInventory(shard, common.EmptyTrieHash, true)
		o.ClassScopes = scopes
		if intents != nil {
			o.Classes.Intents = *intents
		}
		if creation != nil {
			o.Classes.ImmutableCreation = *creation
		}
		o.OriginalOwnership = pcf.d16OriginalOwnership(shard, o, true)
		require.True(t, o.OriginalOwnership.NativeStorageRosterObserved)
		var receiptOrigin, allocationOrigin d16qualification.OriginalOriginDisposition
		for _, origin := range o.OriginalOwnership.Origins {
			if origin.UnitKind == dataRetriever.ReceiptsUnit.String() {
				receiptOrigin = origin
			}
			if origin.UnitKind == "NativeReceiptAllocation" {
				allocationOrigin = origin
			}
		}
		require.Equal(t, "configured_original_database", receiptOrigin.Applicability)
		require.Equal(t, "observed_empty_original_store_scope", receiptOrigin.Disposition)
		require.ElementsMatch(t, []string{"pending_work", "replay"}, receiptOrigin.ClassIDs)
		require.Equal(t, "unknown", allocationOrigin.Disposition)
		require.ElementsMatch(t, []string{"pending_work", "replay"}, allocationOrigin.ClassIDs)
		roles = append(roles, map[string]string{"id": names[i]})
		observations = append(observations, d16qualification.OriginalStore(b, at, 0), o)
		if i == 2 {
			// Substitute only the receipt unit with a real independently
			// constructed store. The original owner still sees its own root
			// and other stores, but cannot attest this foreign storer.
			d := receiptFactory.data.(*qualOriginalStorageDataOwner)
			foreign, e := service.GetStorer(dataRetriever.ReceiptsUnit)
			require.NoError(t, e)
			original := d.Storage
			substituted := dataRetriever.NewChainStorer()
			for unit, storer := range original.GetAllStorers() {
				substituted.AddStorer(unit, storer)
			}
			substituted.AddStorer(dataRetriever.ReceiptsUnit, foreign)
			d.Storage = substituted
			wrongReceiptOwnership = receiptFactory.d16OriginalOwnership(shards[1], observations[3], true)
			d.Storage = original
			for _, origin := range wrongReceiptOwnership.Origins {
				if origin.UnitKind == dataRetriever.ReceiptsUnit.String() {
					require.Equal(t, "unknown", origin.Disposition)
				}
				if origin.UnitKind == dataRetriever.UserAccountsUnit.String() {
					require.NotEqual(t, "unknown", origin.Disposition)
				}
			}
		}
		// Construct the actual later dedicated retention owner on the
		// exact original storage service after its pre-genesis snapshot.
		// The ordinary receipt fixture's account observations are detached.
		retention, err := openDRWAFinalityEvidenceRetention(service, path.DatabasePath(), qualEvidenceDBConfig(), 32, qualEvidenceLimits(), true)
		require.NoError(t, err)
		evidence := qualificationRetentionInstallation(service, retention, shard, path.DatabasePath())
		require.NotNil(t, evidence)
		installations = append(installations, d16qualification.RetentionInstallation(b, at.Add(2*time.Second),
			dataRetriever.DRWAFinalityEvidenceRetentionUnit.String(), evidence))
		if i != 1 {
			continue
		}
		receiptFactory = pcf
		// The exact constructed storer whose metadata the declaration uses
		// is the receipts repository's actual native writer.
		m := &marshal.GogoProtoMarshalizer{}
		h := blake2b.NewBlake2b()
		repo, err := receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{Marshaller: m, Hasher: h, Store: service})
		require.NoError(t, err)
		mb := &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{h.Compute("ordinary receipt fixture")}}
		body, err := m.Marshal(mb)
		require.NoError(t, err)
		receiptHash, err := core.CalculateHash(m, h, &batch.Batch{Data: [][]byte{h.Compute(string(body))}})
		require.NoError(t, err)
		headerHash := h.Compute("ordinary header fixture")
		header := &block.Header{Epoch: 0, Nonce: 1, ReceiptsHash: receiptHash}
		require.NoError(t, repo.SaveReceiptsForExecResult(holders.NewReceiptsHolder([]*block.MiniBlock{mb}),
			&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: headerHash, HeaderEpoch: 0, HeaderNonce: 1}, ReceiptsHash: receiptHash}))
		storer, err := service.GetStorer(dataRetriever.ReceiptsUnit)
		require.NoError(t, err)
		saved, err := storer.Get(receiptHash)
		require.NoError(t, err)
		expected, err := m.Marshal(&batch.Batch{Data: [][]byte{body}})
		require.NoError(t, err)
		require.Equal(t, expected, saved)
		loaded, err := repo.LoadReceipts(receiptHash, header, headerHash)
		require.NoError(t, err)
		require.Equal(t, []*block.MiniBlock{mb}, loaded.GetMiniblocks())

		// Same live constructed roster, but the original selection points
		// elsewhere. The native owner cannot bind placement for that root.
		pcf.drwaInitialProgrammeStartup.OriginalDatabasePath = t.TempDir()
		wrong := pcf.d16OriginalOwnership(shard, o, true)
		for _, origin := range wrong.Origins {
			if origin.UnitKind == receiptOrigin.UnitKind {
				require.Equal(t, "unknown", origin.Disposition)
			}
		}
		require.NotEqual(t, o.OriginalOwnership, wrong)
		wrongOwnership = wrong
		pcf.drwaInitialProgrammeStartup.OriginalDatabasePath = path.DatabasePath()
	}
	member := map[string]any{"sha256": digest, "bytes": 1}
	raw, err := json.Marshal(map[string]any{
		"schema": "f3-sealed-localnet-manifest-v1", "node": map[string]string{"commit": strings.Repeat("b", 40), "tree": strings.Repeat("c", 40)},
		"native_package_identity": map[string]string{"sha256": digest}, "frozen_operator": map[string]string{"canonical_deploy_commit": strings.Repeat("d", 40)},
		"roles": roles, "members": map[string]any{"node/config/drwa-startup-record.json": member, "node/config/config_validator.toml": member, "node/node": member},
	})
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	report := func(input []d16qualification.Observation) d16qualification.FreshInventoryDisposition {
		got, e := d16qualification.FreshInventoryFromOwners(raw, hex.EncodeToString(sum[:]), digest, input)
		require.NoError(t, e)
		require.False(t, got.AllClassesDeclared)
		// Counts with an incomplete owner roster remain unavailable on the
		// public wire, including when native account scopes are empty.
		encoded, e := json.Marshal(got)
		require.NoError(t, e)
		var wire struct {
			Classes map[string]map[string]any `json:"classes"`
			Parts   map[string]map[string]any `json:"authority_version_parts"`
		}
		require.NoError(t, json.Unmarshal(encoded, &wire))
		for _, row := range []map[string]any{
			wire.Classes["pending_work"], wire.Classes["replay"],
			wire.Classes["authority_versions_and_threshold_effectivity"], wire.Parts["technical_root_effectivity"],
		} {
			require.Equal(t, "unavailable", row["availability"])
			require.Contains(t, row, "count")
			require.Nil(t, row["count"])
			require.Contains(t, row, "present")
			require.Nil(t, row["present"])
			require.NotEmpty(t, row["reason"])
		}
		return got
	}
	got := report(observations)
	require.Nil(t, got.Classes.ACKs.Count)
	require.Equal(t, "complete_fresh_ack_retention_installation_unavailable", got.Classes.ACKs.Reason)
	joined := report(append(append([]d16qualification.Observation(nil), observations...), installations...))
	require.NotNil(t, joined.Classes.ACKs.Count)
	require.Zero(t, *joined.Classes.ACKs.Count)
	require.False(t, *joined.Classes.ACKs.Present)
	require.Nil(t, joined.Classes.PendingWork.Count)
	require.Nil(t, joined.Classes.Replay.Count)
	// Programme authority has complete declared native account scopes, unlike
	// the technical root and receipt allocation owners in this detached fixture.
	programme := got.AuthorityVersionParts.ProgrammeVersions
	require.Equal(t, "observed", programme.Availability)
	require.NotNil(t, programme.Count)
	require.Zero(t, *programme.Count)
	require.NotNil(t, programme.Present)
	require.False(t, *programme.Present)
	require.Empty(t, programme.Reason)
	require.NotNil(t, got.Classes.CEBs.Count)
	require.Zero(t, *got.Classes.CEBs.Count)
	// Allocation has no owned origin declaration in this candidate. Neither
	// the genuine receipt write nor its correct placement supplies that gap.
	require.Nil(t, got.Classes.PendingWork.Count)
	require.Nil(t, got.Classes.Replay.Count)
	other := append([]d16qualification.Observation(nil), observations...)
	require.NotNil(t, wrongReceiptOwnership)
	other[3].OriginalOwnership = wrongReceiptOwnership
	got = report(other)
	require.NotNil(t, got.Classes.CEBs.Count)
	require.Zero(t, *got.Classes.CEBs.Count)
	require.Nil(t, got.Classes.PendingWork.Count)
	require.Nil(t, got.Classes.Replay.Count)
	other[3].OriginalOwnership = wrongOwnership
	got = report(other)
	require.Nil(t, got.Classes.CEBs.Count)
	require.Nil(t, got.Classes.PendingWork.Count)
	require.Nil(t, got.Classes.Replay.Count)
}

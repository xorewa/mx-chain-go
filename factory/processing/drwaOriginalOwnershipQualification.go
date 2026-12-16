package processing

import (
	"encoding/hex"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
)

// originalStorageOwnershipSource is implemented by the existing native data
// owner. It provides construction metadata, not raw storage or new access.
type originalStorageOwnershipSource interface {
	D16OriginalStorageOrigins(string) ([]storageFactory.OriginalStorageOrigin, bool)
}

type durableReplayHistorySource interface {
	HasDRWADurableReplayHistory() bool
	D16OriginalReplayHistoryEmpty() (bool, error)
}

func originalAccountClassIDs(scopes []d16qualification.ClassScopeCount) []string {
	seen := make(map[string]bool)
	for _, scope := range scopes {
		if scope.RootField == "account_root" && scope.Complete && scope.Count.Availability == "observed" &&
			scope.Count.Count != nil && *scope.Count.Count == 0 && scope.Count.Present != nil && !*scope.Count.Present {
			seen[scope.ClassID] = true
		}
	}
	classes := make([]string, 0, len(seen))
	for id := range seen {
		classes = append(classes, id)
	}
	sort.Strings(classes)
	return classes
}

// Source relationships here refer to actual native owners. Other constructed
// unit kinds are retained without guessing their D16 relationship.
func originalUnitClassIDs(unit dataRetriever.UnitType, accountClasses []string) []string {
	switch unit {
	case dataRetriever.UserAccountsUnit:
		return accountClasses
	case dataRetriever.ReceiptsUnit:
		// NativeLifecycleReceiptStorage owns native receipt history here.
		return []string{"pending_work", "replay"}
	case dataRetriever.DRWAFinalityEvidenceRetentionUnit:
		// The existing retained registration ACK evidence owner.
		return []string{"ACKs"}
	default:
		return []string{}
	}
}

func originalClassRelationship(classes []string) string {
	if len(classes) == 0 {
		return "unknown"
	}
	return "source_mapped_scopes"
}

func (pcf *processComponentsFactory) d16OriginalOwnership(shard uint32, o d16qualification.Observation,
	originalEmpty bool) *d16qualification.OriginalOwnershipDeclaration {
	accountClasses := originalAccountClassIDs(o.ClassScopes)
	accountEmpty := o.AccountRoot != nil && o.AccountRoot.Encoding == "hex32" && o.AccountRoot.Hex != nil &&
		*o.AccountRoot.Hex == hex.EncodeToString(common.EmptyTrieHash) && o.AccountJournal != nil &&
		o.AccountJournal.Availability == "observed" && o.AccountJournal.Count != nil && *o.AccountJournal.Count == 0 &&
		o.AccountJournal.Present != nil && !*o.AccountJournal.Present && len(accountClasses) > 0
	declaration := &d16qualification.OriginalOwnershipDeclaration{
		ShardID: shard, OriginalStoreObservedEmpty: originalEmpty,
		AccountRootObservedEmpty: accountEmpty, Origins: []d16qualification.OriginalOriginDisposition{},
	}
	accountDisposition := "unknown"
	if declaration.AccountRootObservedEmpty {
		accountDisposition = "observed_empty_native_account_scope"
	}
	declaration.Origins = append(declaration.Origins, d16qualification.OriginalOriginDisposition{
		UnitKind: "NativeAccountRoot", Owner: "nativeOriginalAccountOwner", Applicability: "observed_owner",
		Disposition: accountDisposition, ClassIDs: accountClasses, ClassRelationship: originalClassRelationship(accountClasses),
	})

	var units []storageFactory.OriginalStorageOrigin
	if !check.IfNil(pcf.data) && pcf.drwaInitialProgrammeStartup != nil {
		root := pcf.drwaInitialProgrammeStartup.OriginalDatabasePath
		if owner, ok := pcf.data.(originalStorageOwnershipSource); ok {
			units, declaration.NativeStorageRosterObserved = owner.D16OriginalStorageOrigins(root)
		} else {
			// The existing store metadata interface still exposes the actual
			// roster. Without the owning construction snapshot, placement
			// is unknown for every member.
			units, declaration.NativeStorageRosterObserved = (*storageFactory.OriginalStorageOrigins)(nil).Snapshot(pcf.data.StorageService(), root)
		}
	}
	retentionConstructed := false
	for _, unit := range units {
		if unit.Unit == dataRetriever.DRWAFinalityEvidenceRetentionUnit {
			retentionConstructed = true
		}
		origin := d16qualification.OriginalOriginDisposition{
			UnitKind: unit.Unit.String(), Owner: "nativeDataStorageFactory", Applicability: "constructed_storage",
			Disposition: "unknown", ClassIDs: originalUnitClassIDs(unit.Unit, accountClasses),
		}
		origin.ClassRelationship = originalClassRelationship(origin.ClassIDs)
		switch unit.Placement {
		case storageFactory.OriginalPlacementWithin:
			origin.Applicability = "configured_original_database"
			if originalEmpty {
				origin.Disposition = "observed_empty_original_store_scope"
			}
		case storageFactory.OriginalPlacementNone:
			origin.Applicability = "not_applicable"
			origin.Disposition = "source_explicit_not_applicable"
		}
		if unit.Unit == dataRetriever.DRWAFinalityEvidenceRetentionUnit {
			// A pre-existing unit in this earlier factory's roster is
			// not the successful later finality installation.
			origin.Applicability, origin.Disposition = "unknown", "unknown"
		}
		declaration.Origins = append(declaration.Origins, origin)
	}

	// The existing finality-retention installer has a separate native store
	// owner. It may not yet be constructed at the original account phase;
	// lack of a live unit here is not non-applicability or observed empty.
	if !retentionConstructed {
		declaration.Origins = append(declaration.Origins, d16qualification.OriginalOriginDisposition{
			UnitKind: dataRetriever.DRWAFinalityEvidenceRetentionUnit.String(), Owner: "nativeFinalityEvidenceRetention",
			Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{"ACKs"},
			ClassRelationship: "source_mapped_scopes",
		})
	}

	// The actual registration ingress owns this optional allocation selection.
	// A missing selection or configured interface with no origin contract
	// cannot establish either non-applicability or emptiness.
	allocationApplicability := "unknown"
	if input := pcf.nativeReceiptJournalInputs(); input != nil && !check.IfNil(input.allocation) {
		allocationApplicability = "configured_owner"
	}
	declaration.Origins = append(declaration.Origins, d16qualification.OriginalOriginDisposition{
		UnitKind: "NativeReceiptAllocation", Owner: "nativeReceiptJournalInputs", Applicability: allocationApplicability,
		Disposition: "unknown", ClassIDs: []string{"pending_work", "replay"}, ClassRelationship: "source_mapped_scopes",
	})
	// This archive is a separate LevelDB owner beside native storage. The
	// original database emptiness observation cannot attest its live, staged,
	// or committed keys, even when the archive is installed on this service.
	archiveApplicability := "unknown"
	archiveDisposition := "unknown"
	if !check.IfNil(pcf.data) {
		service := pcf.data.StorageService()
		if !check.IfNil(service) {
			if archive, ok := service.(durableReplayHistorySource); ok && archive.HasDRWADurableReplayHistory() {
				archiveApplicability = "configured_owner"
				if empty, err := archive.D16OriginalReplayHistoryEmpty(); err == nil {
					archiveApplicability = "observed_owner"
					archiveDisposition = "observed_nonempty_replay_archive_scope"
					if empty {
						archiveDisposition = "observed_empty_replay_archive_scope"
					}
				}
			}
		}
	}
	declaration.Origins = append(declaration.Origins, d16qualification.OriginalOriginDisposition{
		UnitKind: "DRWAReplayHistory", Owner: "nativeDRWAReplayHistory", Applicability: archiveApplicability,
		Disposition: archiveDisposition, ClassIDs: []string{"pending_work", "replay"}, ClassRelationship: "source_mapped_scopes",
	})
	declaration.Classes = d16qualification.OriginalOwnershipClasses(o.Classes, declaration.Origins)
	return declaration
}

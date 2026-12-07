package d16qualification

// OriginalOriginDisposition is source applicability and pre-generation
// ownership evidence, not a logical class record count. UnitKind is a native
// storage kind or owning contract label, never a state/record/path identifier.
type OriginalOriginDisposition struct {
	UnitKind          string   `json:"unit_kind"`
	Owner             string   `json:"native_owner"`
	Applicability     string   `json:"applicability"`
	Disposition       string   `json:"disposition"`
	ClassIDs          []string `json:"class_ids"`
	ClassRelationship string   `json:"class_relationship_disposition"`
}

// OriginalClassOwnership binds source relationships without treating the
// observed original origin roster as a complete logical inventory.
type OriginalClassOwnership struct {
	ClassID     string   `json:"class_id"`
	SourceKinds []string `json:"source_kinds"`
	Disposition string   `json:"disposition"`
	Reason      string   `json:"reason,omitempty"`
}

// OriginalOwnershipDeclaration joins the existing original-store and root
// observations to the actual native store-construction roster. A complete
// roster of constructed native units is not a complete roster of all
// authoritative persisted origins; unresolved class owners stay unknown.
type OriginalOwnershipDeclaration struct {
	ShardID                     uint32                      `json:"shard_id"`
	OriginalStoreObservedEmpty  bool                        `json:"original_store_observed_empty"`
	AccountRootObservedEmpty    bool                        `json:"account_root_observed_empty"`
	NativeStorageRosterObserved bool                        `json:"native_storage_roster_observed"`
	Origins                     []OriginalOriginDisposition `json:"origins"`
	Classes                     []OriginalClassOwnership    `json:"classes"`
}

// OriginalOwnershipClasses derives the exact ten relationships from the
// existing native class observation, without deriving a new class count.
func OriginalOwnershipClasses(classes Classes, origins []OriginalOriginDisposition) []OriginalClassOwnership {
	fields := []struct {
		id    string
		count Count
	}{
		{"intents", classes.Intents}, {"CEBs", classes.CEBs}, {"authority_versions_and_threshold_effectivity", classes.AuthorityVersions},
		{"immutable_creation_properties", classes.ImmutableCreation}, {"pending_work", classes.PendingWork}, {"restrictions", classes.Restrictions},
		{"ACKs", classes.ACKs}, {"replay", classes.Replay}, {"parser_references", classes.ParserReferences}, {"continuation_entitlements", classes.ContinuationEntitlements},
	}
	out := make([]OriginalClassOwnership, 0, len(fields))
	for _, field := range fields {
		row := OriginalClassOwnership{ClassID: field.id, SourceKinds: []string{}, Disposition: "unknown", Reason: field.count.Reason}
		for _, origin := range origins {
			for _, classID := range origin.ClassIDs {
				if classID == field.id {
					row.SourceKinds = append(row.SourceKinds, origin.UnitKind)
					break
				}
			}
		}
		// Only retain an already-issued complete local canonical declaration.
		// No new class total or cross-role completeness inference is made.
		if isObservedZero(&field.count) {
			row.Disposition = "existing_native_empty_class_declaration"
			row.Reason = ""
		}
		out = append(out, row)
	}
	return out
}

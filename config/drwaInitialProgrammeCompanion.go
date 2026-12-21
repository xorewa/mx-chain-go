package config

// DRWANativeHistoryLimits is a separately selected local certificate-window
// budget. Its zero value carries no history capacity selection.
type DRWANativeHistoryLimits struct {
	Bytes, Entries int
	// AckBytes and AckEntries bound the registration ACK holds kept in the
	// same native history, a partition separate from Bytes/Entries (EXT-6).
	// Zero selects no ACK bound: the holds then keep the retention journal's
	// existing frame bound.
	AckBytes, AckEntries int
}

// DRWAInitialProgrammeCompanion carries DRWA-only startup selections beside
// the immutable initial-programme input. All fields are values so copying a
// Configs or factory argument preserves the selected state identically.
type DRWAInitialProgrammeCompanion struct {
	NativeHistory DRWANativeHistoryLimits
	// A zero pin withholds persisted shard-registry reuse.
	PersistedProvenancePin [32]byte
	// The original executing role is authenticated independently of the
	// mutable identity store. It can differ from the current shard after a
	// validator shuffle. The bool distinguishes shard zero from an unset role.
	OriginalExecutingRole uint32
	OriginalRoleBound     bool
}

package config

// ContextFlagsConfig will keep the values for the cli.Context flags
type ContextFlagsConfig struct {
	// DRWAStartupProfileParams is process-local DATA decoded from the sealed
	// startup profile, not a CLI flag or a genesis field. It travels with the
	// effective startup context and is never serialized or inferred.
	DRWAStartupProfileParams     *DRWAProfileParams `json:"-" toml:"-"`
	WorkingDir                   string
	DbDir                        string
	LogsDir                      string
	EnableGops                   bool
	SaveLogFile                  bool
	EnableLogCorrelation         bool
	EnableLogName                bool
	LogLevel                     string
	DisableAnsiColor             bool
	CleanupStorage               bool
	UseHealthService             bool
	SessionInfoFileOutput        string
	BootstrapRoundIndex          uint64
	RestApiInterface             string
	EnablePprof                  bool
	UseLogView                   bool
	ValidatorKeyIndex            int
	EnableRestAPIServerDebugMode bool
	BaseVersion                  string
	Version                      string
	ForceStartFromNetwork        bool
	DisableConsensusWatchdog     bool
	SerializeSnapshots           bool
	OperationMode                string
	RepopulateTokensSupplies     bool
	P2PPrometheusMetricsEnabled  bool
	PrintPrettifiedHeader        bool
}

// ImportDbConfig will hold the import-db parameters
type ImportDbConfig struct {
	IsImportDBMode                bool
	ImportDBTargetShardID         uint32
	ImportDBWorkingDir            string
	ImportDbNoSigCheckFlag        bool
	ImportDbSaveTrieEpochRootHash bool
}

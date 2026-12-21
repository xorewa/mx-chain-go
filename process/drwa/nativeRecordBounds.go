package drwa

// R-6, per-type native record bounds (ERROR_CLASS_RULES r3 §6; entry 336
// prerequisite (1): "uniform, gas-priced per-type bounds fitting a round at
// the per-block maximum"), SYNTHETIC measured bound under entry 254 R2.
//
// A native consensus header (shard HeaderV3 or MetaBlockV3) has no upstream
// size limit of its own: the counts that shape it are bounded
// (process/constants.go MaxMetaHeadersAllowedInOneShardBlock = 50,
// MaxShardHeadersAllowedInOneMetaBlock = 60; config.toml
// BlockSizeThrottleConfig MaxSizeInBytes and MaxExecResSizeInBytes,
// ExecutionResultInclusionEstimator MaxResultsPerBlock), and the only hard cap
// on its encoded size is the p2p message limit every header travels under:
// mx-chain-communication-go p2p/libp2p/netMessenger.go pubSubMaxMessageSize
// = 1 << 21. A walk that bounded a committed header below that cap could
// refuse a header every node accepted (run d's 11,783-byte metablock against
// the 8 KiB AggregateBytes frame). The bound is identical on every node by
// construction. It bounds native records only: the 8 KiB frame of
// transaction-supplied data (AggregateBytes) is unchanged, and the
// cross-shard recipient route stays closed (entry 336).
const NativeHeaderMaxBytes = 1 << 21

// NativeRecordStepBytes is the read allowance of one walk step: one native
// record of at most NativeHeaderMaxBytes and its hash (per-step metering).
func NativeRecordStepBytes(hashSize int) int { return NativeHeaderMaxBytes + hashSize }

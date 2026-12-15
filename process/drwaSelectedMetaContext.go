package process

import "github.com/multiversx/mx-chain-core-go/data"

// DRWASelectedMetaContextHandler is an optional original shard-processor
// observation. It records the native cross-notarized metachain coordinate
// already used by validation; it does not select a new finality rule.
type DRWASelectedMetaContextHandler interface {
	SelectedMetaContextActive(data.ShardHeaderHandler) bool
	CaptureValidatedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error
	PrepareSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64, []byte, uint64) error
	CompleteSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error
}

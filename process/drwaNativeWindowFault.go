package process

import "fmt"

// DRWANativeWindowFault identifies the native save whose certificate-window
// capture was refused: the operation, the node's own shard and the header
// being processed. It wraps the capture error unchanged.
type DRWANativeWindowFault struct {
	Operation   string
	SelfShard   uint32
	HeaderShard uint32
	Epoch       uint32
	Round       uint64
	Nonce       uint64
	Err         error
}

// Error returns the operation, its coordinates and the capture error
func (f *DRWANativeWindowFault) Error() string {
	return fmt.Sprintf("%s (self shard %d, header shard %d, epoch %d, round %d, nonce %d): %v",
		f.Operation, f.SelfShard, f.HeaderShard, f.Epoch, f.Round, f.Nonce, f.Err)
}

// Unwrap returns the capture error
func (f *DRWANativeWindowFault) Unwrap() error {
	return f.Err
}

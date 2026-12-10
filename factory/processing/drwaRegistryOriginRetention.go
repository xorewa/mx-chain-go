package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
)

// BindRegistryOriginRetention is called only when the shard's native
// registry class is constructed. It supplies a bounded registry-only read,
// not a general history interface or a source of finality.
func (e *drwaFinalityEvidence) BindRegistryOriginRetention(read func([]byte) (map[string]struct{}, error)) error {
	if e.retention == nil || e.windowValidity == 0 {
		return nil
	}
	if e.history == nil || e.history.registrationSettledHead == nil || read == nil || e.registryOrigins != nil {
		return vm.ErrDRWAExecution
	}
	e.registryOrigins = read
	return nil
}

// The settled native header already commits the last notarized execution
// result. Verify the native settled selector before and after the detached
// root read. Never select a mutable live account root, pool result, or
// provisional execution result.
func (e *drwaFinalityEvidence) registryWindowSnapshot(header data.HeaderHandler, hash []byte) (uint64, map[string]struct{}, error) {
	h := e.history
	if h == nil || h.registrationSettledHead == nil || header.GetShardID() != h.shard {
		return 0, nil, vm.ErrDRWAExecution
	}
	nonce, selected := h.registrationSettledHead()
	if nonce != header.GetNonce() || !bytes.Equal(selected, hash) {
		return 0, nil, vm.ErrDRWAExecution
	}
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil || check.IfNil(result) || result.GetHeaderNonce() >= nonce ||
		len(result.GetRootHash()) != e.hasher.Size() || len(result.GetHeaderHash()) != e.hasher.Size() {
		return 0, nil, vm.ErrDRWAExecution
	}
	origins, err := e.registryOrigins(bytes.Clone(result.GetRootHash()))
	if err != nil || origins == nil {
		return 0, nil, vm.ErrDRWAExecution
	}
	afterNonce, afterHash := h.registrationSettledHead()
	if afterNonce != nonce || !bytes.Equal(afterHash, hash) {
		return 0, nil, vm.ErrDRWAExecution
	}
	return result.GetHeaderNonce(), origins, nil
}

func (e *drwaFinalityEvidence) registryConsumer(hash []byte) []byte {
	return e.hasher.Compute("DRWA/native-registry-origin/1:" + string(hash))
}

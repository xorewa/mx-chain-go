package drwa

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrRetainedMetaOutsideWindow is a deterministic refusal, not a local data
// availability fault. A window does not confer finality or permission to act.
var ErrRetainedMetaOutsideWindow = errors.New("metachain reference outside retained ancestry window")

// ErrRetainedMetaNotAncestor is a deterministic refusal after an authenticated
// walk reaches the requested nonce but not the requested reference.
var ErrRetainedMetaNotAncestor = errors.New("metachain reference not an ancestor")

// RetainedMetaHeaderReader reads exact native metachain writer bytes from the
// durable retention store only. It must not fall back to a pool or an index.
type RetainedMetaHeaderReader interface {
	RetainedMetaHeader(hash []byte) ([]byte, error)
	IsInterfaceNil() bool
}

// VerifyRetainedMetaAncestry is a non-admitting relation component. The caller
// must independently authenticate M's identity and nonce, B's native execution
// context and the approved window. It checks at most window predecessor headers
// by their exact committed hashes, including M on a successful walk. An absent
// or invalid required native record is a fatal execution fault, not evidence
// that a client supplied an invalid witness. It performs no state writes and
// does not establish origin finality, current authority, or promotion eligibility.
func VerifyRetainedMetaAncestry(source RetainedMetaHeaderReader, marshaller marshal.Marshalizer, hasher hashing.Hasher,
	b *block.MetaBlockV3, committedB, metaHash []byte, metaNonce, window uint64) error {
	if check.IfNil(source) || check.IfNil(marshaller) || check.IfNil(hasher) || b == nil ||
		hasher.Size() <= 0 || len(committedB) != hasher.Size() || window == 0 {
		return vm.DRWAConfigFault("VerifyRetainedMetaAncestry")
	}
	rawB, err := marshaller.Marshal(b)
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(hasher.Compute(string(rawB)), committedB) {
		return vm.DRWAConfigFault("VerifyRetainedMetaAncestry")
	}
	if len(metaHash) != hasher.Size() || metaNonce >= b.Nonce || b.Nonce-metaNonce > window {
		return ErrRetainedMetaOutsideWindow
	}
	anchor := b.GetPrevHash()
	for nonce := b.Nonce - 1; ; nonce-- {
		if len(anchor) != hasher.Size() {
			return vm.DRWALocalRecordFault("VerifyRetainedMetaAncestry")
		}
		raw, readErr := source.RetainedMetaHeader(bytes.Clone(anchor))
		if readErr != nil {
			return vm.DRWALocalRecordFault("VerifyRetainedMetaAncestry", fmt.Errorf("retained metachain header unavailable: %w", readErr))
		}
		current := &block.MetaBlockV3{}
		if len(raw) == 0 || !bytes.Equal(hasher.Compute(string(raw)), anchor) {
			return vm.DRWALocalRecordFault("VerifyRetainedMetaAncestry")
		}
		if err = marshaller.Unmarshal(current, raw); err != nil {
			return vm.DRWAKeepClass(err, err)
		}
		if current.Nonce != nonce {
			return vm.DRWALocalRecordFault("VerifyRetainedMetaAncestry")
		}
		if nonce == metaNonce {
			if !bytes.Equal(anchor, metaHash) {
				return ErrRetainedMetaNotAncestor
			}
			return nil
		}
		anchor = current.GetPrevHash()
	}
}

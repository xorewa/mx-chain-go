package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
)

// NativeSelectedMetaPredecessorSource supplies only the selected shard
// parent's canonical cross-notarized metachain coordinate. It cannot by
// itself admit INITIAL or assert executable metachain continuity.
type NativeSelectedMetaPredecessorSource interface {
	NativeSelectedMetaPredecessor(NativeInitialPlaneBinding) ([]byte, error)
	IsInterfaceNil() bool
}

// The source is the original factory's local retention owner. The block
// processor passes only identities it already validated or computed.
type selectedMetaContextSource interface {
	process.DRWASelectedMetaContextHandler
}

type selectedMetaValidatedContext struct {
	pre   []byte
	nonce uint64
}

func (f *FinalityImport) SelectedMetaContextCaptureEnabled(header data.ShardHeaderHandler) bool {
	if f == nil || header == nil || header.GetShardID() != f.args.SelfShardID ||
		header.GetShardID() == core.MetachainShardId || !header.IsHeaderV3() ||
		f.args.Activation == nil || f.args.Activation(header.GetEpoch(), header.GetRound()) != nil {
		return false
	}
	source, ok := f.args.Source.(selectedMetaContextSource)
	return ok && source.SelectedMetaContextActive(header)
}

func (f *FinalityImport) selectedMetaSource(header data.ShardHeaderHandler) selectedMetaContextSource {
	if !f.selectedMetaRequired(header) {
		return nil
	}
	source, _ := f.args.Source.(selectedMetaContextSource)
	if source == nil || !source.SelectedMetaContextActive(header) {
		return nil
	}
	return source
}

func (f *FinalityImport) selectedMetaRequired(header data.ShardHeaderHandler) bool {
	if f == nil || header == nil || header.GetShardID() != f.args.SelfShardID ||
		header.GetShardID() == core.MetachainShardId || !header.IsHeaderV3() ||
		f.args.Activation == nil || f.args.Activation(header.GetEpoch(), header.GetRound()) != nil ||
		f.args.Marshaller == nil || f.args.Hasher == nil {
		return false
	}
	hash, err := core.CalculateHash(f.args.Marshaller, f.args.Hasher, header)
	if err != nil {
		return false
	}
	f.mut.Lock()
	committing := bytes.Equal(hash, f.selectedMetaCommitHash)
	f.mut.Unlock()
	return committing || f.selectedMetaEffectNeeded(hash)
}

func (f *FinalityImport) selectedMetaEffectNeeded(hash []byte) bool {
	f.mut.Lock()
	needed := f.selectedMetaNeeded && bytes.Equal(hash, f.executing)
	application := f.registrationApplication
	f.mut.Unlock()
	if needed || application == nil {
		return needed
	}
	application.mu.Lock()
	defer application.mu.Unlock()
	return len(application.items) != 0 && bytes.Equal(application.executing, hash)
}

func (f *FinalityImport) SelectedMetaContextActive(header data.ShardHeaderHandler) bool {
	return f.selectedMetaSource(header) != nil
}

// CaptureValidatedMetaContext is called only after the original native
// proposal/incoming meta-header validation succeeds.
func (f *FinalityImport) CaptureValidatedMetaContext(header data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64) error {
	if !f.SelectedMetaContextCaptureEnabled(header) {
		return nil
	}
	if f.args.Hasher == nil || len(blockHash) != f.args.Hasher.Size() || len(preHash) != f.args.Hasher.Size() {
		return ErrFinalityImport
	}
	needed := f.selectedMetaEffectNeeded(blockHash)
	f.mut.Lock()
	if f.selectedMetaValidated == nil {
		f.selectedMetaValidated = make(map[string]selectedMetaValidatedContext)
	}
	old, present := f.selectedMetaValidated[string(blockHash)]
	if present && (!bytes.Equal(old.pre, preHash) || old.nonce != preNonce) {
		if needed {
			f.mut.Unlock()
			return ErrFinalityImport
		}
		delete(f.selectedMetaValidated, string(blockHash))
		present = false
	}
	if !present {
		leaseBytes := len(blockHash) + len(preHash) + 8 // two identities and the nonce
		if leaseBytes > f.args.RecipientEvidenceBytes {
			f.mut.Unlock()
			if needed {
				return ErrFinalityImport
			}
			return nil
		}
		if len(f.selectedMetaValidated) >= f.args.RecipientEvidenceBytes/leaseBytes {
			clear(f.selectedMetaValidated)
		}
		f.selectedMetaValidated[string(blockHash)] = selectedMetaValidatedContext{pre: bytes.Clone(preHash), nonce: preNonce}
	}
	f.mut.Unlock()
	if !needed {
		return nil
	}
	source := f.selectedMetaSource(header)
	if source == nil {
		return ErrFinalityImport
	}
	return source.CaptureValidatedMetaContext(header, blockHash, preHash, preNonce)
}

// PrepareSelectedMetaContext writes before V3 account commit; failure is fatal
// for an installed active source.
func (f *FinalityImport) PrepareSelectedMetaContext(header data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64,
	postHash []byte, postNonce uint64) error {
	source := f.selectedMetaSource(header)
	if source == nil {
		return nil
	}
	f.mut.Lock()
	validated, present := f.selectedMetaValidated[string(blockHash)]
	f.mut.Unlock()
	if !present || !bytes.Equal(validated.pre, preHash) || validated.nonce != preNonce {
		return ErrFinalityImport
	}
	// A protected effect may be discovered after header validation. Install
	// the underlying durable lease only from the already captured validation
	// coordinate; never recreate a missing lease from the commit-time tracker.
	if err := source.CaptureValidatedMetaContext(header, blockHash, validated.pre, validated.nonce); err != nil {
		return err
	}
	if err := source.PrepareSelectedMetaContext(header, blockHash, preHash, preNonce, postHash, postNonce); err != nil {
		return err
	}
	f.mut.Lock()
	f.selectedMetaCommitHash = bytes.Clone(blockHash)
	f.mut.Unlock()
	return nil
}

// CompleteSelectedMetaContext compares the original commit's actual
// post-processing coordinate with its durable prepared record.
func (f *FinalityImport) CompleteSelectedMetaContext(header data.ShardHeaderHandler, blockHash, postHash []byte, postNonce uint64) error {
	source := f.selectedMetaSource(header)
	if source == nil {
		return nil
	}
	if err := source.CompleteSelectedMetaContext(header, blockHash, postHash, postNonce); err != nil {
		return err
	}
	f.mut.Lock()
	f.selectedMetaCommitHash = nil
	delete(f.selectedMetaValidated, string(blockHash))
	f.mut.Unlock()
	return nil
}

var _ process.DRWASelectedMetaContextHandler = (*FinalityImport)(nil)

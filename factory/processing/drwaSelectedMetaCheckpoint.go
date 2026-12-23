package processing

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// The forward extending checkpoint of the selected-meta replay (R-2, r1 §2.2,
// option (a)). A completed replay at target T is a function of the selected
// shard chain up to T only, so it is kept as this node's own trusted record C
// (the cursor after shard nonce N = T). A later target that has N's hash on
// its selected chain (the nonce-index membership check) continues forward from
// N instead of from genesis. Two records are kept: the latest completion and
// the latest completion at or below the final nonce, so a replacement block
// or a short rollback above the final header still extends from the final
// one. A record failing its own digest is a local record fault.
const (
	selectedMetaCheckpointLatestKey = "DRWA/selected-meta-checkpoint/1/latest"
	selectedMetaCheckpointFinalKey  = "DRWA/selected-meta-checkpoint/1/final"
)

// selectedMetaCheckpointState is this node's forward checkpoints, guarded by
// selectedMetaReplayMu and read from the retention store once per process.
type selectedMetaCheckpointState struct {
	loaded        bool
	latest, final *selectedMetaReplayCursor
}

func (e *drwaFinalityEvidence) selectedMetaCheckpointDigest(c *selectedMetaReplayCursor) ([]byte, error) {
	copy := *c
	copy.Digest, copy.metaHeader, copy.saved = nil, nil, nil
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.retention.maxBytes {
		// This node's own checkpoint does not encode within its record cap.
		return nil, vm.DRWALocalRecordFault("selected-meta checkpoint digest", drwa.ErrFinalityImport, err)
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) readSelectedMetaCheckpoint(key string) (*selectedMetaReplayCursor, error) {
	e.retention.mut.Lock()
	raw, err := e.retention.store.Get([]byte(key))
	e.retention.mut.Unlock()
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(vm.DRWALocalRecordFault("selected-meta checkpoint read"), err)
	}
	var c selectedMetaReplayCursor
	size := e.hasher.Size()
	if len(raw) == 0 || len(raw) > e.retention.maxBytes {
		return nil, vm.DRWALocalRecordFault("selected-meta checkpoint record")
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, vm.DRWALocalRecordFault("selected-meta checkpoint record", err)
	}
	if c.Version != 1 ||
		len(c.Digest) != size || len(c.ShardHash) != size || len(c.MetaHash) != size ||
		len(c.CompletionDigest) != size || c.Completed == nil {
		return nil, vm.DRWALocalRecordFault("selected-meta checkpoint record")
	}
	digest, err := e.selectedMetaCheckpointDigest(&c)
	if err != nil || !bytes.Equal(digest, c.Digest) {
		return nil, vm.DRWALocalRecordFault("selected-meta checkpoint digest")
	}
	return &c, nil
}

func (e *drwaFinalityEvidence) writeSelectedMetaCheckpoint(key string, c *selectedMetaReplayCursor) error {
	digest, err := e.selectedMetaCheckpointDigest(c)
	if err != nil {
		// A completion state larger than one retained record stays in memory
		// only; after a restart the replay then starts from genesis.
		return nil
	}
	c.Digest = digest
	copy := *c
	copy.metaHeader, copy.saved = nil, nil
	raw, err := json.Marshal(&copy)
	if err != nil {
		return vm.DRWALocalRecordFault("selected-meta checkpoint encode", drwa.ErrFinalityImport, err)
	}
	e.retention.mut.Lock()
	err = e.retention.store.Put([]byte(key), raw)
	e.retention.mut.Unlock()
	if err != nil {
		return errors.Join(vm.DRWALocalRecordFault("selected-meta checkpoint write"), err)
	}
	return nil
}

// loadSelectedMetaCheckpoints reads this node's checkpoints once per process.
func (e *drwaFinalityEvidence) loadSelectedMetaCheckpoints() error {
	if e.selectedMetaCheckpoints.loaded || e.retention == nil || e.retention.store == nil {
		return nil
	}
	latest, err := e.readSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey)
	if err != nil {
		return err
	}
	final, err := e.readSelectedMetaCheckpoint(selectedMetaCheckpointFinalKey)
	if err != nil {
		return err
	}
	e.selectedMetaCheckpoints.latest, e.selectedMetaCheckpoints.final = latest, final
	e.selectedMetaCheckpoints.loaded = true
	return nil
}

func (e *drwaFinalityEvidence) hasSelectedMetaCheckpoint() bool {
	e.selectedMetaReplayMu.Lock()
	defer e.selectedMetaReplayMu.Unlock()
	if e.loadSelectedMetaCheckpoints() != nil {
		return true // the resume path reports the local record fault
	}
	return e.selectedMetaCheckpoints.latest != nil || e.selectedMetaCheckpoints.final != nil
}

// selectedMetaExtensionStart returns a cursor continuing from this node's
// checkpoint when its shard block is on the selected chain of the new target,
// or nil (the replay then starts from the accepted genesis).
func (e *drwaFinalityEvidence) selectedMetaExtensionStart(binding drwa.NativeInitialPlaneBinding,
	parent data.HeaderHandler, genesisMeta data.MetaHeaderHandler, identityGenesis []byte) (*selectedMetaReplayCursor, error) {
	if err := e.loadSelectedMetaCheckpoints(); err != nil {
		return nil, err
	}
	h := e.history
	for _, c := range []*selectedMetaReplayCursor{e.selectedMetaCheckpoints.latest, e.selectedMetaCheckpoints.final} {
		if c == nil || c.Shard != binding.Shard || !bytes.Equal(c.Genesis, binding.GenesisHash) ||
			!bytes.Equal(c.Domain, binding.Domain) || c.ShardNonce > parent.GetNonce() || c.ShardNonce <= h.genesisNonce {
			continue
		}
		indexed, err := e.storage.Get(dataRetriever.GetHdrNonceHashDataUnit(h.shard), h.nonce.ToByteSlice(c.ShardNonce))
		if err != nil || !bytes.Equal(indexed, c.ShardHash) {
			continue // not on the selected chain of this target (fallback)
		}
		var meta data.MetaHeaderHandler = genesisMeta
		if !bytes.Equal(c.MetaHash, identityGenesis) {
			raw, readErr := e.RetainedMetaHeader(c.MetaHash)
			if readErr != nil || len(raw) == 0 || !bytes.Equal(e.hasher.Compute(string(raw)), c.MetaHash) {
				continue
			}
			decoded, decodeErr := process.UnmarshalMetaHeader(e.marshaller, raw)
			if decodeErr != nil || check.IfNil(decoded) || decoded.GetShardID() != core.MetachainShardId ||
				decoded.GetNonce() != c.MetaNonce {
				continue
			}
			meta = decoded
		}
		next := cloneSelectedMetaReplayCursor(c)
		next.Version = 1
		next.Target, next.Root, next.Executing = bytes.Clone(binding.Predecessor), bytes.Clone(binding.Root), bytes.Clone(binding.Executing)
		next.Digest, next.saved, next.metaHeader = nil, nil, meta
		return next, nil
	}
	return nil, nil
}

// keepSelectedMetaCheckpoint records a completed replay as the latest
// checkpoint and promotes the previous latest to the final checkpoint once it
// is at or below the final nonce.
func (e *drwaFinalityEvidence) keepSelectedMetaCheckpoint(cursor *selectedMetaReplayCursor) error {
	if e.retention == nil || e.retention.store == nil {
		return nil
	}
	if err := e.loadSelectedMetaCheckpoints(); err != nil {
		return err
	}
	finalNonce, _, _ := e.history.chain.GetFinalBlockInfo()
	// The in-memory completion map is complete in both cursor versions; the
	// checkpoint record always carries it (version 1).
	latest := cloneSelectedMetaReplayCursor(cursor)
	latest.Version, latest.saved, latest.metaHeader = 1, nil, nil
	candidates := []*selectedMetaReplayCursor{latest, e.selectedMetaCheckpoints.latest}
	for _, c := range candidates {
		if c != nil && c.ShardNonce <= finalNonce &&
			(e.selectedMetaCheckpoints.final == nil || c.ShardNonce > e.selectedMetaCheckpoints.final.ShardNonce) {
			final := cloneSelectedMetaReplayCursor(c)
			final.saved, final.metaHeader = nil, nil
			if err := e.writeSelectedMetaCheckpoint(selectedMetaCheckpointFinalKey, final); err != nil {
				return err
			}
			e.selectedMetaCheckpoints.final = final
			break
		}
	}
	if err := e.writeSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey, latest); err != nil {
		return err
	}
	e.selectedMetaCheckpoints.latest = latest
	return nil
}

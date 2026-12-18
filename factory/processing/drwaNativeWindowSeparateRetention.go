package processing

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

func (e *drwaFinalityEvidence) advanceSeparateNativeWindow(header data.HeaderHandler, hash []byte, frontier uint64) error {
	var held map[string]bool
	if e.registryOrigins != nil {
		var err error
		held, err = e.reconcileSeparateWindowRegistry(header, hash, frontier)
		if err != nil {
			return nativeWindowStep("reconcile registry", fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err))
		}
	}
	err := e.windowStore.prune(frontier, e.windowValidity, func(id []byte, _ nativeWindowOrigin) (bool, error) {
		return held[string(id)], nil
	})
	if err != nil {
		return nativeWindowStoreStep("prune history", fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err))
	}
	if err = e.releaseSettledRegistryOrigins(header, hash); err != nil {
		return nativeWindowStep("release registry origins", fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err))
	}
	e.windowFrontier = frontier
	return nil
}

// Preserve the native registry owner's disposition independently of the
// certificate clock. A confirmed origin is durably transferred before the
// window reference can be released. Retrying after either write is safe.
func (e *drwaFinalityEvidence) reconcileSeparateWindowRegistry(header data.HeaderHandler, hash []byte, frontier uint64) (map[string]bool, error) {
	expired, err := e.windowStore.expiredLocal(frontier, e.windowValidity, e.history.shard)
	if err != nil || len(expired) == 0 {
		return nil, err
	}
	through, origins, err := e.registryWindowSnapshot(header, hash)
	if err != nil {
		return nil, err
	}
	held := make(map[string]bool)
	var archived []finalityEvidencePin
	for id, origin := range expired {
		raw, err := e.windowStore.read(dataRetriever.BlockHeaderUnit, []byte(id), &origin.epoch)
		if err != nil {
			return nil, err
		}
		source, err := process.UnmarshalHeader(e.history.shard, e.marshaller, raw)
		if err != nil {
			return nil, err
		}
		if err = e.verifyWindowRecord(dataRetriever.BlockHeaderUnit, source, []byte(id), raw); err != nil {
			return nil, err
		}
		if source.GetNonce() > through {
			held[id] = true
			continue
		}
		if _, confirmed := origins[id]; confirmed {
			records, err := e.windowStore.records([]byte(id))
			if err != nil {
				return nil, err
			}
			consumer := e.registryConsumer([]byte(id))
			for _, item := range records {
				item.Consumers = [][]byte{consumer}
				archived = append(archived, item)
			}
		}
	}
	if err = e.retention.archiveSeparateWindowOrigins(archived); err != nil {
		return nil, err
	}
	return held, nil
}

func (p *drwaFinalityEvidenceRetention) archiveSeparateWindowOrigins(archived []finalityEvidencePin) error {
	if len(archived) == 0 {
		return nil
	}
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	entries := append([]finalityEvidencePin(nil), p.entries...)
	sort.Slice(archived, func(i, j int) bool { return finalityPinCompare(archived[i], archived[j]) < 0 })
	changed := false
	for _, incoming := range archived {
		at, found := registrationPinPosition(entries, incoming.Unit, incoming.Hash)
		if !found {
			if len(entries) == p.maxEntries {
				return drwa.ErrFinalityImport
			}
			entries = append(entries, finalityEvidencePin{})
			copy(entries[at+1:], entries[at:])
			entries[at] = incoming
			changed = true
			continue
		}
		old := &entries[at]
		if old.Epoch != incoming.Epoch || !sameNativeRecord(p.marshaller, incoming.Unit, old.Record, incoming.Record) {
			return drwa.ErrFinalityImport
		}
		ref := incoming.Consumers[0]
		if !finalityContainsConsumer(old.Consumers, ref) {
			old.Consumers = append(append([][]byte{}, old.Consumers...), ref)
			sort.Slice(old.Consumers, func(i, j int) bool { return bytes.Compare(old.Consumers[i], old.Consumers[j]) < 0 })
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return p.persist(entries)
}

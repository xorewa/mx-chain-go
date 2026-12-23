package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// releaseSettledRegistryOrigins runs only after the native settled result is
// selected and the registry class proves all members from that source block
// are in its final ordinal prefix. A pending ordinal or unavailable root
// retains the class reference. Other consumers of the same record survive.
func (e *drwaFinalityEvidence) releaseSettledRegistryOrigins(header data.HeaderHandler, hash []byte) error {
	if e.registryLastUse == nil || e.retention == nil {
		return nil
	}
	e.retention.mut.Lock()
	hasRegistryPin := false
	for _, entry := range e.retention.entries {
		if finalityContainsConsumer(entry.Consumers, e.registryConsumer(entry.Hash)) {
			hasRegistryPin = true
			break
		}
	}
	e.retention.mut.Unlock()
	if !hasRegistryPin {
		return nil
	}
	_, all, err := e.registryWindowSnapshot(header, hash)
	if e.registryOriginsUnknown(err, "release registry origins", header) {
		// The exact registry origins are unknown: keep every registry pin.
		return nil
	}
	if err != nil {
		// errSettledSelectionAdvanced: the release is deferred, see deferSettledAdvance.
		return err
	}
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil || check.IfNil(result) || len(result.GetRootHash()) != e.hasher.Size() {
		return vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
	}
	final, err := e.registryLastUse(bytes.Clone(result.GetRootHash()))
	if err != nil || final == nil {
		return vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
	}
	// The native selector or persisted writer revision may change while the
	// class reads its rooted final index. Refuse release on that transition.
	_, confirmed, err := e.registryWindowSnapshot(header, hash)
	if errors.Is(err, errSettledSelectionAdvanced) {
		return err
	}
	if e.registryOriginsUnknown(err, "release registry origins", header) {
		return nil
	}
	if err != nil || len(confirmed) != len(all) {
		return vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
	}
	for origin := range all {
		if _, present := confirmed[origin]; !present {
			return drwa.ErrFinalityImport
		}
	}
	for origin := range final {
		if _, present := all[origin]; !present {
			return drwa.ErrFinalityImport
		}
	}
	type pin struct {
		unit dataRetriever.UnitType
		hash []byte
	}
	e.retention.mut.Lock()
	var held []pin
	for _, entry := range e.retention.entries {
		if _, completed := final[string(entry.Hash)]; completed &&
			finalityContainsConsumer(entry.Consumers, e.registryConsumer(entry.Hash)) {
			held = append(held, pin{unit: entry.Unit, hash: bytes.Clone(entry.Hash)})
		}
	}
	e.retention.mut.Unlock()
	for _, entry := range held {
		if err = e.ReleaseNativeRecord(entry.unit, entry.hash, e.registryConsumer(entry.hash)); err != nil {
			return vm.DRWALocalRecordFault("release retained registry origin", err)
		}
	}
	return nil
}

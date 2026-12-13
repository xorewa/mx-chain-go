package block

import "errors"

// CloseUnpublishedDRWA releases the resources of a newly constructed shard
// processor when original provenance capture aborts processing startup.
func (sp *shardProcessor) CloseUnpublishedDRWA() error {
	// The shard factory owns the same VM container the processor uses.
	return errors.Join(sp.processDebugger.Close(), sp.vmContainerFactory.Close())
}

// CloseUnpublishedDRWA releases the resources of a newly constructed meta
// processor when original provenance capture aborts processing startup.
func (mp *metaProcessor) CloseUnpublishedDRWA() error {
	// The meta factory owns the blockchain hook. Close the VM container first.
	return errors.Join(mp.processDebugger.Close(), mp.vmContainer.Close(), mp.vmContainerFactory.Close())
}

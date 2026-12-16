package processing

import (
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// op02ColdRetentionCap applies the same installed startup budget accessor to
// the qualification copy. The supplied limits must match the selected native
// aggregate and record ceilings; a loose copy cannot enlarge the replay.
func op02ColdRetentionCap(limits config.DRWAInitialProgrammeLimits, aggregate, record int) int {
	if limits.Validate() != nil || limits.AggregateBytes != aggregate || limits.RecordBytes != record {
		return 0
	}
	startup := &config.DRWAInitialProgrammeStartup{Limits: limits}
	pcf := &processComponentsFactory{drwaInitialProgrammeStartup: startup}
	return pcf.drwaSelectedMetaStorageCap(min(aggregate, opt.DefaultWriteBuffer-len(finalityRetentionKey)-8))
}

// drwaSelectedMetaStorageCap confines the local C1 cursor and observation
// records to both the admitted aggregate read ceiling and the configured
// retained-byte budget. No caller outside this accessor names that budget.
func (pcf *processComponentsFactory) drwaSelectedMetaStorageCap(ceiling int) int {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil || ceiling <= 0 {
		return 0
	}
	limits := pcf.drwaInitialProgrammeStartup.Limits
	capBytes := min(ceiling, limits.AggregateBytes)
	if capBytes <= 0 || limits.RetainedBytes == 0 {
		return 0
	}
	if limits.RetainedBytes < uint64(capBytes) {
		capBytes = int(limits.RetainedBytes)
	}
	return capBytes
}

// drwaBudgetLimits is the ONE place of this factory that hands the three
// budget limits (retained records, retained bytes, new records per epoch) to
// an owner. Every owner that takes them is constructed with its result.
//
// Owner decision of 27 November 2026 (SP2-29 item 7 A): the limits are
// committed in state at genesis and compared at each owner's construction.
// On the start that creates the genesis the node's state holds the committed
// record when its owners are constructed (the genesis is created and
// committed earlier in Create, on these accounts), and a node started with
// other limits than the genesis committed constructs no owner: its start is
// refused. A state without the record is a refusal, never zero.
//
// On a persisted restart the genesis is not processed and the accounts are
// positioned on a root only after the owners are constructed, so there is no
// state to compare with at construction: the limits are the persisted startup
// record's (NewProcessComponentsFactory refuses any other), nothing is read
// from state and nothing is refused here. The comparison with the committed
// record is then made at the node's first executed block, by the metachain's
// classification owner (drwa.MetaClassification.SetCommittedBudgetLimits,
// installed by newDRWAMetaClassification) - owner decision 79, answer 1: both
// together.
func (pcf *processComponentsFactory) drwaBudgetLimits(accounts state.AccountsAdapter) (drwa.RegistrationResourceLimits, error) {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil {
		return drwa.RegistrationResourceLimits{}, drwa.ErrBudgetLimits
	}
	configured := pcf.drwaInitialProgrammeStartup.Limits
	limits := drwa.RegistrationResourceLimits{Records: configured.Records, RetainedBytes: configured.RetainedBytes,
		NewRecordsPerEpoch: configured.NewRecordsPerEpoch}
	if pcf.drwaInitialProgrammeStartup.Persisted {
		return limits, nil
	}
	if err := drwa.CheckCommittedBudgetLimits(accounts, limits); err != nil {
		return drwa.RegistrationResourceLimits{}, err
	}
	return limits, nil
}

// bindDRWAFirstBlockBudgetLimits gives the metachain's classification owner
// the node's three budget limits - the startup record's, the same values
// drwaBudgetLimits hands to every owner - for its comparison with the
// committed record at the node's first executed block. It reads no state.
func (pcf *processComponentsFactory) bindDRWAFirstBlockBudgetLimits(owner *drwa.MetaClassification) error {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil || owner == nil {
		return drwa.ErrBudgetLimits
	}
	configured := pcf.drwaInitialProgrammeStartup.Limits
	return owner.SetCommittedBudgetLimits(drwa.RegistrationResourceLimits{Records: configured.Records, RetainedBytes: configured.RetainedBytes,
		NewRecordsPerEpoch: configured.NewRecordsPerEpoch})
}

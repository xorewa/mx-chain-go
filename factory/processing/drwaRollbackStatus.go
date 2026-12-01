package processing

import (
	"fmt"
	"sort"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution"
	"github.com/multiversx/mx-chain-go/state"
)

// enforceDRWARollbackStatus switches on the rollback status of every account
// store the block processor owns, on a node that enforces DRWA (Part A P-05:
// "no partially reverted DRWA/base-token mutation may continue or commit
// after a rollback failure"). On any other node it does nothing: the stores
// retain no failed revert, refuse no commit, and the block processor is told
// of none - upstream's behaviour (the contract: ordinary execution paths keep
// upstream behaviour). A store of an enforcing node that has no such status
// refuses the node's construction.
func (pcf *processComponentsFactory) enforceDRWARollbackStatus(stores map[state.AccountsDbIdentifier]state.AccountsAdapter) error {
	if !pcf.isDRWADeployment() {
		return nil
	}
	ids := make([]int, 0, len(stores))
	for id := range stores {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	for _, id := range ids {
		enforcing, has := stores[state.AccountsDbIdentifier(id)].(interface{ EnforceRollbackFailure() })
		if !has {
			return fmt.Errorf("%w: account store %d has no rollback status", process.ErrWrongTypeAssertion, id)
		}
		enforcing.EnforceRollbackFailure()
	}
	return nil
}

// configureDRWARollbackExecutor uses the same deployment decision as the
// account-store rollback status, before the executor starts processing.
func (pcf *processComponentsFactory) configureDRWARollbackExecutor(args *asyncExecution.ArgsHeadersExecutor) {
	enforced := pcf.isDRWADeployment()
	args.RollbackFailureEnforced = &enforced
}

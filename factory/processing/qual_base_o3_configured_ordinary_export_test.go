package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// Reuse the existing Lane T factory-construction fixture only for ordinary
// transactions. Both modes start from the same labelled local genesis; this
// is not an admitted candidate or authenticated outcome supplier.
func QualBaseO3OrdinaryFactoryState(t *testing.T, pcf *processComponentsFactory, enabled bool) state.AccountsAdapter {
	t.Helper()
	if enabled {
		LanetCovDeploy(t, pcf)
	} else {
		pcf.state = &lanetCovState{StateComponentsHolder: pcf.state, user: qualSP225GenesisStore(t), peer: integrationtests.CreateInMemoryShardAccountsDB()}
	}
	return pcf.state.AccountsAdapter()
}

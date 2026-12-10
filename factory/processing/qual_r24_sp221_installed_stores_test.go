package processing

import "github.com/multiversx/mx-chain-go/state"

// R24SP221InstalledStores exposes only the stores already installed by the
// production factory so the test can compare actual journals and roots.
func R24SP221InstalledStores(pcf *processComponentsFactory) (state.AccountsAdapter, state.AccountsAdapter) {
	return pcf.state.AccountsAdapter(), pcf.state.PeerAccounts()
}

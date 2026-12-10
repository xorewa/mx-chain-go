package drwa

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
)

// The existing SP2-23 synthetic production-host fixture supplies its normal
// positive inputs. Only the native AccountsDB backing changes: the completed
// local observation is read after a graceful physical disk close and reopen.
// The fixture's authority is test-only; this does not qualify a network ACK.
func TestQualSP223Z6OrdinaryConvergenceDiskReadback(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		balanced bool
	}{
		{name: "ordinary trie", balanced: false},
		{name: "balanced trie", balanced: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			w := sp223New(t, sp223Ample())
			// Preserve only the initial public fixture records, not progress.
			keys := []string{registryCountKey, scopedAdmissionPrefix + "exempt", sp223BudgetKey}
			initial := make([][]byte, len(keys))
			for i, key := range keys {
				initial[i] = bytes.Clone(w.value(key))
			}
			require.NoError(t, w.store.Close())

			path := filepath.Join(t.TempDir(), "convergence")
			store, closeStore := qualConvergenceDiskOpen(t, path, scenario.balanced)
			require.NoError(t, qualContainmentBalance(store, 100))
			system, err := store.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			require.NoError(t, store.SaveAccount(system))
			for i, key := range keys {
				qualRecordPut(t, store, []byte(key), initial[i])
			}
			_, err = store.Commit()
			require.NoError(t, err)
			w.store = store
			w.build()

			tr := w.transition(ConvergenceFamilySetup, "SETUP_READY_ACK", 11, true)
			require.NoError(t, w.records.create(tr))
			// Preserve every committed intermediate observation, not only the
			// final receipt. Reconstruct the production host over a cold store,
			// keeping the existing labelled family/finality fixture unchanged.
			reopenProgress := func() {
				t.Helper()
				binding, progress, err := w.records.observe(tr)
				require.NoError(t, err)
				budget := bytes.Clone(w.value(sp223BudgetKey))
				root, err := store.Commit()
				require.NoError(t, err)
				closeStore()
				store, closeStore = qualConvergenceDiskOpen(t, path, scenario.balanced)
				require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
				w.store = store
				w.build()
				gotBinding, gotProgress, err := w.records.observe(tr)
				require.NoError(t, err)
				require.Equal(t, binding, gotBinding)
				require.Equal(t, progress, gotProgress)
				require.Equal(t, budget, w.value(sp223BudgetKey))
				require.Equal(t, root, w.root())
				require.Zero(t, store.JournalLen())
				account, err := store.GetExistingAccount(qualContainmentAddress)
				require.NoError(t, err)
				require.Equal(t, big.NewInt(100), account.(state.UserAccountHandler).GetBalance())
			}
			reopenProgress()
			for _, ack := range sp223Acks(t, 11, w.binding(tr)) {
				require.NoError(t, w.deliver(tr, ack))
				reopenProgress()
			}
			require.NoError(t, w.records.complete(tr))
			binding, progress, err := w.records.observe(tr)
			require.NoError(t, err)
			require.Equal(t, "COMPLETE", progress.status)
			require.NotEmpty(t, progress.commitment)
			completedBudget := bytes.Clone(w.value(sp223BudgetKey))
			root, err := store.Commit()
			require.NoError(t, err)
			closeStore()

			reopened, closeReopened := qualConvergenceDiskOpen(t, path, scenario.balanced)
			defer closeReopened()
			require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			// A fresh host/cache uses the same existing synthetic inputs.
			fresh := &sp223World{t: t, store: reopened, hasher: w.hasher, block: w.block,
				owner: w.owner, limits: w.limits, reader: w.reader}
			fresh.build()
			require.Equal(t, root, fresh.root())
			gotBinding, gotProgress, err := fresh.records.observe(tr)
			require.NoError(t, err)
			require.Equal(t, binding, gotBinding)
			require.Equal(t, progress, gotProgress)
			require.Equal(t, completedBudget, fresh.value(sp223BudgetKey))
			require.Zero(t, reopened.JournalLen())
			account, err := reopened.GetExistingAccount(qualContainmentAddress)
			require.NoError(t, err)
			ordinary, ok := account.(state.UserAccountHandler)
			require.True(t, ok)
			require.Equal(t, big.NewInt(100), ordinary.GetBalance())
			require.Equal(t, root, fresh.root())
		})
	}
}

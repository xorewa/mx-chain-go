package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// Reconstruct the budget owner at every committed step of one ordinary
// synthetic programme lifecycle. Compare the persisted raw records and the
// totals to the existing independently revised SP2-29 reference model.
func TestQualR41SP229EveryOrdinaryLifecycleStepPersists(t *testing.T) {
	w := sp229New(t, sp229Ample())
	intent, scope := sp229IntentFor(1), sp229ScopeFor(1)
	for _, request := range []sp229Request{
		sp229OpenIntent(intent), sp229Register(intent), sp229Retire(intent),
		sp229Enroll(scope), sp229Decide(scope), sp229Withdraw(scope),
	} {
		require.True(t, w.apply(request, request.name))
		exempt := bytes.Clone(qualRegistryValue(t, w.store, sp229ExemptKey))
		w.restart()
		require.Equal(t, w.model.budget(), qualRegistryValue(t, w.store, sp229BudgetKey), request.name)
		require.Equal(t, w.model.tokens, binary.BigEndian.Uint64(qualRegistryValue(t, w.store, registryCountKey)), request.name)
		require.Equal(t, exempt, qualRegistryValue(t, w.store, sp229ExemptKey), request.name)
		for _, write := range request.writes {
			if !write.construction() {
				require.Equal(t, write.value, qualRegistryValue(t, w.store, write.key), request.name)
			}
		}
		require.Zero(t, w.store.JournalLen(), request.name)
	}
}

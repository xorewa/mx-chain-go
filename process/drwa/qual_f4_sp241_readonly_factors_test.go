package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Fact providers are read-only. This checks each of the always-required
// providers and proves the predicate contains unintended native saves,
// independently of the current CEB and the selected holder's final head.
func TestQualF4SP241FactProvidersAreReadOnly(t *testing.T) {
	for _, provider := range []string{"plane", "fence", "authority", "account"} {
		t.Run(provider, func(t *testing.T) {
			w := sp241SNew(t, "burn-and-retire", "OPEN")
			key := []byte("fixture-observation")
			w.n.put(key, []byte("original"))
			w.commit()
			for _, value := range [][]byte{[]byte("original"), []byte("different")} {
				w.in.during[provider] = func() { w.n.put(key, value) }
				view, err := w.admit(w.request(1))
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
				require.Empty(t, view)
				require.Equal(t, []byte("original"), w.n.value(key))
			}
			delete(w.in.during, provider)
			_, err := w.admit(w.request(1))
			require.NoError(t, err)
		})
	}
}

package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Quoting retained resource partitions is a read-only presentation of the
// current schedule. The fixture prices are not an admitted gas schedule;
// no effect record, debit, carrier operation or outcome is created here.
func TestQualF3SP279ReadOnlyQuotesAcrossSchedules(t *testing.T) {
	w := sp279Default(t)
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()

	for _, tc := range []struct {
		price           CarrierPrice
		one, two, three uint64
	}{
		// Source + each independent leg (destination + larger outcome +
		// completion), computed independently from the fixture schedule.
		{sp279Old, 1590, 2180, 2770},
		{sp279New, 7200, 9400, 11600},
		{sp279Old, 1590, 2180, 2770},
	} {
		w.notifier.change(sp279Schedule(map[string]CarrierPrice{"A": tc.price, "B": tc.price}))
		for _, pair := range []struct {
			legs uint32
			want uint64
		}{{1, tc.one}, {2, tc.two}, {3, tc.three}} {
			for _, class := range []string{"A", "B"} {
				total, err := w.funding.Quote(class, pair.legs)
				require.NoError(t, err)
				require.Equal(t, pair.want, total)
			}
		}
		actual, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actual)
		require.Equal(t, journal, w.store.JournalLen())
	}
}

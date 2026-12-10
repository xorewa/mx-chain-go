package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Read-only native-store measurement for the selected phase reader. The
// fixture lengths below are from the existing three-field lifecycle record;
// they are not gas prices, profile bounds, or a replacement for the retained
// admissible-maximum carrier measurement.
func TestQualF1Pkg373PhaseReadbackWork(t *testing.T) {
	for _, row := range []struct {
		phase       string
		recordBytes int
	}{
		{"SETUP", 31}, {"SETUP_SEALED", 38}, {"OPEN", 30},
		{"WIND_DOWN", 35}, {"WIND_DOWN_SEALED", 42},
	} {
		t.Run(row.phase, func(t *testing.T) {
			s := sp232ShardNew(t, 1)
			seal := sp237Install(t, s)
			sp237Put(t, s, sp232Token, 2, row.phase)
			root := s.commit()
			meter := &sp237Meter{AccountsAdapter: s.store}
			args := seal.args
			args.Accounts = meter
			args.Dependencies, _ = sp226Gate(t, meter)
			reader, err := NewLifecycleSeal(args)
			require.NoError(t, err)
			journal := s.store.JournalLen()
			for i := 0; i < 2; i++ {
				work := meter.measure(t, func() error {
					epoch, phase, held, e := reader.Phase([]byte(sp232Token))
					require.NoError(t, e)
					require.True(t, held)
					require.Equal(t, uint64(2), epoch)
					require.Equal(t, row.phase, phase)
					return e
				})
				require.Equal(t, sp237Work{Loads: 1, Reads: 1, ReadBytes: row.recordBytes}, work)
				require.Equal(t, root, s.root())
				require.Equal(t, journal, s.store.JournalLen())
				t.Logf("phase %s observation %d: %+v", row.phase, i, work)
			}
		})
	}
}

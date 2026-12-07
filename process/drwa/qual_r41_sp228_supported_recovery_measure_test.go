package drwa

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Measure the adopted synthetic recovery rows with the real records owner
// and independent sp228Matrix oracle. The scopedAuthorityReader,
// protectedProgrammeScopes and class owner are the existing test suppliers;
// these observations do not select additional authority or release values.
func TestQualR41SP228EverySupportedRecoveryFootprint(t *testing.T) {
	measured := 0
	for _, lost := range sp228Subsets(2) {
		for _, high := range []bool{false, true} {
			row, supported := sp228Matrix(lost, high)
			if !supported {
				continue
			}
			t.Run(fmt.Sprintf("%v/high=%t", lost, high), func(t *testing.T) {
				w := sp228WorldNew(t, 3, 2, 1)
				ordinary := make([][]byte, 0, 2)
				for i := 0; i < 2; i++ {
					id, err := w.ordinaryProposal(sp228Token)
					require.NoError(t, err)
					ordinary = append(ordinary, id)
				}
				meter, off := sp238Metered(w.store)
				var id []byte
				admission := meter.measure(t, func() error {
					var err error
					id, err = w.recover(sp228Token, high, lost...)
					return err
				})
				w.expect(sp228Token, ordinary, [][]byte{id})
				record, key, raw, err := w.g.load(id)
				require.NoError(t, err)
				require.Equal(t, "PROPOSED", record.status)
				proposedBytes := len(key) + len(raw)

				w.at(w.now + 5)
				approval := meter.measure(t, func() error {
					return w.g.authorize(w.ctx, id, w.execution(id, row.execution...))
				})
				off()
				record, key, raw, err = w.g.load(id)
				require.NoError(t, err)
				require.Equal(t, "EXECUTABLE", record.status)
				w.expect(sp228Token, ordinary, [][]byte{id})
				aggregateKey := append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(sp228Token))...)
				aggregate := qualRegistryValue(t, w.store, string(aggregateKey))
				require.Equal(t, qualSP228EncodedLength(t, 2, 1, 32), uint64(len(aggregate)))
				t.Logf("proposed_bytes=%d authorized_bytes=%d aggregate_bytes=%d admission_work=%+v approval_work=%+v",
					proposedBytes, len(key)+len(raw), len(aggregate), admission, approval)
				measured++
			})
		}
	}
	require.Equal(t, 18, measured)
}

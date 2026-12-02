package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/stretchr/testify/require"
)

// The same counted store rule used by the activation-carrier qualification.
// This measures only the retained-record component: the host in
// valueCompletionWorld uses synthetic outcome sentinels, not native value
// custody or canonical pending-result consumption. Do not use these figures
// as a five-part Q3i carrier price.
func f2ValueWorkCost(w sp238Work) uint64 {
	return uint64(w.Reads)*100000 + uint64(w.ReadBytes)*50 +
		uint64(w.Writes)*100000 + uint64(w.WrittenBytes)*11000
}

func TestQualF2ValueCompletionComponentWork(t *testing.T) {
	for _, class := range []string{"ESDTTransfer", "ESDTNFTTransfer", "MultiESDTNFTTransfer", "DRWAAuthorizedTransfer", "DRWAAdministrativeTransfer"} {
		for _, outcome := range []string{"settled", "refunded"} {
			t.Run(class+"/"+outcome, func(t *testing.T) {
				w, effects, host := valueCompletionWorld(t, class, outcome)
				root := w.root()
				var max uint64
				for _, failure := range []string{"verify", "read", "before", "after", "non-ok", "nil", "still-open", "read-after", ""} {
					host.fail = failure
					meter, restore := sp238AdminMeter(w.store)
					err := runValueCompletion(t, w, effects, host, host.identity, host.canonical, sp279Old.Completion)
					restore()
					if failure != "" {
						require.Error(t, err)
						require.Equal(t, root, w.root())
						require.Zero(t, w.store.JournalLen())
					} else {
						require.NoError(t, err)
						require.NotZero(t, meter.work.Writes)
					}
					cost := f2ValueWorkCost(meter.work)
					if cost > max {
						max = cost
					}
					t.Logf("completion failure=%q work=%+v componentCost=%d", failure, meter.work, cost)
				}
				meter, restore := sp238AdminMeter(w.store)
				err := runValueCompletion(t, w, effects, host, host.identity, host.canonical, sp279Old.Completion)
				restore()
				require.NoError(t, err)
				require.Zero(t, meter.work.Writes, "an exact completed replay is read-only")
				if cost := f2ValueWorkCost(meter.work); cost > max {
					max = cost
				}
				t.Logf("replay work=%+v; sampled completion component maximum=%d (not a carrier quote)", meter.work, max)
			})
		}
	}
}

// Count the shared reservation and exact accumulator work separately from the
// actual source grant/debit owner, which is not installed for these routes.
func TestQualF2ValueSourceReservationComponentWork(t *testing.T) {
	for _, class := range []string{"ESDTTransfer", "ESDTNFTTransfer", "MultiESDTNFTTransfer", "DRWAAuthorizedTransfer", "DRWAAdministrativeTransfer"} {
		t.Run(class, func(t *testing.T) {
			w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{class: sp279Old})
			effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
			require.NoError(t, err)
			token := []byte("ABCDEFGHIJ-123456")
			require.NoError(t, effects.Initialize(token))
			w.restart()
			root := w.root()
			effect, commitment := w.hasher.Compute("effect"), w.hasher.Compute("context")
			for _, gas := range []uint64{sp279Total(sp279Old, 1) - 1, sp279Total(sp279Old, 1)} {
				meter, restore := sp238AdminMeter(w.store)
				_, err := w.funding.Accept(class, effect, 1, gas)
				if err == nil {
					err = effects.Add(token, effect, commitment)
				}
				restore()
				if gas < sp279Total(sp279Old, 1) {
					require.Error(t, err)
					require.Equal(t, root, w.root())
					require.Zero(t, w.store.JournalLen())
				} else {
					require.NoError(t, err)
					require.NotZero(t, meter.work.Writes)
				}
				t.Logf("reservation gas=%d work=%+v componentCost=%d (not a carrier quote)", gas, meter.work, f2ValueWorkCost(meter.work))
			}
		})
	}
}

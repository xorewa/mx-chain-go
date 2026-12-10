package drwa

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-32 P06: the established component world supplies synthetic pricing and
// canonical-result evidence. Only the metachain account store is replaced
// with the existing real LevelDB fixture. No operational authority, canonical
// network finality, crash or admission observation is implied.
func TestQualR38SP232PartialACKAndFundingAcrossDiskReopen(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		t.Run(fmt.Sprint(balanced), func(t *testing.T) {
			w := sp232New(t)
			token := []byte(sp232Token)
			path := filepath.Join(t.TempDir(), "accounts")
			budget := qualRegistryValue(t, w.meta.store, sp223BudgetKey)
			require.NotEmpty(t, budget)
			exempt := qualRegistryValue(t, w.meta.store, string(scopedExemptKey()))
			require.NotEmpty(t, exempt)
			require.NoError(t, w.meta.store.Close())
			store, closeStore := qualConvergenceDiskOpen(t, path, balanced)
			protected, err := newProtectedState(store)
			require.NoError(t, err)
			require.NoError(t, protected.provisionGenesis())
			qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
			qualRecordPut(t, store, scopedExemptKey(), exempt)
			_, err = store.Commit()
			require.NoError(t, err)

			var accumulator *OpenEffects
			build := func() {
				t.Helper()
				w.meta.store, w.accounts = store, store
				w.meta.build()
				w.build()
				accumulator, err = NewOpenEffects(ArgsOpenEffects{Accounts: store,
					Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
				require.NoError(t, err)
				require.NoError(t, w.effects.SetOpenEffects(accumulator))
			}
			build()
			require.NoError(t, accumulator.Initialize(token))
			reopen := func() {
				t.Helper()
				root, e := store.Commit()
				require.NoError(t, e)
				closeStore()
				store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
				require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
				actual, e := store.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, actual)
				require.Zero(t, store.JournalLen())
				build()
			}
			reopen()
			id, transfers := w.open(w.limited())
			opened, err := w.effects.Read(id)
			require.NoError(t, err)
			require.NotNil(t, opened)
			require.EqualValues(t, 3, opened.Legs)
			funded := w.fundingState(id)
			require.Equal(t, make([]byte, 32), funded.Outcomes)
			var retained [3][]byte
			for leg := range retained {
				retained[leg], err = w.effects.Leg(id, uint32(leg))
				require.NoError(t, err)
				require.NotEmpty(t, retained[leg])
			}
			reopen()

			// New admissions would use the other test-scoped schedule. This
			// already-retained effect must not read it for a redrive or ACK.
			w.prices.price = CarrierPrice{Source: 1000, Destination: 400, Success: 70, Refund: 90, Completion: 300}
			w.meta.block.epoch += 50
			calls := w.prices.calls
			for i, leg := range []uint32{2, 0, 1} {
				bitmap := []byte{0, 4, 5}[i]
				checkLive := func(redrives uint64) {
					t.Helper()
					got, e := w.effects.Read(id)
					require.NoError(t, e)
					expected := *opened
					expected.Acknowledged = []byte{bitmap}
					require.Equal(t, &expected, got)
					for j, raw := range retained {
						held, e := w.effects.Leg(id, uint32(j))
						require.NoError(t, e)
						require.Equal(t, raw, held)
					}
					want := *funded
					want.Outcomes = make([]byte, 32)
					want.Outcomes[0] = bitmap
					want.Redrives = redrives
					if i != 0 {
						want.Phase = CarrierOutcome
					}
					require.Equal(t, &want, w.fundingState(id))
					count, root, e := accumulator.Read(token)
					require.NoError(t, e)
					require.EqualValues(t, 1, count)
					require.Nil(t, root)
				}
				checkLive(uint64(i))
				output := &vmcommon.VMOutput{}
				remaining, e := w.effects.Redrive(output, id, leg, 100+sp232LegGas+3)
				require.NoError(t, e)
				require.EqualValues(t, 3, remaining)
				expectedTransfer := transfers[leg]
				expectedTransfer.Index = 0
				require.Equal(t, []vmcommon.OutputTransfer{expectedTransfer}, sp232Transfers(output))
				reopen()
				checkLive(uint64(i + 1))

				shard := w.shards[leg]
				_, e = shard.deliver(expectedTransfer)
				require.NoError(t, e)
				shard.settle()
				progress, e := w.acknowledge(shard, id, leg)
				require.NoError(t, e)
				require.Equal(t, AdminEffectProgress{Applied: true, Closed: i == 2, Remaining: 5}, progress)
				reopen()
				require.Equal(t, calls, w.prices.calls)
			}

			closed, err := w.effects.Read(id)
			require.NoError(t, err)
			require.Nil(t, closed)
			terminal := w.fundingState(id)
			want := *funded
			want.Phase, want.Outcomes, want.Redrives = CarrierTerminal, make([]byte, 32), 3
			want.Outcomes[0] = 7
			require.Equal(t, &want, terminal)
			count, root, err := accumulator.Read(token)
			require.NoError(t, err)
			require.Zero(t, count)
			require.Equal(t, common.EmptyTrieHash, root)
			account, err := w.effects.codec.state.systemAccount()
			require.NoError(t, err)
			historyCount, last, err := w.effects.historyHead(account, token)
			require.NoError(t, err)
			require.EqualValues(t, 1, historyCount)
			require.Equal(t, id, last)
			fields, err := w.effects.historyEntry(account, token, id)
			require.NoError(t, err)
			require.Equal(t, opened.Commitment, fields[3])
			require.Len(t, fields[5], len(retained)*w.meta.hasher.Size())
			for i := range retained {
				width := w.meta.hasher.Size()
				require.False(t, bytes.Equal(fields[5][i*width:(i+1)*width], make([]byte, width)))
			}
		})
	}
}

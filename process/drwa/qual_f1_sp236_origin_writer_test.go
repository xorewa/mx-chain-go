package drwa

import (
	"bytes"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// E.13.5: test the actual native supply-record owner in its owning journal,
// not a new authority supplier or a protected handover admission. The
// established synthetic fixture supplies the predecessor and successor.
func TestQualF1SP236OriginWriterJournalAndIdentity(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			key, raw, err := w.supply.SupplyOriginRecord(w.token)
			require.NoError(t, err)
			require.Equal(t, w.supplyRecord(), raw)
			require.Equal(t, 1, bytes.Count(raw, old))
			want := bytes.Replace(raw, old, w.successor, 1)
			before, err := w.supply.records.decodeSupplyRecord(raw)
			require.NoError(t, err)
			require.NotNil(t, before.accounting)
			leaves := []*nonceSupply{w.leaf(1), w.leaf(2), w.leaf(3)}
			_, positionKey := qualSetupKeys()
			positions := w.read(t, positionKey)
			replace := func(current, successor []byte) error {
				return w.owner.Execute(func() (*vmcommon.VMOutput, error) {
					return nil, w.supply.ReplaceSupplyOrigin(w.token, current, successor)
				})
			}
			// Each refusal varies only one coordinate of the accepted request.
			err = w.unchanged("wrong current origin", func() error {
				return replace(w.localAddress(0x55), w.successor)
			})
			require.ErrorIs(t, err, ErrSupplyOrigin)
			err = w.unchanged("same current and successor", func() error {
				return replace(old, old)
			})
			require.ErrorIs(t, err, ErrSupplyOrigin)

			check := func() {
				t.Helper()
				gotKey, gotRaw, readErr := w.supply.SupplyOriginRecord(w.token)
				require.NoError(t, readErr)
				require.Equal(t, key, gotKey)
				require.Equal(t, want, gotRaw)
				after, readErr := w.supply.records.decodeSupplyRecord(gotRaw)
				require.NoError(t, readErr)
				require.Equal(t, before.token, after.token)
				require.Equal(t, before.family, after.family)
				require.Equal(t, before.originShard, after.originShard)
				require.Equal(t, w.successor, after.origin)
				require.Equal(t, before.accounting, after.accounting)
				require.Equal(t, before.nonceRoot, after.nonceRoot)
				require.Equal(t, leaves, []*nonceSupply{w.leaf(1), w.leaf(2), w.leaf(3)})
				require.Equal(t, positions, w.read(t, positionKey))
			}
			// The native writer stages the exact change, but a subsequent
			// owning-operation failure must restore the preceding journal.
			stop := errors.New("synthetic surrounding operation refused")
			err = w.unchanged("outer operation rollback", func() error {
				return w.owner.Execute(func() (*vmcommon.VMOutput, error) {
					if writeErr := w.supply.ReplaceSupplyOrigin(w.token, old, w.successor); writeErr != nil {
						return nil, writeErr
					}
					check()
					return nil, stop
				})
			})
			require.ErrorIs(t, err, stop)
			// Same accepted inputs and real owner, this time no surrounding
			// refusal. Replay of that old predecessor then refuses exactly.
			require.NoError(t, replace(old, w.successor))
			check()
			err = w.unchanged("stale predecessor after replacement", func() error {
				return replace(old, w.successor)
			})
			require.ErrorIs(t, err, ErrSupplyOrigin)
			check()
		})
	}
}

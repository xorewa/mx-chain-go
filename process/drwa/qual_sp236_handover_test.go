package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// E.13.5, first bullet: several creations before handover, then the exact
// next number by the successor; the supply and replay counters are preserved;
// the old creator is refused.
func TestQualSP236HandoverPreservesNumberingAndAccounting(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp236New(t, family)
			quantity := byte(3)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			for i := 0; i < 4; i++ {
				w.applied(w.create([]byte{quantity}))
			}
			old := bytes.Clone(w.origin)
			before := w.recordsSupply(t)
			record := w.supplyRecord()
			leaves := []*nonceSupply{w.leaf(1), w.leaf(2), w.leaf(3), w.leaf(4)}
			require.Equal(t, []byte{4}, w.item(old, w.nonceKey()))

			id, legs := w.meta.open(w.handover(old, w.successor, "creator replacement"))
			require.Len(t, legs, 1)
			output, err := w.deliver(legs[0])
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Empty(t, output.OutputAccounts, "the leg sends nothing onward")
			require.Positive(t, w.binding.calls)
			require.Equal(t, core.BuiltInFunctionESDTNFTCreateRoleTransfer, w.binding.last.Function)
			require.Equal(t, [][]byte{w.token, w.successor}, w.binding.last.Arguments, "the binding sees the successor")

			// Roles and the baseline creator counter.
			require.Equal(t, []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}, w.rolesOf(old))
			require.Equal(t, []string{core.ESDTRoleNFTCreate}, w.rolesOf(w.successor))
			require.Empty(t, w.item(old, w.nonceKey()))
			require.Equal(t, []byte{4}, w.item(w.successor, w.nonceKey()))
			// The supply record: exactly the origin changed.
			require.Equal(t, bytes.Replace(record, old, w.successor, 1), w.supplyRecord())
			w.refresh(t)
			after := w.recordsSupply(t)
			require.Equal(t, w.successor, after.origin)
			require.Equal(t, before.originShard, after.originShard)
			require.Equal(t, before.accounting, after.accounting)
			require.Equal(t, before.nonceRoot, after.nonceRoot)
			require.Equal(t, leaves, []*nonceSupply{w.leaf(1), w.leaf(2), w.leaf(3), w.leaf(4)})
			// The applied-leg item is the acknowledgement the metachain reads.
			require.NotEmpty(t, w.read(t, w.meta.appliedKey(id, 0)))

			// The old creator is refused on the protected route, under the old
			// and under the new binding of the origin.
			_ = w.unchanged("old creator, old binding", func() error { return w.supplyAt(w.create([]byte{quantity})) })
			w.become(w.successor)
			stale := w.create([]byte{quantity})
			stale.CallerAddr, stale.RecipientAddr = old, old
			_ = w.unchanged("old creator, new binding", func() error { return w.supplyAt(stale) })

			// The successor creates the exact next number. The native transfer
			// moves the create role alone: a creation of more than one unit also
			// needs the add-quantity role, which stays with the former creator
			// until it is granted and revoked by their own protected legs.
			if !uniqueNonceFamily(family) {
				err = w.unchanged("more than one unit without the add-quantity role", func() error { return w.supplyAt(w.create([]byte{quantity})) })
				require.ErrorContains(t, err, "action is not allowed")
			}
			created := w.applied(w.create([]byte{1}))
			require.Equal(t, [][]byte{{5}}, created.ReturnData, "the next identifier is the one the predecessor would have used")
			require.Equal(t, []byte{5}, w.item(w.successor, w.nonceKey()))
			w.totals(4*uint64(quantity)+1, 4*uint64(quantity)+1)
			require.NotNil(t, w.leaf(5))
		})
	}
}

package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached supplier for checking validation, ownership of quantities and
// callback result propagation. No durable acceptance or native action.
type qualAggRefusalOwner struct {
	calls         int
	current, next syntheticHoldingsSnapshot
	callbackErr   error
	before        func()
	ignoreError   bool
}

func (o *qualAggRefusalOwner) IsInterfaceNil() bool { return o == nil }
func (o *qualAggRefusalOwner) WithSyntheticHoldings(_, _ string, assess func(syntheticHoldingsSnapshot) (syntheticHoldingsSnapshot, error)) error {
	o.calls++
	if o.before != nil {
		o.before()
	}
	o.next, o.callbackErr = assess(o.current)
	if o.ignoreError {
		return nil
	}
	return o.callbackErr
}

func TestQualR24SP248AggregateRefusals(t *testing.T) {
	c, s := qualHAHoldings()
	base := syntheticHoldingInterest{"synthetic-reservation", c.subject, big.NewInt(4)}
	for _, test := range []struct {
		id       string
		max      int
		quantity *big.Int
	}{
		{"HA40", 0, big.NewInt(4)}, {"HA41", 2, big.NewInt(256)}, {"HA42", 2, big.NewInt(0)},
	} {
		t.Run(test.id, func(t *testing.T) {
			owner := &qualAggRefusalOwner{current: s}
			r := base
			r.quantity = test.quantity
			require.ErrorIs(t, reserveSyntheticAcquisition(owner, c, r, test.max, 1), errSupplyAccounting)
			require.Zero(t, owner.calls, "invalid reservation must not start a transaction")
		})
	}
	t.Run("HA43_detached_quantity", func(t *testing.T) {
		r := base
		r.quantity = big.NewInt(4)
		owner := &qualAggRefusalOwner{current: s, before: func() { r.quantity.SetInt64(5) }}
		require.NoError(t, reserveSyntheticAcquisition(owner, c, r, 2, 1))
		require.Equal(t, big.NewInt(5), r.quantity)
		require.Len(t, owner.next.interests, 1)
		require.Equal(t, big.NewInt(4), owner.next.interests[0].quantity)
		require.Equal(t, c.recordVersion+1, owner.next.recordVersion)
	})
	t.Run("HA48_version_exhaustion", func(t *testing.T) {
		c, s := c, s
		c.recordVersion, s.recordVersion = ^uint64(0), ^uint64(0)
		owner := &qualAggRefusalOwner{current: s}
		require.ErrorIs(t, reserveSyntheticAcquisition(owner, c, base, 2, 1), errSupplyAccounting)
		require.Equal(t, 1, owner.calls)
		require.ErrorIs(t, owner.callbackErr, errSupplyAccounting)
		require.Equal(t, syntheticHoldingsSnapshot{}, owner.next)
	})
	t.Run("HA54_callback_failure_cannot_be_swallowed", func(t *testing.T) {
		s := s
		s.reconciled = false
		owner := &qualAggRefusalOwner{current: s, ignoreError: true}
		require.ErrorIs(t, reserveSyntheticAcquisition(owner, c, base, 2, 1), errSupplyAccounting)
		require.ErrorIs(t, owner.callbackErr, errSupplyAccounting)
		require.Equal(t, syntheticHoldingsSnapshot{}, owner.next)
	})
}

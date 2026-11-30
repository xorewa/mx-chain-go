package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// The presenter's checks of what the METACHAIN knows itself, reached only
// when the shard's commitment is consistent with the carried values - so a
// refusal here is not the commitment's mismatch but the value's own:
//
//   - the carried membership hash is what the shard committed, and it is not
//     the hash of the member item {1};
//   - the carried type-state hash is what the shard committed, and it is
//     neither the family's type item nor the absent item;
//   - a token whose readiness names ONE effect (no type effect): the carried
//     applied-leg field keeps a non-empty first field where the absent type
//     effect's key must be empty.
//
// PLANTED: the shard's second acknowledgement item, written over the one the
// product's shard owner wrote, as the commitment to the altered local state -
// what a shard that hashed other local values would have committed. The
// product's shard owner does not commit such a state; the metachain must not
// rely on that. Each is refused with its own error (ErrBootstrapState; for the
// type state ErrTokenTypeNotMaterialized) and nothing credited;
// the same shard with its own commitment is credited.
func TestQualSP238AcknowledgementWithAConsistentCommitmentToAnotherLocalState(t *testing.T) {
	other := qualA38Hash([]byte("another value"))
	type carried struct {
		index int
		value []byte
	}
	for label, c := range map[string]struct {
		effects [][]byte
		want    error
		alter   func(extra [][]byte) carried
	}{
		"another membership hash, committed by the shard": {nil, ErrBootstrapState, func([][]byte) carried { return carried{4, other} }},
		"another type-state hash, committed by the shard": {nil, ErrTokenTypeNotMaterialized, func([][]byte) carried { return carried{1, other} }},
		"one effect, and a first applied field that is not empty": {[][]byte{[]byte("unset effect")}, ErrBootstrapState, func([][]byte) carried {
			return carried{3, qualRecordFrame([]byte("a key where the absent type effect has none"), []byte("applied key of unset effect"), []byte("unset leg applied"))}
		}},
	} {
		p := sp238PresentedNew(t)
		if c.effects != nil {
			p.readiness.ids = c.effects
		}
		// The control shard, with its own commitment.
		good := p.shard(0, 40, nil)
		goodExtra := p.extra(good)
		if c.effects != nil {
			// One effect: the applied-leg field's first field is empty.
			goodExtra[3] = qualRecordFrame(nil, []byte("applied key of unset effect"), []byte("unset leg applied"))
		}
		change := c.alter(goodExtra)

		var planted []byte
		a := p.shard(1, 41, func(accounts state.AccountsAdapter, apply func() error) error {
			if err := apply(); err != nil {
				return err
			}
			codec := p.phase.codec
			b, err := decodeConvergenceBinding(codec, p.b.call.binding)
			require.NoError(t, err)
			extra := append([][]byte(nil), goodExtra...)
			extra[change.index] = change.value
			local := bootstrapLocalState{typeState: extra[1], burnForAll: false, adminState: codec.hasher.Compute(string(extra[3])), membership: extra[4]}
			planted, err = bootstrapStateCommitment(codec, p.b.call.binding, 1, local, b.Dependencies)
			require.NoError(t, err)
			sp238Plant(t, accounts, p.stateKey(), planted)
			return nil
		})
		require.Equal(t, planted, a.item(t, p.stateKey()), "%s: the shard's second item is the commitment to the altered state", label)
		extra := p.extra(a)
		if c.effects != nil {
			extra[3] = goodExtra[3]
		}
		extra[change.index] = change.value

		before := p.credited()
		root, journal := qualSP224State(t, p.meta.store)
		err := p.present(a, extra)
		require.ErrorIs(t, err, c.want, label)
		require.ErrorIs(t, err, ErrPhaseAcknowledgement, label)
		require.NotErrorIs(t, err, ErrBurnForAllNotReady, label)
		require.NoError(t, p.meta.store.RevertToSnapshot(journal), label)
		after, _ := qualSP224State(t, p.meta.store)
		require.Equal(t, root, after, label)
		require.Equal(t, before, p.credited(), "%s: nothing credited", label)

		if c.effects == nil {
			require.NoError(t, p.present(good, goodExtra), "%s: the shard with its own commitment is credited", label)
			require.Equal(t, before+1, p.credited(), label)
		}
	}
}

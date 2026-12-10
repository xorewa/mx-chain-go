package drwa

import (
	"bytes"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// TEST ONLY current-position observation. The real classified constructor
// is retained for the unavailable case. The contradictory token case is
// detached input data, never an admitted binding or an OPEN authorization.
type dep2DirectCurrentReadback struct {
	*nativeDirectPositionContext
	t          *testing.T
	wrongToken bool
	calls      int
	binding    positionTransferBinding
	err        error
}

func (r *dep2DirectCurrentReadback) CurrentDirectPositionBinding(header *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	r.calls++
	require.NotNil(r.t, header)
	require.NotEmpty(r.t, token)
	if r.wrongToken {
		r.binding = positionTransferBinding{token: bytes.Clone(token)}
		r.binding.token[0] ^= 1
		return r.binding, nil
	}
	r.binding, r.err = r.nativeDirectPositionContext.CurrentDirectPositionBinding(header, token)
	return r.binding, r.err
}

// Real signed local FT originals enter the V2 processor with a classified
// current-position reader. Neither an unavailable source nor a different
// token observation may reach the native transfer. The standing fixture
// asserts paid failure, nonce, balances, system root and committed readback.
func TestDep2Round31DirectOriginalRefusesUnavailableCurrentAndWrongToken(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wrongToken bool
	}{
		{"native current source unavailable", false},
		{"detached supplier names different token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var observed *dep2DirectCurrentReadback
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false,
				func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
					require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
					require.Nil(t, owner.args.Holder.inputs().finality.holderPrior)
					current, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
					require.NoError(t, err)
					observed = &dep2DirectCurrentReadback{nativeDirectPositionContext: current, t: t, wrongToken: tc.wrongToken}
					owner.args.Current = observed
					// TEST ONLY resource operands, not a selected route
					// policy, independent current head or authority.
					owner.args.PositiveAmountBytes = 32
					owner.args.DirectHolderGas = 1
					require.True(t, owner.SelectOriginal(tx))
				})
			require.NotNil(t, observed)
			require.Equal(t, 1, observed.calls)
			if tc.wrongToken {
				require.NoError(t, observed.err)
				require.NotEqual(t, []byte("TOKEN-abcdef"), observed.binding.token)
				require.Zero(t, observed.binding.epoch)
			} else {
				require.ErrorIs(t, observed.err, errDirectHolderRoute)
				require.Equal(t, positionTransferBinding{}, observed.binding)
			}
		})
	}
}

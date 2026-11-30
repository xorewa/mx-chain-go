package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// The second original of closingLeaseWorld.another is executed as a world's
// own original to the ESDT contract is: for the same call data, the same return code and the same
// error as a world built with that call as its original; and two further
// originals of the same sender take consecutive nonces in one store with no
// commit between.
func TestQualClosingLeaseAnotherOriginalIsExecutedAsTheWorldsOwn(t *testing.T) {
	const call = "DRWARegisterBootstrapIntent@01@02"
	const gas = uint64(1000000)
	// A world whose own original is that call to the ESDT contract (built
	// through its prepare path; without one the world's own original goes to
	// the governance contract).
	toESDT := func(sender []byte, _ state.AccountsAdapter) ([]byte, *big.Int, uint64) {
		return []byte(call), big.NewInt(0), gas
	}
	own := newClosingLeaseWorldWith(t, "", toESDT)
	ownCode, ownErr := own.execute(own.target(t))

	w := newClosingLeaseWorldWith(t, "", toESDT)
	first := w.another(t, []byte(call), big.NewInt(0), gas)
	code, err := first(w.target(t))
	require.Equal(t, ownCode, code, "the same return code as the world's own original of that call")
	if ownErr == nil {
		require.NoError(t, err)
	} else {
		require.EqualError(t, err, ownErr.Error())
	}
	second := w.another(t, []byte(call), big.NewInt(0), gas)
	again, againErr := second(w.target(t))
	require.Equal(t, code, again, "a further original of the same sender, same store, no commit")
	require.Equal(t, err == nil, againErr == nil)
	t.Logf("SP2-18_O1_HELPER own original %v %v; another %v %v; a further one %v %v", ownCode, ownErr, code, err, again, againErr)
}

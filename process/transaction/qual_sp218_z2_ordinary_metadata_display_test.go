package transaction

import (
	"math/big"
	"testing"

	coretx "github.com/multiversx/mx-chain-core-go/data/transaction"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// Verify only the detached ordinary display contract: text labels are not
// addresses and the record is never constructed for admission, signed or sent.
func TestQualSP218Z2OrdinaryMetadataDisplay(t *testing.T) {
	display := &InterceptedTransaction{
		tx: &coretx.Transaction{
			SndAddr: []byte("left"),
			RcvAddr: []byte("right"),
			Nonce:   23,
			Value:   big.NewInt(300),
			Data:    []byte("DTO"),
		},
	}
	want := "sender=" + logger.DisplayByteSlice([]byte("left")) +
		", nonce=23, value=300, recv=" + logger.DisplayByteSlice([]byte("right")) +
		", data=44544f"
	require.Equal(t, want, display.String())
	require.Equal(t, "intercepted tx", display.Type())
}

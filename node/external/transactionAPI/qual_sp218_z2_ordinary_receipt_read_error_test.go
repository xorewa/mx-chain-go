package transactionAPI

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinaryReceiptDecoderError(t *testing.T) {
	t.Parallel()

	expected := errors.New("ordinary receipt input unavailable")
	processor := &apiTransactionProcessor{txUnmarshaller: &txUnmarshaller{
		marshalizer: &marshallerMock.MarshalizerStub{
			UnmarshalCalled: func(obj interface{}, buf []byte) error {
				require.IsType(t, &receipt.Receipt{}, obj)
				require.Equal(t, []byte("report"), buf)
				return expected
			},
		},
		addressPubKeyConverter: &testscommon.PubkeyConverterStub{
			SilentEncodeCalled: func(_ []byte, _ core.Logger) string {
				t.Fatal("no display conversion on missing receipt")
				return ""
			},
		},
	}}
	got, err := processor.UnmarshalReceipt([]byte("report"))
	require.ErrorIs(t, err, expected)
	require.Nil(t, got)
}

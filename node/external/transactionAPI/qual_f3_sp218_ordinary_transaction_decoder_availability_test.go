package transactionAPI

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// The exact same valid ordinary native bytes are presented when the local
// decoder is unavailable and when it resumes. No malformed payload, protected
// operation or alternate execution semantics is used.
func TestQualF3SP218OrdinaryTransactionDecoderAvailability(t *testing.T) {
	const epoch = uint32(9)
	mar := &marshal.GogoProtoMarshalizer{}
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	receiverText, err := converter.Encode(receiver)
	require.NoError(t, err)
	normal := &transaction.Transaction{Nonce: 1, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}
	reward := &rewardTx.RewardTx{Value: big.NewInt(7), RcvAddr: receiver, Epoch: epoch}
	scr := &smartContractResult.SmartContractResult{Nonce: 2, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}
	available := false
	unavailable := errors.New("ordinary transaction decoder unavailable")
	args := createMockArgAPITransactionProcessor()
	args.AddressPubKeyConverter = converter
	args.Marshalizer = &marshallerMock.MarshalizerStub{
		MarshalCalled: mar.Marshal,
		UnmarshalCalled: func(value interface{}, raw []byte) error {
			if !available {
				return unavailable
			}
			return mar.Unmarshal(value, raw)
		},
	}
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	for _, item := range []struct {
		typ   transaction.TxType
		value interface{}
	}{{transaction.TxTypeNormal, normal}, {transaction.TxTypeInvalid, normal},
		{transaction.TxTypeReward, reward}, {transaction.TxTypeUnsigned, scr}} {
		t.Run(string(item.typ), func(t *testing.T) {
			raw, err := mar.Marshal(item.value)
			require.NoError(t, err)
			available = false
			view, err := proc.UnmarshalTransaction(raw, item.typ, epoch)
			require.ErrorIs(t, err, unavailable)
			require.Nil(t, view)
			available = true
			view, err = proc.UnmarshalTransaction(raw, item.typ, epoch)
			require.NoError(t, err)
			require.Equal(t, string(item.typ), view.Type)
			require.Equal(t, "7", view.Value)
			require.Equal(t, receiverText, view.Receiver)
		})
	}
}

// Ordinary historical presentation only: the short byte sequences are
// detached report labels, not authenticated or usable signatures. The
// decoder does not execute, submit, validate or otherwise authorize them.
func TestQualF3SP218OrdinaryNativeOptionalDisplay(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	guardian, relayer := bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0x34}, 32)
	guardianText, err := converter.Encode(guardian)
	require.NoError(t, err)
	relayerText, err := converter.Encode(relayer)
	require.NoError(t, err)
	args := createMockArgAPITransactionProcessor()
	args.AddressPubKeyConverter, args.Marshalizer = converter, mar
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	for _, typ := range []transaction.TxType{transaction.TxTypeNormal, transaction.TxTypeInvalid} {
		t.Run(string(typ), func(t *testing.T) {
			for _, labels := range []struct {
				name              string
				guardian, relayer bool
			}{{"guardian label", true, false}, {"relayer label", false, true}} {
				t.Run(labels.name, func(t *testing.T) {
					source := &transaction.Transaction{Nonce: 12, Value: big.NewInt(17), SndAddr: sender, RcvAddr: receiver}
					if labels.guardian {
						source.GuardianAddr, source.GuardianSignature = guardian, []byte{0x33, 0x44}
					}
					if labels.relayer {
						source.RelayerAddr, source.RelayerSignature = relayer, []byte{0x55, 0x66}
					}
					raw, err := mar.Marshal(source)
					require.NoError(t, err)
					view, err := proc.UnmarshalTransaction(raw, typ, 9)
					require.NoError(t, err)
					require.Equal(t, string(typ), view.Type)
					require.Equal(t, "17", view.Value)
					if labels.guardian {
						require.Equal(t, guardianText, view.GuardianAddr)
						require.Equal(t, "3344", view.GuardianSignature)
						require.Empty(t, view.RelayerAddress)
						require.Empty(t, view.RelayerSignature)
					} else {
						require.Equal(t, relayerText, view.RelayerAddress)
						require.Equal(t, "5566", view.RelayerSignature)
						require.Empty(t, view.GuardianAddr)
						require.Empty(t, view.GuardianSignature)
					}
				})
			}
		})
	}
}

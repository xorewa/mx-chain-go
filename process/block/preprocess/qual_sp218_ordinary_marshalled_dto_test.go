package preprocess

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryMarshalledTransactionReadback(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	first := &transaction.Transaction{Nonce: 3, Value: big.NewInt(12), Data: []byte("first")}
	second := &transaction.Transaction{Nonce: 4, Value: big.NewInt(21), Data: []byte("second")}
	records := &txsForBlock{txHashAndInfo: make(map[string]*process.TxInfo)}
	records.AddTransaction([]byte("first"), first, 0, 1)
	records.AddTransaction([]byte("second"), second, 1, 0)
	p := &transactions{basePreProcess: &basePreProcess{marshalizer: m}, txsForCurrBlock: records}
	got, err := p.CreateMarshalledData([][]byte{[]byte("second"), []byte("first")})
	require.NoError(t, err)
	require.Len(t, got, 2)
	for i, want := range []*transaction.Transaction{second, first} {
		actual := &transaction.Transaction{}
		require.NoError(t, m.Unmarshal(actual, got[i]))
		require.Equal(t, want, actual)
		encoded, err := m.Marshal(want)
		require.NoError(t, err)
		require.Equal(t, encoded, got[i])
	}
	require.Equal(t, []byte("first"), first.Data)
	require.Equal(t, []byte("second"), second.Data)
	empty, err := p.CreateMarshalledData(nil)
	require.NoError(t, err)
	require.Empty(t, empty)
}

func TestQualSP218OrdinaryMarshalledResultReadback(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	first := &smartContractResult.SmartContractResult{Nonce: 8, Value: big.NewInt(34), Data: []byte("first")}
	second := &smartContractResult.SmartContractResult{Nonce: 9, Value: big.NewInt(55), Data: []byte("second")}
	records := &txsForBlock{txHashAndInfo: make(map[string]*process.TxInfo)}
	records.AddTransaction([]byte("first"), first, 0, 1)
	records.AddTransaction([]byte("second"), second, 1, 0)
	p := &smartContractResults{basePreProcess: &basePreProcess{marshalizer: m}, scrForBlock: records}
	got, err := p.CreateMarshalledData([][]byte{[]byte("second"), []byte("first")})
	require.NoError(t, err)
	require.Len(t, got, 2)
	for i, want := range []*smartContractResult.SmartContractResult{second, first} {
		actual := &smartContractResult.SmartContractResult{}
		require.NoError(t, m.Unmarshal(actual, got[i]))
		require.Equal(t, want, actual)
		encoded, err := m.Marshal(want)
		require.NoError(t, err)
		require.Equal(t, encoded, got[i])
	}
	empty, err := p.CreateMarshalledData(nil)
	require.NoError(t, err)
	require.Empty(t, empty)
}

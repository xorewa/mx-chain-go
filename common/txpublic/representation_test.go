package txpublic_test

import (
	"encoding/json"
	"math/big"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common/txpublic"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryTransactionOutputSourceTypes(t *testing.T) {
	types := map[string]reflect.Type{
		"[]byte": reflect.TypeOf([]byte(nil)), "[][]byte": reflect.TypeOf([][]byte(nil)),
		"string": reflect.TypeOf(""), "*big.Int": reflect.TypeOf((*big.Int)(nil)),
		"[]*transaction.Event":  reflect.TypeOf([]*transaction.Event(nil)),
		"[]*transaction.Events": reflect.TypeOf([]*transaction.Events(nil)),
	}
	actual := map[txpublic.Kind][2]reflect.Type{
		txpublic.Log:     {reflect.TypeOf(transaction.Log{}), reflect.TypeOf(transaction.ApiLogs{})},
		txpublic.Event:   {reflect.TypeOf(transaction.Event{}), reflect.TypeOf(transaction.Events{})},
		txpublic.Receipt: {reflect.TypeOf(receipt.Receipt{}), reflect.TypeOf(transaction.ApiReceipt{})},
	}
	representations := txpublic.Representations()
	for _, rep := range representations {
		pair := actual[rep.Kind]
		require.Equal(t, pair[0].PkgPath()+"."+pair[0].Name(), rep.NativeDTO)
		require.Equal(t, pair[1].PkgPath()+"."+pair[1].Name(), rep.DisplayDTO)
		require.Equal(t, pair[0].NumField(), len(rep.Fields))
		require.Equal(t, pair[1].NumField(), len(rep.Fields))
		for i, f := range rep.Fields {
			n, d := pair[0].Field(i), pair[1].Field(i)
			require.Equal(t, n.Name, f.Name)
			require.Equal(t, d.Name, f.Name)
			require.Equal(t, n.Type, types[f.NativeType])
			require.Equal(t, d.Type, types[f.DisplayType])
			require.Equal(t, n.Tag.Get("protobuf"), f.ProtobufTag)
			require.Equal(t, d.Tag.Get("json"), f.JSONTag)
		}
	}
	// A caller can modify its copy without mutating another source snapshot.
	representations[0].Fields[0].Name = "detached"
	require.Equal(t, "Address", txpublic.Representations()[0].Fields[0].Name)
}

func TestQualM8OrdinaryTransactionOutputJSON(t *testing.T) {
	// Inert DTOs only. These are ordinary display facts, not admitted public
	// event or receipt values or a native operation.
	log := transaction.ApiLogs{Address: "ordinary-log", Events: []*transaction.Events{{
		Address: "ordinary-event", Identifier: "example", Topics: [][]byte{nil, {}, {1}},
		Data: []byte{}, AdditionalData: nil,
	}}}
	wire, err := json.Marshal(log)
	require.NoError(t, err)
	require.JSONEq(t, `{"address":"ordinary-log","events":[{"address":"ordinary-event","identifier":"example","topics":[null,"","AQ=="],"data":"","additionalData":null}]}`, string(wire))
	wire, err = json.Marshal(transaction.ApiLogs{Address: "ordinary-log", Events: []*transaction.Events{}})
	require.NoError(t, err)
	require.JSONEq(t, `{"address":"ordinary-log","events":[]}`, string(wire))
	wire, err = json.Marshal(transaction.ApiReceipt{Value: big.NewInt(17), SndAddr: "ordinary-sender", Data: "ordinary-note", TxHash: "0102ab"})
	require.NoError(t, err)
	require.JSONEq(t, `{"value":17,"sender":"ordinary-sender","data":"ordinary-note","txHash":"0102ab"}`, string(wire))
	wire, err = json.Marshal(transaction.ApiReceipt{SndAddr: "ordinary-sender"})
	require.NoError(t, err)
	require.JSONEq(t, `{"value":null,"sender":"ordinary-sender","txHash":""}`, string(wire))
}

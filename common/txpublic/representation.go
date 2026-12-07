// Package txpublic describes the ordinary native log/event/receipt DTO
// representations. It neither retrieves output nor selects public-data policy.
package txpublic

// Kind identifies an existing native output DTO shape, not a release contract.
type Kind string

const (
	Log     Kind = "log"
	Event   Kind = "event"
	Receipt Kind = "receipt"
)

// Field describes a native generated field and existing API rendering. The
// encoding is a source fact and does not permit opaque bytes or free text in
// a regulated schema.
type Field struct {
	Name, NativeType, DisplayType string
	ProtobufTag, JSONTag          string
	DisplayEncoding, Conversion   string
}

// Representation names the actual ordinary display owner and detached field
// census for one source kind. All slices are returned as fresh values.
type Representation struct {
	Kind                  Kind
	NativeDTO, DisplayDTO string
	DisplayOwner          string
	Fields                []Field
}

const (
	transactionPackage = "github.com/multiversx/mx-chain-core-go/data/transaction."
	logDisplayOwner    = "github.com/multiversx/mx-chain-go/node/external/logs.(*logsConverter).txLogToApiResource"
)

// Representations returns existing source shapes, not the selected DRWA
// public event/receipt catalogue. No native or display value is read.
func Representations() [3]Representation {
	return [3]Representation{
		{Log, transactionPackage + "Log", transactionPackage + "ApiLogs", logDisplayOwner, []Field{
			{"Address", "[]byte", "string", "bytes,1,opt,name=Address,proto3", "address", "string", "native-address-display"},
			{"Events", "[]*transaction.Event", "[]*transaction.Events", "bytes,2,rep,name=Events,proto3", "events", "array", "ordered-event-display"},
		}},
		{Event, transactionPackage + "Event", transactionPackage + "Events", logDisplayOwner, []Field{
			{"Address", "[]byte", "string", "bytes,1,opt,name=Address,proto3", "address", "string", "native-address-display"},
			{"Identifier", "[]byte", "string", "bytes,2,opt,name=Identifier,proto3", "identifier", "string", "byte-to-string"},
			{"Topics", "[][]byte", "[][]byte", "bytes,3,rep,name=Topics,proto3", "topics", "base64-array-or-null", "unchanged-ordered-byte-slices"},
			{"Data", "[]byte", "[]byte", "bytes,4,opt,name=Data,proto3", "data", "base64-string-or-null", "unchanged-bytes"},
			{"AdditionalData", "[][]byte", "[][]byte", "bytes,5,rep,name=AdditionalData,proto3", "additionalData", "base64-array-or-null", "unchanged-ordered-byte-slices"},
		}},
		{Receipt, "github.com/multiversx/mx-chain-core-go/data/receipt.Receipt", transactionPackage + "ApiReceipt", "github.com/multiversx/mx-chain-go/node/external/transactionAPI.(*txUnmarshaller).unmarshalReceipt", []Field{
			{"Value", "*big.Int", "*big.Int", "bytes,1,opt,name=Value,proto3,casttypewith=math/big.Int;github.com/multiversx/mx-chain-core-go/data.BigIntCaster", "value", "integer-or-null", "unchanged-big-int"},
			{"SndAddr", "[]byte", "string", "bytes,2,opt,name=SndAddr,proto3", "sender", "string", "native-address-display"},
			{"Data", "[]byte", "string", "bytes,3,opt,name=Data,proto3", "data,omitempty", "string", "byte-to-string"},
			{"TxHash", "[]byte", "string", "bytes,4,opt,name=TxHash,proto3", "txHash", "string", "lowercase-hex"},
		}},
	}
}

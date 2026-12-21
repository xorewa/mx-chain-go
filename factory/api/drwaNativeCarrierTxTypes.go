package api

import (
	"github.com/multiversx/mx-chain-go/process"
)

// drwaAPITxTypes gives the API's transaction-type labels the classifier the
// node's execution uses for a DRWA carrier's native delivery (owner entry
// 331, option C). The process components of an execution shard of a DRWA
// deployment wrap the API classifier; any other node keeps it unchanged.
func drwaAPITxTypes(processComponents interface{}, inner process.TxTypeHandler) (process.TxTypeHandler, error) {
	source, ok := processComponents.(interface {
		DRWANativeCarrierTxTypes(inner process.TxTypeHandler) (process.TxTypeHandler, error)
	})
	if !ok {
		return inner, nil
	}
	return source.DRWANativeCarrierTxTypes(inner)
}

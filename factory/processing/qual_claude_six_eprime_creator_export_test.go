package processing

import "github.com/multiversx/mx-chain-go/process"

// ClaudeSixEExecutionClassifier returns the execution classification the
// creator retained (owner entry 331, option E'), nil on a node without DRWA.
// TEST ONLY.
func ClaudeSixEExecutionClassifier(pcf *processComponentsFactory) process.TxTypeHandler {
	return pcf.drwaNativeCarrierTypes
}

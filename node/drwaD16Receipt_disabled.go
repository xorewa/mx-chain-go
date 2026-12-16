//go:build !drwa_d16_qualification || !linux

package node

// newD16ReceiptSink has no ordinary-path output or socket side effect.
func newD16ReceiptSink(_, _, _ string) func(string) error { return nil }

package processing

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// SYNTHETIC-FIXTURE: a fallible local codec cannot become a public receipt refusal.
func TestY05SyntheticProtectedReceiptMarshalFaultKeepsClassAndCause(t *testing.T) {
	h := blake2b.NewBlake2b()
	cause := errors.New("synthetic local receipt codec unavailable")
	forwarded := 0
	f := &nativeReceiptDurableForwarder{
		codec: &testscommon.MarshallerStub{MarshalCalled: func(interface{}) ([]byte, error) {
			return nil, vm.DRWALocalRecordFault("synthetic receipt codec", cause)
		}},
		hasher:  h,
		forward: x71ReceiptForwardFunc(func([]data.TransactionHandler, []byte) error { forwarded++; return nil }),
	}
	entry := &receipt.Receipt{Value: big.NewInt(0), SndAddr: bytes.Repeat([]byte{1}, 32), TxHash: h.Compute("original")}
	err := f.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash)
	if !errors.Is(err, cause) {
		t.Errorf("codec cause lost: %v", err)
	}
	if got := vm.ClassOfDRWAError(err); got != vm.DRWANodeLocal {
		t.Errorf("codec class: got %v, want node-local", got)
	}
	if forwarded != 0 {
		t.Errorf("failed codec forwarded %d receipts", forwarded)
	}
}

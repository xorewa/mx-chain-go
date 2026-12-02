package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
)

// NativeReceiptAllocation is the independent pre-funded reservation
// boundary. An installed implementation must prove the original's allocation
// before debit, consume it once under the native journal, and bind retention
// and rollback. The registration global budget is not a substitute.
type NativeReceiptClaim uint8

const (
	NativeReceiptClaimReserved NativeReceiptClaim = iota + 1
	// The existing original's retained receipt is authenticated by the owner.
	// It is not a missing or exhausted allocation.
	NativeReceiptClaimAlreadyRecorded
)

type NativeReceiptAllocation interface {
	IsInterfaceNil() bool
	// CheckPreFundedNativeReceipt is read-only. False means the original
	// has no available reservation (including replay/exhaustion); an error
	// is a failure of the reservation owner, not a transaction refusal.
	CheckPreFundedNativeReceipt(original, payer []byte, maxEncodedBytes uint64, coordinates SourceReceiptCoordinates) (bool, error)
	ClaimPreFundedNativeReceipt(original, payer []byte, encodedBytes uint64, coordinates SourceReceiptCoordinates) (NativeReceiptClaim, error)
}

type NativeReceiptForwarder interface {
	IsInterfaceNil() bool
	AddIntermediateTransactions([]data.TransactionHandler, []byte) error
}

// NativeLifecycleReceiptForwarder is a candidate native ReceiptBlock
// adapter. It produces a non-value receipt, not a cross-shard executable
// result, and never writes the accounts trie. The caller must install it
// only with a funded allocation and a strict durable block-receipt owner.
// The ordinary native postprocessor's best-effort persistence alone is
// insufficient for that production installation.
type NativeLifecycleReceiptForwarder struct {
	codec      *registrationRecords
	allocation NativeReceiptAllocation
	forward    NativeReceiptForwarder
}

func NewNativeLifecycleReceiptForwarder(marshaller marshal.Marshalizer, hasher hashing.Hasher, maxBytes int,
	allocation NativeReceiptAllocation, forward NativeReceiptForwarder) (*NativeLifecycleReceiptForwarder, error) {
	if check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() <= 0 || maxBytes <= 0 || check.IfNil(allocation) || check.IfNil(forward) {
		return nil, ErrSourceReceiptInvalid
	}
	return &NativeLifecycleReceiptForwarder{codec: &registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: maxBytes}, allocation: allocation, forward: forward}, nil
}

func (j *NativeLifecycleReceiptForwarder) IsInterfaceNil() bool { return j == nil }

// CheckNativeLifecycleReceipt requires capacity for the admitted maximum
// before the authenticated native operation can make its first write.
func (j *NativeLifecycleReceiptForwarder) CheckNativeLifecycleReceipt(original, payer []byte, coordinates SourceReceiptCoordinates) (bool, error) {
	if j == nil || len(original) != j.codec.hasher.Size() || len(payer) != len(core.SystemAccountAddress) || coordinates.Shard != core.MetachainShardId {
		return false, ErrSourceReceiptInvalid
	}
	return j.allocation.CheckPreFundedNativeReceipt(bytes.Clone(original), bytes.Clone(payer), uint64(j.codec.maxBytes), coordinates)
}

func (j *NativeLifecycleReceiptForwarder) RecordNativeLifecycleReceipt(r NativeLifecycleReceipt) error {
	if j == nil {
		return ErrSourceReceiptInvalid
	}
	raw, err := encodeNativeLifecycleReceipt(j.codec, r)
	if err != nil {
		return err
	}
	entry := &receipt.Receipt{Value: big.NewInt(0), SndAddr: bytes.Clone(r.Payer), TxHash: bytes.Clone(r.OriginalHash), Data: raw}
	encoded, err := j.codec.marshaller.Marshal(entry)
	if err != nil || len(encoded) > j.codec.maxBytes {
		return ErrSourceReceiptInvalid
	}
	// A refusal is represented by the native transaction result. Validate
	// the accounting above but do not claim, publish or retain a receipt;
	// an exhausted receipt allocation must not turn a refusal into a fault.
	if r.Refused {
		return nil
	}
	claim, err := j.allocation.ClaimPreFundedNativeReceipt(bytes.Clone(entry.TxHash), bytes.Clone(entry.SndAddr), uint64(len(encoded)), r.Coordinates)
	if err != nil {
		return err
	}
	if claim != NativeReceiptClaimReserved {
		return ErrSourceReceiptInvalid
	}
	return j.forward.AddIntermediateTransactions([]data.TransactionHandler{entry}, bytes.Clone(entry.TxHash))
}

// DecodeNativeLifecycleReceipt decodes exactly the versioned payload from a
// native non-value Receipt. This is a structural decoder, NOT a canonical
// membership or absence proof. A read-only consumer must obtain the entire
// committed ReceiptBlock and verify the original's receipt hash and block
// finality separately.
func (j *NativeLifecycleReceiptForwarder) DecodeNativeLifecycleReceipt(raw []byte) (*NativeLifecycleReceipt, error) {
	if j == nil {
		return nil, ErrSourceReceiptInvalid
	}
	return decodeNativeLifecycleReceiptEnvelope(j.codec, raw)
}

func decodeNativeLifecycleReceiptEnvelope(codec *registrationRecords, raw []byte) (*NativeLifecycleReceipt, error) {
	if len(raw) == 0 || len(raw) > codec.maxBytes {
		return nil, ErrSourceReceiptInvalid
	}
	entry := &receipt.Receipt{}
	if err := codec.marshaller.Unmarshal(entry, raw); err != nil || entry.Value == nil || entry.Value.Sign() != 0 {
		return nil, ErrSourceReceiptInvalid
	}
	canonical, err := codec.marshaller.Marshal(entry)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrSourceReceiptInvalid
	}
	r, err := decodeNativeLifecycleReceipt(codec, entry.TxHash, entry.Data)
	if err != nil || !bytes.Equal(r.Payer, entry.SndAddr) {
		return nil, ErrSourceReceiptInvalid
	}
	return r, nil
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
)

const nativeLifecycleReceiptTag = "DRWA/NATIVE_LIFECYCLE_RECEIPT/candidate1"

// NativeLifecycleReceipt is the original transaction's actual metachain
// execution accounting. It is one stage of the source receipt: ChargedGas is
// this stage's native fee gas, RefundGas is emitted or locally credited gas.
// NativeCompleted is the native no-more-action event, not a canonical DRWA
// source-completion assertion. In particular a cross-shard refund is not paid
// at this locus. The original source debit and remote refund credit must join
// independently before a final SourceReceipt may be asserted.
type NativeLifecycleReceipt struct {
	OriginalHash, Payer, RefundBeneficiary []byte
	ChargedGas, RefundGas                  uint64
	FeeAtomic, RefundAtomic                *big.Int
	Refused, NativeCompleted, LocalRefund  bool
	Coordinates                            SourceReceiptCoordinates
}

func encodeNativeLifecycleReceipt(codec *registrationRecords, r NativeLifecycleReceipt) ([]byte, error) {
	if len(r.OriginalHash) != codec.hasher.Size() || len(r.Payer) != len(core.SystemAccountAddress) ||
		r.Coordinates.Shard != core.MetachainShardId || r.FeeAtomic == nil || r.RefundAtomic == nil ||
		r.FeeAtomic.Sign() < 0 || r.RefundAtomic.Sign() < 0 ||
		(r.RefundAtomic.Sign() == 0 && (len(r.RefundBeneficiary) != 0 || r.LocalRefund)) ||
		(r.RefundAtomic.Sign() != 0 && (r.RefundGas == 0 || !bytes.Equal(r.Payer, r.RefundBeneficiary))) ||
		(r.Refused && (r.NativeCompleted || r.RefundGas != 0 || r.RefundAtomic.Sign() != 0)) {
		return nil, ErrSourceReceiptInvalid
	}
	var flags byte
	if r.Refused {
		flags |= 1
	}
	if r.NativeCompleted {
		flags |= 2
	}
	if r.LocalRefund {
		flags |= 4
	}
	gas := binary.BigEndian.AppendUint64(nil, r.ChargedGas)
	gas = binary.BigEndian.AppendUint64(gas, r.RefundGas)
	return codec.frameBatch(true, []byte(nativeLifecycleReceiptTag), r.OriginalHash, r.Payer, r.RefundBeneficiary,
		gas, r.FeeAtomic.Bytes(), r.RefundAtomic.Bytes(), []byte{flags}, r.Coordinates.appendTo(nil))
}

func decodeNativeLifecycleReceipt(codec *registrationRecords, original, raw []byte) (*NativeLifecycleReceipt, error) {
	f, err := codec.unframeBatch(true, raw, 9)
	if err != nil || !bytes.Equal(f[0], []byte(nativeLifecycleReceiptTag)) || !bytes.Equal(f[1], original) ||
		len(f[4]) != 16 || len(f[7]) != 1 || f[7][0]&^7 != 0 || len(f[8]) != 24 {
		return nil, ErrSourceReceiptInvalid
	}
	r := NativeLifecycleReceipt{OriginalHash: bytes.Clone(f[1]), Payer: bytes.Clone(f[2]), RefundBeneficiary: bytes.Clone(f[3]),
		ChargedGas: binary.BigEndian.Uint64(f[4]), RefundGas: binary.BigEndian.Uint64(f[4][8:]),
		FeeAtomic: new(big.Int).SetBytes(f[5]), RefundAtomic: new(big.Int).SetBytes(f[6]),
		Refused: f[7][0]&1 != 0, NativeCompleted: f[7][0]&2 != 0, LocalRefund: f[7][0]&4 != 0, Coordinates: sourceReceiptCoordinates(f[8])}
	canonical, err := encodeNativeLifecycleReceipt(codec, r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrSourceReceiptInvalid
	}
	return &r, nil
}

func (l *registrationNativeLease) DRWANativeAccountingEnabled() bool {
	if l == nil || l.candidate == nil || l.candidate.ingress == nil || l.frozen == nil {
		return false
	}
	f, _, _ := bytes.Cut(l.frozen.Data, []byte{'@'})
	return l.candidate.ingress.nativeLifecycleReceiptJournal != nil && vm.IsDRWALeaseOperation(string(f))
}

// NativeLifecycleReceiptJournal is the separate, pre-funded native block
// receipt owner. A configured implementation must retain the record under the
// original's already-reserved capacity, roll back with native block execution,
// and commit its authenticated payload durably. It must not write the account
// state root. The standard result cache and best-effort storage are not this
// contract.
type NativeLifecycleReceiptJournal interface {
	IsInterfaceNil() bool
	RecordNativeLifecycleReceipt(NativeLifecycleReceipt) error
}

// SetNativeLifecycleReceiptJournal is an installation-time handoff, not an
// operation-level input. Without the funded journal no receipt write runs.
func (g *RegistrationIngress) SetNativeLifecycleReceiptJournal(journal NativeLifecycleReceiptJournal) error {
	if g == nil || check.IfNil(journal) || g.nativeLifecycleReceiptJournal != nil {
		return ErrRegistrationIngress
	}
	g.nativeLifecycleReceiptJournal = journal
	return nil
}

// RecordDRWANativeAccounting receives only the physical processor's actual
// accounting after it has performed native credit/output processing. The
// originating lease validates the original and block before forwarding facts
// to the optional separate block-receipt journal.
func (l *registrationNativeLease) RecordDRWANativeAccounting(a vm.DRWANativeAccounting) error {
	if !l.DRWANativeAccountingEnabled() {
		return ErrSourceReceiptInvalid
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	if err := l.check(func() error {
		if !l.verified || !bytes.Equal(a.OriginalHash, l.hash) {
			return ErrSourceReceiptInvalid
		}
		return nil
	}); err != nil {
		return err
	}
	if a.FeeAtomic == nil || a.RefundAtomic == nil {
		return ErrSourceReceiptInvalid
	}
	g := l.candidate.ingress
	shard, epoch, nonce, round, err := l.context.ExecutionCoordinates()
	if err != nil || shard != core.MetachainShardId {
		return ErrSourceReceiptInvalid
	}
	return g.nativeLifecycleReceiptJournal.RecordNativeLifecycleReceipt(NativeLifecycleReceipt{
		OriginalHash: bytes.Clone(l.hash), Payer: bytes.Clone(l.frozen.SndAddr),
		RefundBeneficiary: bytes.Clone(a.RefundBeneficiary), ChargedGas: a.ChargedGas, RefundGas: a.RefundGas,
		FeeAtomic: new(big.Int).Set(a.FeeAtomic), RefundAtomic: new(big.Int).Set(a.RefundAtomic), Refused: a.Refused,
		NativeCompleted: a.NativeCompleted, LocalRefund: a.LocalRefund,
		Coordinates: SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}})

}

// CanonicalLifecycleReceipt is bound to a verified native state proof.
type CanonicalLifecycleReceipt struct {
	record *NativeLifecycleReceipt
	origin []byte
	asOf   SourceReceiptCoordinates
}

// Snapshot detaches the record and its authenticated read coordinates.
func (r *CanonicalLifecycleReceipt) Snapshot() (NativeLifecycleReceipt, []byte, SourceReceiptCoordinates) {
	if r == nil || r.record == nil {
		return NativeLifecycleReceipt{}, nil, SourceReceiptCoordinates{}
	}
	v := *r.record
	v.OriginalHash, v.Payer, v.RefundBeneficiary = bytes.Clone(v.OriginalHash), bytes.Clone(v.Payer), bytes.Clone(v.RefundBeneficiary)
	v.FeeAtomic, v.RefundAtomic = new(big.Int).Set(v.FeeAtomic), new(big.Int).Set(v.RefundAtomic)
	return v, bytes.Clone(r.origin), r.asOf
}

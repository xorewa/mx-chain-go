package vm

import "math/big"

// DRWANativeAccounting reports the original operation's actual native
// metachain fee and refund result. A remote refund is emitted, not credited;
// native completion is not proof of source-side completion or final gas of a
// carried effect. The transport is scoped to the existing native call lease.
type DRWANativeAccounting struct {
	OriginalHash                          []byte
	ChargedGas, RefundGas                 uint64
	FeeAtomic, RefundAtomic               *big.Int
	RefundBeneficiary, RefundSCRHash      []byte
	Refused, NativeCompleted, LocalRefund bool
}

type DRWANativeAccountingLease interface {
	DRWANativeAccountingEnabled() bool
	RecordDRWANativeAccounting(DRWANativeAccounting) error
}

type DRWANativeAccountingExecutor interface {
	DRWANativeAccountingEnabled(DRWANativeCallHandoff) bool
	RecordDRWANativeAccounting(DRWANativeCallHandoff, DRWANativeAccounting) error
}

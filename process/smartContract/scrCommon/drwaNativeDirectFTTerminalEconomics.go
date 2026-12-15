package scrCommon

import "math/big"

// NativeDirectFTTerminalEconomics is the actual source-result observation
// returned to the installed V2 fee and gas owners.
type NativeDirectFTTerminalEconomics struct {
	OriginalHash, ResultHash, Payer                    []byte
	ChargedGas, RefundGas, DestinationGas, TerminalGas uint64
	OriginEpoch                                        uint32
	FeeAtomic, RefundAtomic                            *big.Int
}

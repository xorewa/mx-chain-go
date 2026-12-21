package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
)

// SelectEmergencySyntheticSignedPayer derives the in-process C9 payer from
// the native-validated direct original. It selects an address only: signature
// authentication does not prove source-shard fee/nonce debit, execution, or
// canonical finality. Those remain separate fail-closed ingress requirements.
func SelectEmergencySyntheticSignedPayer(source nativeValidation.NativeValidationSource,
	original *nativeTx.Transaction) ([]byte, error) {
	if original == nil || original.Value == nil || original.Value.Sign() != 0 ||
		len(original.RelayerAddr) != 0 || len(original.RelayerSignature) != 0 ||
		!bytes.Equal(original.RcvAddr, core.ESDTSCAddress) ||
		!bytes.HasPrefix(original.Data, []byte(EmergencyStageFunctionName+"@")) ||
		len(original.SndAddr) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(original.SndAddr) {
		return nil, ErrEmergencyHead
	}
	auth, err := nativeValidation.AuthenticateLeaseOriginal(source, original)
	if err != nil || auth == nil || auth.Relayed() {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return bytes.Clone(original.SndAddr), nil
}

// BindEmergencySyntheticSignedPayer copies an otherwise complete selected
// route and fills its payer only from the checked original. A conflicting
// caller-supplied payer is refused. This does not install an original source
// or turn the selection into evidence of payment or an authentic head.
func BindEmergencySyntheticSignedPayer(selected *EmergencyRouteSelection,
	source nativeValidation.NativeValidationSource, original *nativeTx.Transaction) (*EmergencyRouteSelection, error) {
	if selected == nil {
		return nil, ErrEmergencyHead
	}
	payer, err := SelectEmergencySyntheticSignedPayer(source, original)
	if err != nil || (len(selected.Payer) != 0 && !bytes.Equal(selected.Payer, payer)) {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	bound := CloneEmergencyRouteSelection(selected)
	bound.Payer = payer
	return bound, nil
}

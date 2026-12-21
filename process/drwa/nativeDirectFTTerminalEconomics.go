package drwa

import (
	"bytes"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
)

// settleNativeDirectFTTerminalEconomics runs after the exact canonical result
// has applied value and closed the funded effect, but before the same source
// journal can return success. The native V2 economics owner quotes the pinned
// original's processing fee. This owner credits the local payer and verifies
// its account readback before publishing definitive gas facts in the receipt.
func (o *NativeDirectHolderOwner) settleNativeDirectFTTerminalEconomics(op *rollbackOperation,
	receipts *sourceReceiptRecords, source *directFTSourceRecord, original *nativeTx.Transaction,
	result *smartContractResult.SmartContractResult, resultHash []byte, target SourceReceiptCoordinates,
	quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*NativeDirectFTTerminalEconomics, error) {
	if o == nil || o.args.Setup == nil || op == nil || op.owner == nil || receipts == nil || source == nil ||
		original == nil || result == nil || quote == nil ||
		len(resultHash) != o.args.Setup.codec.hasher.Size() ||
		target.Shard == source.origin.Shard ||
		target.Shard != o.args.Setup.args.Coordinator.ComputeId(source.destination) ||
		!bytes.Equal(source.roles.FeePayer, original.SndAddr) || source.roles.Guarded || source.roles.Relayed {
		return nil, errValueEffectCompletion
	}
	price := CarrierPrice{Destination: source.destinationGas, Success: source.successGas,
		Refund: source.refundGas, Completion: source.completionGas}
	leg, err := carrierLegGas(price)
	if err != nil || leg == 0 || leg >= original.GasLimit || price.Destination == 0 ||
		price.Completion == 0 || price.Destination > math.MaxUint64-result.GasLimit ||
		result.GasLimit == 0 || price.Destination+result.GasLimit > leg {
		return nil, keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	name, _, _ := bytes.Cut(result.Data, []byte{'@'})
	if (string(name) == directFTSettlementResult && result.GasLimit != price.Success+price.Completion) ||
		(string(name) == directFTRefundResult && result.GasLimit != price.Refund+price.Completion) {
		return nil, errValueEffectCompletion
	}
	refundGas := leg - price.Destination - result.GasLimit
	var feeAtomic, refundAtomic *big.Int
	err = verifyReadOnlyNativeState(op.owner.stores, func() error {
		var e error
		feeAtomic, refundAtomic, e = quote(original, source.origin.Epoch, price.Destination,
			result.GasLimit, refundGas)
		return e
	}, errValueEffectCompletion)
	if err != nil || feeAtomic == nil || refundAtomic == nil || feeAtomic.Sign() <= 0 ||
		refundAtomic.Sign() < 0 || (refundGas == 0) != (refundAtomic.Sign() == 0) {
		return nil, keepNodeLocalFault(err, errValueEffectCompletion)
	}
	beneficiary := make([]byte, len(source.roles.FeePayer))
	if refundGas != 0 {
		beneficiary = bytes.Clone(source.roles.FeePayer)
	}
	accounts := o.args.Setup.args.Accounts
	err = op.withWrite(op.owner, accounts, func() error {
		account, e := accounts.GetExistingAccount(source.roles.FeePayer)
		if e != nil {
			return e
		}
		payer, ok := account.(state.UserAccountHandler)
		if !ok || payer == nil || payer.GetBalance() == nil ||
			!bytes.Equal(payer.AddressBytes(), source.roles.FeePayer) {
			return errValueEffectCompletion
		}
		before := new(big.Int).Set(payer.GetBalance())
		if refundGas != 0 {
			if e = payer.AddToBalance(refundAtomic); e != nil {
				return e
			}
			if e = accounts.SaveAccount(payer); e != nil {
				return e
			}
		}
		readback, e := accounts.GetExistingAccount(source.roles.FeePayer)
		if e != nil {
			return e
		}
		actual, ok := readback.(state.UserAccountHandler)
		if !ok || actual == nil || actual.GetBalance() == nil ||
			actual.GetBalance().Cmp(new(big.Int).Add(before, refundAtomic)) != 0 {
			return errValueEffectCompletion
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	current, err := receipts.readLocal(source.roles.OriginalHash)
	if err != nil || current == nil || !current.SourceFeeKnown || !current.Completed || current.GasFinal ||
		current.RefundKnown || !bytes.Equal(current.Payer, source.roles.FeePayer) {
		return nil, keepNodeLocalFault(err, ErrSourceReceiptInvalid)
	}
	next := *current
	next.ChargedGas = original.GasLimit - refundGas
	next.RefundedGas, next.RefundBeneficiary = refundGas, beneficiary
	next.TerminalHash, next.Target = bytes.Clone(resultHash), target
	next.GasFinal, next.RefundKnown = true, true
	if err = receipts.write(op, next); err != nil {
		return nil, err
	}
	return &NativeDirectFTTerminalEconomics{OriginalHash: bytes.Clone(source.roles.OriginalHash),
		ResultHash: bytes.Clone(resultHash), Payer: bytes.Clone(source.roles.FeePayer),
		ChargedGas: next.ChargedGas, RefundGas: refundGas, DestinationGas: price.Destination,
		TerminalGas: result.GasLimit,
		OriginEpoch: source.origin.Epoch, FeeAtomic: new(big.Int).Set(feeAtomic),
		RefundAtomic: new(big.Int).Set(refundAtomic)}, nil
}

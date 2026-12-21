package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// executeNativeDirectFTRecipientCredit is the receiver half of the original
// native transfer/position writer. It is not a terminal result owner. Its
// caller must be the original recipient application, with an independently
// admitted destination operation and its actual policy gate. No instance or
// default application is installed while the P6 terminal contract is absent.
func (o *NativeDirectHolderOwner) executeNativeDirectFTRecipientCredit(op *rollbackOperation, reader *setupLocalStateReader,
	selected nativeValueOriginal, effect *recipientSourceEffectBinding, input *vmcommon.ContractCallInput,
	binding positionTransferBinding, policy vmcommon.ESDTTransferGate) (*vmcommon.VMOutput, error) {
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || check.IfNil(o.args.Current) ||
		op == nil || reader == nil || reader.current == nil || reader.setup != o.args.Setup ||
		reader.current.boundary != op.owner || effect == nil || effect.item == nil || effect.record == nil ||
		effect.record.quantity == nil || selected.header == nil || selected.function != core.BuiltInFunctionESDTTransfer ||
		len(selected.arguments) != 2 || input == nil || input.Function != selected.function ||
		len(input.Arguments) != 2 || !bytes.Equal(input.Arguments[0], selected.token) ||
		!bytes.Equal(input.Arguments[0], selected.arguments[0]) || !bytes.Equal(input.Arguments[1], selected.arguments[1]) ||
		!bytes.Equal(binding.token, selected.token) || check.IfNil(policy) {
		return nil, errDirectHolderRoute
	}
	m := effect.item.membership
	if m == nil || m.original == nil || m.owner != o.args.Holder.inputs().finality ||
		checkNativeValueOriginalShape(m.original, input) != nil ||
		!bytes.Equal(input.CurrentTxHash, m.originalHash) || !bytes.Equal(input.OriginalTxHash, m.originalHash) ||
		!bytes.Equal(input.PrevTxHash, m.originalHash) || !bytes.Equal(input.OriginalCallerAddr, effect.roles.Sender) ||
		!bytes.Equal(input.CallerAddr, effect.roles.Sender) || !bytes.Equal(input.RecipientAddr, selected.destination) ||
		!bytes.Equal(input.TxGuardian, effect.roles.Guardian) || !bytes.Equal(input.RelayerAddr, effect.roles.Relayer) ||
		input.GasProvided == 0 || input.GasProvided > effect.fundingContext.destination ||
		effect.record.quantity.Cmp(new(big.Int).SetBytes(input.Arguments[1])) != 0 ||
		!m.bindsSourceEffect(effect, selected.token, selected.destination, o.args.Source,
			o.args.Setup.codec, o.args.Setup.args.Effects, o.args.ValueFunding) {
		return nil, errDirectHolderRoute
	}
	coordinator := reader.current.coordinator
	if coordinator.SelfId() != m.consumer || coordinator.ComputeId(input.CallerAddr) != m.producer ||
		m.producer == m.consumer || coordinator.ComputeId(input.RecipientAddr) != m.consumer {
		return nil, errDirectHolderRoute
	}
	// The input must already carry the actual independently admitted native
	// destination work budget. The original transaction's gas limit, or the
	// stored price alone, is not proof of remaining native resources.
	// Only the local recipient account is consulted. No source account,
	// nonce, payment or guardian eligibility is reconstructed on this shard.
	err := op.withWrite(reader.current.boundary, o.args.Setup.args.Accounts, func() error {
		return verifyReadOnlyNativeState(reader.current.boundary.stores, func() error {
			actual, err := o.args.Current.CurrentDirectPositionBinding(selected.header, bytes.Clone(selected.token))
			if err != nil {
				return err
			}
			if actual.epoch != binding.epoch || !bytes.Equal(actual.token, binding.token) ||
				!bytes.Equal(actual.cebHash, binding.cebHash) || actual.maxLegs != binding.maxLegs ||
				actual.maxKeys != binding.maxKeys || !validWriteLeafVersion(actual.leafVersion) ||
				binding.leafVersion == nil || *actual.leafVersion != *binding.leafVersion {
				return errDirectHolderRoute
			}
			return directEOA(o.args.Setup.args.Accounts, input.RecipientAddr)
		}, errDirectHolderRoute)
	})
	if err != nil {
		return nil, err
	}
	builtins := o.args.Builtins
	builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
	native, err := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
		func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &directHolderPayability{o.args.Payable, bytes.Clone(input.CallerAddr), bytes.Clone(input.RecipientAddr)}, nil
		})
	if err != nil {
		return nil, err
	}
	native.captureRecipientFailure = true
	output, _, err := native.executeOwnedPositionRoute(op, reader, selected.header, input, policy,
		resolveDirectFTRecipientAccounts, binding, false, true, nil)
	if err != nil {
		return output, err
	}
	err = op.withWrite(reader.current.boundary, o.args.Setup.args.Accounts, func() error {
		if plainFTNativeOutput(output, input.GasProvided) {
			return nil
		}
		// The local native credit cannot manufacture a carrier or claim a
		// refund. The original recipient terminal owner remains responsible
		// for its independently admitted outcome and native publication.
		return vm.DRWAConfigFault("invariant: executeNativeDirectFTRecipientCredit")
	})
	if err != nil {
		return output, err
	}
	return output, nil
}

func resolveDirectFTRecipientAccounts(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
	guarded, ok := accounts.(*routeNativeAccounts)
	if !ok || guarded == nil || guarded.guard == nil || guarded.guard.closed || input == nil ||
		input.Function != core.BuiltInFunctionESDTTransfer || bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		return nil, nil, errDirectHolderRoute
	}
	recipient, err := resolveDirectHolderAccount(guarded, input.RecipientAddr)
	if err != nil {
		return nil, nil, err
	}
	// The native operation independently binds a nil remote source and
	// an exact local recipient before it can execute its native credit.
	return nil, recipient, nil
}

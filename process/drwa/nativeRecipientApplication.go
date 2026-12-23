package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Only the existing holder route policy owner can supply the independent
// destination restrictions (capability/Normal plane/fence/A/B/D4/E1).
// The concrete policy must use the authenticated source effect rather than
// remote account reads or a reconstructed source authorization.
type nativeRecipientRoutePolicyOwner interface {
	VerifyNativeRecipientRestrictions(*HeaderTimeContext, positionTransferBinding, *recipientSourceEffectBinding) error
}

// ErrNativeRecipientDenied is returned only after a canonical, current
// recipient policy has made a negative decision. Unavailable evidence,
// missing owners and state errors must keep their own errors and remain
// pending; a negative decision alone can produce a full return.
var ErrNativeRecipientDenied = fmt.Errorf("DRWA recipient policy denied")

// nativeRecipientCurrentBinding is the destination's current committed CEB
// and complete dependency commitment, not the source block's epoch.
type nativeRecipientCurrentBinding struct {
	epoch              uint64
	hash, dependencies []byte
	position           positionTransferBinding
}

// NativeDirectFTDestinationFailure is produced only after a non-OK native
// recipient output and a successful rollback of that original application.
// It is not a return carrier; the result producer must reauthenticate the
// original/effect and obtain the one baseline return before publication.
type NativeDirectFTDestinationFailure struct {
	originalHash []byte
	output       *vmcommon.VMOutput
	cause        error
	used         atomic.Bool
}

func (f *NativeDirectFTDestinationFailure) Error() string {
	return fmt.Sprintf("DRWA destination denied: %v", f.cause)
}
func (f *NativeDirectFTDestinationFailure) Unwrap() error                            { return f.cause }
func (f *NativeDirectFTDestinationFailure) IsNativeDirectFTDestinationFailure() bool { return f != nil }
func (f *NativeDirectFTDestinationFailure) ReturnCode() vmcommon.ReturnCode {
	if f == nil || f.output == nil {
		return vmcommon.ExecutionFailed
	}
	return f.output.ReturnCode
}

// ExecuteDestinationSettlement is the original recipient application boundary.
// Only the approved plain remote shape can reach the existing native credit
// and sole success result owner; all actual resource, policy and source
// evidence dependencies remain mandatory. No source payment or nonce runs
// here. Publication is the last action of the same original native rollback.
func (o *NativeDirectHolderOwner) ExecuteDestinationSettlement(tx *nativeTx.Transaction, originalHash []byte,
	input *vmcommon.ContractCallInput, reserved uint64,
	resultOwner func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || resultOwner == nil || publish == nil {
		return nil, vm.DRWAConfigFault("ExecuteDestinationSettlement")
	}
	accounts := o.args.Setup.args.Accounts
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{accounts}, nativeOwned: true}
	var output *vmcommon.VMOutput
	var nativeFailure *vmcommon.VMOutput
	err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var selected nativeValueOriginal
		var effect *recipientSourceEffectBinding
		e := op.withWrite(boundary, accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var err error
				selected, effect, err = o.authenticateDestinationOriginal(tx, originalHash, input)
				return err
			}, errDirectHolderRoute)
		})
		if e != nil {
			return nil, e
		}
		// Authenticate the original before checking unavailable dependencies.
		// No guarded/relayed original is admitted by owner215's P6 direction.
		if effect == nil || effect.record == nil || effect.roles.Guarded || effect.roles.Relayed || reserved == 0 ||
			check.IfNil(o.args.Current) || check.IfNil(o.args.RecipientResources) {
			return nil, vm.DRWAConfigFault("ExecuteDestinationSettlement")
		}
		policy := o.args.Holder.NativeHolderPolicy()
		if check.IfNil(policy) || check.IfNil(policy.route) {
			return nil, vm.DRWAConfigFault("ExecuteDestinationSettlement")
		}
		_, ok := policy.route.(nativeRecipientRoutePolicyOwner)
		if !ok {
			return nil, vm.DRWAConfigFault("ExecuteDestinationSettlement")
		}
		_, reader, local, e := o.args.Setup.localStateInBoundary(boundary, o.args.Current)
		if e != nil {
			return nil, vm.DRWAKeepClass(e, e)
		}
		if !policy.ownsOriginalLifecycle(reader) {
			return nil, vm.DRWAConfigFault("ExecuteDestinationSettlement")
		}
		current, e := o.recipientCurrentBinding(op, reader, selected)
		if e != nil {
			return nil, e
		}
		if e = checkOwnedNativeDestinationHolderFactors(op, reader, selected.header, selected.token,
			current.epoch, current.hash, current.dependencies, selected.destination, policy); e != nil {
			return nil, e
		}
		gate := &nativeRecipientSettlementGate{selected: selected, effect: effect, current: current, policy: policy, reader: reader}
		if e = op.withWrite(boundary, accounts, func() error {
			return gate.verifyRestrictions()
		}); e != nil {
			if errors.Is(e, ErrNativeRecipientDenied) {
				nativeFailure = &vmcommon.VMOutput{ReturnCode: vmcommon.UserError,
					ReturnMessage: "DRWA recipient denied"}
			}
			return nil, e
		}
		var result *smartContractResult.SmartContractResult
		var actualGas uint64
		output, result, actualGas, e = o.executeNativeDirectFTRecipientSettlement(op, local, selected, effect, input,
			current.position, gate, o.args.RecipientResources, reserved, resultOwner)
		if e != nil {
			if output != nil && output.ReturnCode != vmcommon.Ok {
				nativeFailure = &vmcommon.VMOutput{ReturnCode: output.ReturnCode,
					ReturnMessage: output.ReturnMessage, GasRemaining: output.GasRemaining}
			}
			return nil, e
		}
		if e = checkOwnedNativeDestinationHolderFactors(op, reader, selected.header, selected.token,
			current.epoch, current.hash, current.dependencies, selected.destination, policy); e != nil {
			return nil, e
		}
		post, e := o.recipientCurrentBinding(op, reader, selected)
		if e != nil {
			return nil, vm.DRWAKeepClass(e, e)
		}
		if !sameRecipientCurrentBinding(current, post) {
			return nil, vm.DRWAContextChanged(errCurrentLocalDependency)
		}
		e = op.withWrite(boundary, accounts, func() error {
			if e := gate.verifyRestrictions(); e != nil {
				return e
			}
			if result == nil || actualGas != effect.record.destinationGas || !plainFTNativeOutput(output, actualGas) {
				return errValueEffectCompletion
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
		// The V2 owner alone publishes the real native result and native
		// accounting. No subsequent state write or result is produced here.
		if e = op.withWrite(boundary, accounts, func() error {
			return publish(output, result, actualGas, effect.record.origin.Epoch)
		}); e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		if nativeFailure != nil && boundary.failure == nil {
			return nil, &NativeDirectFTDestinationFailure{originalHash: bytes.Clone(originalHash),
				output: nativeFailure, cause: err}
		}
		return nil, vm.DRWAKeepClass(err, err)
	}
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return nil, vm.DRWAConfigFault("invariant: ExecuteDestinationSettlement")
	}
	return output, nil
}

func (o *NativeDirectHolderOwner) recipientCurrentBinding(op *rollbackOperation, reader *currentLifecycleReader,
	selected nativeValueOriginal) (nativeRecipientCurrentBinding, error) {
	var current nativeRecipientCurrentBinding
	err := op.withWrite(reader.boundary, o.args.Setup.args.Accounts, func() error {
		return verifyReadOnlyNativeState(reader.boundary.stores, func() error {
			if e := directEOA(o.args.Setup.args.Accounts, selected.destination); e != nil {
				if errors.Is(e, state.ErrAccNotFound) {
					return vm.DRWALocalRecordFault("recipient account unavailable", e)
				}
				return e
			}
			var e error
			current.epoch, current.hash, e = currentNativeValueBinding(reader, selected.token)
			if e != nil {
				return e
			}
			hash, dependencies, e := o.args.Holder.args.Dependencies.VerifyCurrentEpoch(selected.token, current.epoch)
			if e != nil {
				return errors.Join(errCurrentLocalDependency, vm.DRWAKeepClass(e, e))
			}
			if !bytes.Equal(hash, current.hash) {
				return errCurrentLocalDependency
			}
			current.hash = bytes.Clone(current.hash)
			current.dependencies = bytes.Clone(dependencies)
			current.position, e = o.args.Current.CurrentDirectPositionBinding(selected.header, bytes.Clone(selected.token))
			if e != nil {
				return errors.Join(errDirectHolderRoute, vm.DRWAKeepClass(e, e))
			}
			if current.position.epoch != current.epoch || !bytes.Equal(current.position.cebHash, current.hash) ||
				!bytes.Equal(current.position.token, selected.token) {
				return errDirectHolderRoute
			}
			current.position = cloneDirectBinding(current.position)
			return nil
		}, errDirectHolderRoute)
	})
	return current, err
}

func sameRecipientCurrentBinding(a, b nativeRecipientCurrentBinding) bool {
	return a.epoch == b.epoch && bytes.Equal(a.hash, b.hash) && bytes.Equal(a.dependencies, b.dependencies) &&
		a.position.epoch == b.position.epoch && bytes.Equal(a.position.token, b.position.token) &&
		bytes.Equal(a.position.cebHash, b.position.cebHash) && a.position.maxKeys == b.position.maxKeys &&
		a.position.maxLegs == b.position.maxLegs && a.position.leafVersion != nil && b.position.leafVersion != nil &&
		*a.position.leafVersion == *b.position.leafVersion
}

// nativeRecipientSettlementGate is operation-local. The existing native
// transfer parser must present the exact authenticated original leg; the
// installed current policy owner supplies all independent restrictions.
// No remote account or source guardian state is loaded on this shard.
type nativeRecipientSettlementGate struct {
	selected nativeValueOriginal
	effect   *recipientSourceEffectBinding
	current  nativeRecipientCurrentBinding
	policy   *NativeHolderPolicy
	reader   *currentLifecycleReader
}

func (g *nativeRecipientSettlementGate) IsInterfaceNil() bool { return g == nil }

func (g *nativeRecipientSettlementGate) Classify(function string, ids [][]byte) (bool, error) {
	if g == nil || function != core.BuiltInFunctionESDTTransfer || len(ids) != 1 || !bytes.Equal(ids[0], g.selected.token) {
		return false, errDirectHolderRoute
	}
	return true, nil
}

func (g *nativeRecipientSettlementGate) CheckTransfer(function string, source []byte, parsed *vmcommon.ParsedESDTTransfers,
	_ *vmcommon.ContractCallInput) error {
	if g == nil || g.effect == nil || g.effect.record == nil || g.effect.record.quantity == nil ||
		function != core.BuiltInFunctionESDTTransfer || parsed == nil || parsed.CallFunction != "" || len(parsed.CallArgs) != 0 ||
		len(parsed.ESDTTransfers) != 1 || !bytes.Equal(source, g.effect.roles.Sender) ||
		!bytes.Equal(parsed.RcvAddr, g.selected.destination) {
		return errDirectHolderRoute
	}
	leg := parsed.ESDTTransfers[0]
	if leg == nil || !bytes.Equal(leg.ESDTTokenName, g.selected.token) || leg.ESDTTokenNonce != 0 ||
		leg.ESDTTokenType != uint32(core.Fungible) || leg.ESDTValue == nil || leg.ESDTValue.Cmp(g.effect.record.quantity) != 0 {
		return errDirectHolderRoute
	}
	// The native position owner already holds its lifecycle read here.
	// Do not nest another header acquisition inside the native transfer.
	return verifyReadOnlyNativeState(g.reader.boundary.stores, func() error {
		return g.verifyOwnedRestrictions()
	}, errDirectHolderRoute)
}

func (g *nativeRecipientSettlementGate) verifyOwnedRestrictions() error {
	if g == nil || g.policy == nil || g.effect == nil ||
		!bytes.Equal(g.effect.destination, g.selected.destination) || !bytes.Equal(g.effect.identity.token, g.selected.token) {
		return errDirectHolderRoute
	}
	return g.policy.VerifyNativeRecipientRestrictions(g.reader, g.selected.header, g.current, g.effect)
}

func (g *nativeRecipientSettlementGate) verifyRestrictions() error {
	if g == nil || g.policy == nil || g.reader == nil {
		return errDirectHolderRoute
	}
	return verifyReadOnlyNativeState(g.reader.boundary.stores, func() error {
		return g.policy.withDirectCurrentOn(g.reader, g.selected.header, g.current.position, func() error {
			return g.verifyOwnedRestrictions()
		})
	}, errDirectHolderRoute)
}

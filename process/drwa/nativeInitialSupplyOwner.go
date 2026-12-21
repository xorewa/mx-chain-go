package drwa

import (
	"bytes"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeInitialSupplyIngress is the owning protected DRWASupplyChange
// decoder and verifier, not an ordinary local-mint parser. Its verified
// context joins the exact native original to the existing private supply
// body, native inner invocation, current policy and independent certificates.
// There is no default decoder or accepting constructor.
type nativeInitialSupplyIngress interface {
	InitialSupplyResources(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization, [2]int) (nativeInitialSupplyResources, error)
	VerifiedInitialSupply(*HeaderTimeContext, *nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization, *vmcommon.ContractCallInput, initialSupplyPhysicalLimits) (nativeInitialSupply, error)
	IsInterfaceNil() bool
}

type nativeInitialSupply struct {
	body      supplyActionBody
	inner     *vmcommon.ContractCallInput
	policy    supplyActionPolicyReader
	programme supplyProgrammePolicyOwner
	pa, sa    supplyActionCertificate
}

// executeInitialSetupSupply is the source owner for the first regulated FT
// issuance only. It must be invoked by the protected original owner after
// its native authentication/payment/nonce handling; it does not register an
// outer operation or decode one using a guessed physical format.
func (o *NativeDirectHolderOwner) executeInitialSetupSupply(tx *nativeTx.Transaction, auth *nativeValidation.LeaseOriginalAuthentication, outer *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if o == nil || tx == nil || auth == nil || check.IfNil(o.initialSupply) || tx.Value == nil ||
		tx.Value.Sign() != 0 || !bytes.Equal(tx.SndAddr, tx.RcvAddr) ||
		checkNativeValueOriginalShape(tx, outer) != nil || !sameNativeOriginalRelayer(tx, outer, auth) ||
		!bytes.Equal(outer.CurrentTxHash, auth.Hash()) || !bytes.Equal(outer.OriginalTxHash, auth.Hash()) ||
		!bytes.Equal(outer.PrevTxHash, auth.Hash()) || !bytes.Equal(outer.TxGuardian, tx.GuardianAddr) ||
		(len(outer.OriginalCallerAddr) != 0 && !bytes.Equal(outer.OriginalCallerAddr, tx.SndAddr)) {
		return nil, errSupplyAccounting
	}
	setup := o.args.Setup
	coordinator := setup.args.Coordinator
	source := auth.NativeSourceAuthorization()
	if !source.MatchesOriginal(tx, coordinator.SelfId()) || coordinator.ComputeId(tx.SndAddr) != coordinator.SelfId() {
		return nil, errSupplyAccounting
	}
	name, arguments, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil || name != NativeInitialSupplyFunctionName || outer.Function != name || len(arguments) != 2 || !slices.EqualFunc(arguments, outer.Arguments, bytes.Equal) {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	header, err := setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return nil, err
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	if err != nil || !o.args.EnforcedAt(epoch, round) {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{setup.args.Accounts}, nativeOwned: true}
	var output *vmcommon.VMOutput
	err = boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var plan nativeInitialSupply
		provided := outer.GasProvided
		var remainingGas, gateGas uint64
		encoded, e := o.args.Source.ProtoMarshalizer.Marshal(tx)
		if e != nil {
			return nil, e
		}
		frozen := &nativeTx.Transaction{}
		if e = o.args.Source.ProtoMarshalizer.Unmarshal(frozen, encoded); e != nil {
			return nil, e
		}
		if !source.MatchesOriginal(frozen, coordinator.SelfId()) {
			return nil, errSupplyAccounting
		}
		e = operation.withWrite(boundary, setup.args.Accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				resources, e := o.initialSupply.InitialSupplyResources(header, source, [2]int{len(arguments[0]), len(arguments[1])})
				if e != nil {
					return e
				}
				// Reserve the entire selected protected gate charge before
				// certificate decoding or native effects. The original native
				// owner already paid/handled the nonce; this is only a work
				// partition within that original's available gas.
				gateGas = resources.gateGas
				remainingGas, e = resources.remainingGas(provided)
				if e != nil {
					return e
				}
				limits := resources.limits
				decoded, e := decodeFirstSupplyPhysical(setup.codec, arguments, limits)
				if e != nil {
					return e
				}
				plan, e = o.initialSupply.VerifiedInitialSupply(header, frozen, source, outer, limits)
				if e != nil {
					return e
				}
				return matchFirstSupplyPhysical(setup.codec, arguments[0], decoded, plan, limits)
			}, errSupplyAccounting)
		})
		if e != nil {
			return nil, e
		}
		if !source.MatchesOriginal(tx, coordinator.SelfId()) || !source.MatchesOriginal(frozen, coordinator.SelfId()) {
			return nil, errSupplyAccounting
		}
		body, inner := plan.body, plan.inner
		if body.class != supplyOrdinaryIncrease || body.function != core.BuiltInFunctionESDTLocalMint ||
			body.family != uint32(core.Fungible) || body.actionNonce != 0 || body.nonce != 0 ||
			!bytes.Equal(body.origin, tx.SndAddr) || inner == nil || inner.Function != body.function ||
			!bytes.Equal(inner.CallerAddr, tx.SndAddr) || !bytes.Equal(inner.RecipientAddr, tx.SndAddr) ||
			!bytes.Equal(inner.CurrentTxHash, auth.Hash()) || !bytes.Equal(inner.OriginalTxHash, auth.Hash()) ||
			!bytes.Equal(inner.PrevTxHash, auth.Hash()) || !bytes.Equal(inner.TxGuardian, tx.GuardianAddr) ||
			(len(inner.OriginalCallerAddr) != 0 && !bytes.Equal(inner.OriginalCallerAddr, tx.SndAddr)) ||
			!sameNativeOriginalRelayer(tx, inner, auth) || inner.GasPrice != tx.GasPrice || inner.GasProvided != outer.GasProvided ||
			check.IfNil(plan.policy) || check.IfNil(plan.programme) {
			return nil, errSupplyAccounting
		}
		// The sole native mint receives only the remaining original gas;
		// its own intrinsic charge and the original V2 fee/refund remain
		// owned by their existing paths. No charge is added to a payer.
		inner = cloneDirectInput(inner)
		inner.GasProvided = remainingGas
		// Native initialization identity is checked against the real local
		// zero records and readiness item, not a continuing-state substitute.
		initial := &setupShardHost{setup: setup, token: bytes.Clone(body.token), epoch: body.epoch, cebHash: bytes.Clone(body.cebHash)}
		_, _, reader, e := setup.localStateInBoundary(boundary, initial)
		if e != nil {
			return nil, e
		}
		// This is first origin-only SETUP; an OPEN or sealed state cannot
		// fall through to the existing ordinary-increase policy.
		e = operation.withWrite(boundary, setup.args.Accounts, func() error {
			_, e := reader.current.withCurrent(header, body.token, body.epoch, body.cebHash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
				if v.activation != "Active" || v.lifecycle != "SETUP" || !bytes.Equal(v.supplyOrigin, tx.SndAddr) {
					return nil, errSupplyAccounting
				}
				return nil, reader.verifyNativeSetupSupplyReadiness(body.token, body.epoch)
			})
			return e
		})
		if e != nil {
			return nil, e
		}
		builtins := o.args.Builtins
		builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
		native, e := newSupplyNativeOperation(builtins, body.function)
		if e != nil {
			return nil, e
		}
		programme := &nativeSupplyProgrammeReader{reader: reader, policy: plan.programme}
		currentPolicy := &nativeInitialSupplyCurrentPolicy{admission: o.args.Holder, setup: setup, base: plan.policy}
		output, e = native.executeProgrammeSupply(operation, reader, header, inner, body, currentPolicy, programme, plan.pa, plan.sa, resolveInitialSupplyOrigin)
		if e != nil {
			return nil, e
		}
		count, valid := batchCarrierCount(output)
		if !valid || count != 0 || output.GasRemaining > inner.GasProvided {
			return nil, errSupplyAccounting
		}
		if e = verifyNativeLocalValueGasPartition(builtins.GasMap, body.function, provided, gateGas, output); e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		if boundary.failure != nil {
			return nil, vm.DRWALocalRecordFault("executeInitialSetupSupply", err)
		}
		return nil, err
	}
	return output, nil
}

// selectInitialSetupSupply requires the reserved entry bound to this setup
// owner, not an arbitrary same-name built-in. If its
// authoritative ingress is unavailable the execution owner refuses.
func (o *NativeDirectHolderOwner) selectInitialSetupSupply(tx *nativeTx.Transaction) bool {
	if o == nil || tx == nil || tx.Value == nil || tx.Value.Sign() != 0 ||
		!bytes.Equal(tx.SndAddr, tx.RcvAddr) || len(tx.SndAddr) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(tx.SndAddr) || core.IsSystemAccountAddress(tx.SndAddr) {
		return false
	}
	coordinator := o.args.Setup.args.Coordinator
	if coordinator.ComputeId(tx.SndAddr) != coordinator.SelfId() {
		return false
	}
	prefix, _, _ := bytes.Cut(tx.Data, []byte{'@'})
	if !bytes.Equal(prefix, []byte(NativeInitialSupplyFunctionName)) {
		return false
	}
	name, _, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil || name != NativeInitialSupplyFunctionName {
		return false
	}
	if _, err = nativeInitialSupplyOriginalOf(o.args.NativeContainer, o.args.Setup); err != nil {
		return false
	}
	header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return false
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	return err == nil && o.args.EnforcedAt(epoch, round)
}

func resolveInitialSupplyOrigin(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
	guarded, ok := accounts.(*routeNativeAccounts)
	if !ok || guarded == nil || guarded.guard == nil || guarded.guard.closed || input == nil ||
		input.Function != core.BuiltInFunctionESDTLocalMint || !bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		return nil, nil, errSupplyAccounting
	}
	origin, err := resolveDirectHolderAccount(guarded, input.CallerAddr)
	if err != nil {
		return nil, nil, err
	}
	return origin, origin, nil
}

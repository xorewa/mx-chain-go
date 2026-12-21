package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errDirectHolderRoute = errors.New("DRWA direct holder route not admitted")

// directHolderHeads holds only exact local FINAL records, not pending
// candidates or a positive result. Their versioned body/provenance and current
// control-epoch interpretation belong to the admitted holder decision owner.
type directHolderHeads struct {
	eligibility, financialCrime []byte
}

// directHolderRouteHost is owned by the actual native transaction/current
// policy owner. No default or public dispatcher is installed. NativePrelude
// verifies the original native transaction processor's nonce, guardian,
// funding/fee and direct-call context at the current operation; crypto is
// checked separately using the native execution providers.
// GateGas derives the fixed public FT gated-direct shape's price from the
// canonical local CEB/profile, never from a failure or private field.
// VerifyForward proves the exact final heads and current CEB/control epochs,
// source C2/C4 (C1 if required), destination C1/C3/C4, both D1, applicable D4,
// current capability/profile, account and reserved-address exclusions,
// Normal plane, fence and E1 at both holders/token. No decision or price may
// be presumed from mere DB presence, a pending head or a caller bool.
// The native prelude remains responsible for charging the gate on denial too.
// All three callbacks are read-only in the original journal.
type directHolderRouteHost interface {
	NativePrelude(original *nativeTx.Transaction, input *vmcommon.ContractCallInput, header *HeaderTimeContext) error
	GateGas(binding positionTransferBinding, header *HeaderTimeContext) (uint64, error)
	VerifyForward(binding positionTransferBinding, source, destination []byte, sourceHeads, destinationHeads directHolderHeads, header *HeaderTimeContext) error
	IsInterfaceNil() bool
}

// directHolderRoute qualifies only plain, local fungible holder transfers in
// the existing preserve-position join. No new source authority, custody,
// settlement envelope, receipt transport, dispatcher, or ordinary fallback.
type directHolderRoute struct {
	reader    *setupLocalStateReader
	operation *routeNativeOperation
	source    nativeValidation.NativeValidationSource
	host      directHolderRouteHost
}

func newDirectHolderRoute(reader *setupLocalStateReader, operation *routeNativeOperation, source nativeValidation.NativeValidationSource, host directHolderRouteHost) (*directHolderRoute, error) {
	if reader == nil || reader.current == nil || reader.current.current == nil || reader.current.current.codec == nil || reader.current.current.codec.state == nil || operation == nil || operation.name != core.BuiltInFunctionESDTTransfer ||
		check.IfNil(host) || source.CheckCompleteForLeaseAuthentication() != nil ||
		operation.store != reader.current.current.codec.state.accounts || operation.coordinator.SelfId() != source.Coordinator.SelfId() {
		return nil, errDirectHolderRoute
	}
	return &directHolderRoute{reader, operation, source, host}, nil
}

func directEOA(accounts state.AccountsAdapter, address []byte) error {
	if len(address) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(address) || core.IsSystemAccountAddress(address) {
		return errDirectHolderRoute
	}
	account, err := accounts.GetExistingAccount(bytes.Clone(address))
	if err != nil {
		return err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) || !bytes.Equal(user.AddressBytes(), address) || len(user.GetCodeHash()) != 0 {
		return errDirectHolderRoute
	}
	return nil
}

// authenticate binds the actual signed original and native VM input before
// the guarded execution. No cache receipt/relayer/SCR is an authentication
// surrogate. Actual native fee/nonce/guardian processing remains the prelude.
func checkDirectHolderOriginalShape(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput) error {
	if checkValueOriginalShape(tx, input) != nil || input.AsyncArguments != nil || input.Function != core.BuiltInFunctionESDTTransfer ||
		len(input.Arguments) != 2 || len(input.RelayerAddr) != 0 || len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 {
		return errDirectHolderRoute
	}
	return nil
}

// Common original shape is not authentication or route admission. The legacy
// direct component continues to reject relay forms; only the native shard
// processor's authenticated V3 original can reach the original value owner.
func checkNativeValueOriginalShape(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput) error {
	if checkValueOriginalShape(tx, input) != nil {
		return errDirectHolderRoute
	}
	// processorV2's native DirectCall builder emits an allocated, zero
	// AsyncArguments object. Accept only that exact empty shape here; the
	// standalone direct-holder component still requires nil metadata.
	async := input.AsyncArguments
	if async == nil || async.CallID != nil || async.CallerCallID != nil ||
		async.CallbackAsyncInitiatorCallID != nil || async.GasAccumulated != 0 {
		return errDirectHolderRoute
	}
	return nil
}

func checkValueOriginalShape(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput) error {
	if tx == nil || input == nil || tx.Value == nil || tx.Value.Sign() != 0 || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.CallType != vmData.DirectCall || input.AllowInitFunction || input.ReturnCallAfterError ||
		len(input.ESDTTransfers) != 0 || input.GasLocked != 0 || input.GasPrice != tx.GasPrice ||
		input.GasProvided > tx.GasLimit || !bytes.Equal(input.CallerAddr, tx.SndAddr) || !bytes.Equal(input.RecipientAddr, tx.RcvAddr) {
		return errDirectHolderRoute
	}
	return nil
}

func (r *directHolderRoute) authenticate(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput) error {
	if err := checkDirectHolderOriginalShape(tx, input); err != nil {
		return err
	}
	source := r.source
	source.EnableSignedTxWithHash = source.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)
	auth, err := nativeValidation.AuthenticateLeaseOriginal(source, tx)
	if err != nil {
		return err
	}
	if auth == nil || auth.Relayed() || !bytes.Equal(input.CurrentTxHash, auth.Hash()) || !bytes.Equal(input.OriginalTxHash, auth.Hash()) ||
		!bytes.Equal(input.TxGuardian, tx.GuardianAddr) || (len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr)) {
		return errDirectHolderRoute
	}
	function, args, err := source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil || function != input.Function || !slices.EqualFunc(args, input.Arguments, bytes.Equal) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return source.FeeHandler.CheckValidityTxValues(tx)
}

func (r *directHolderRoute) heads(token, holder []byte) (directHolderHeads, error) {
	records := &pendingFinalRecords{codec: r.reader.current.current.codec}
	var heads directHolderHeads
	for _, item := range []struct {
		class HolderDecisionClass
		value *[]byte
	}{
		{HolderEligibilityDecision, &heads.eligibility}, {HolderFinancialCrimeDecision, &heads.financialCrime},
	} {
		key, err := HolderDecisionKey(item.class, token, holder)
		if err != nil {
			return directHolderHeads{}, err
		}
		raw, _, err := records.final(key)
		if err != nil {
			return directHolderHeads{}, err
		}
		if len(raw) == 0 {
			return directHolderHeads{}, errDirectHolderRoute
		}
		*item.value = raw
	}
	return heads, nil
}

// directHolderRouteGate is only constructed by execute. It receives the
// stock native parse, never a separately normalized holder intent.
type directHolderRouteGate struct {
	route             *directHolderRoute
	binding           positionTransferBinding
	header            *HeaderTimeContext
	caller, recipient []byte
}

func (g *directHolderRouteGate) Classify(function string, ids [][]byte) (bool, error) {
	if function != core.BuiltInFunctionESDTTransfer || len(ids) != 1 || !bytes.Equal(ids[0], g.binding.token) {
		return false, errDirectHolderRoute
	}
	return true, nil
}

func (g *directHolderRouteGate) CheckTransfer(function string, source []byte, parsed *vmcommon.ParsedESDTTransfers, _ *vmcommon.ContractCallInput) error {
	if function != core.BuiltInFunctionESDTTransfer || parsed == nil || parsed.CallFunction != "" ||
		len(parsed.ESDTTransfers) != 1 || !bytes.Equal(source, g.caller) || !bytes.Equal(parsed.RcvAddr, g.recipient) {
		return errDirectHolderRoute
	}
	leg := parsed.ESDTTransfers[0]
	if leg == nil || !bytes.Equal(leg.ESDTTokenName, g.binding.token) || leg.ESDTTokenNonce != 0 || leg.ESDTTokenType != uint32(core.Fungible) {
		return errDirectHolderRoute
	}
	accounts := g.route.reader.current.current.codec.state.accounts
	for _, holder := range [][]byte{g.caller, g.recipient} {
		if g.route.operation.coordinator.ComputeId(holder) != g.route.operation.coordinator.SelfId() || g.route.source.Coordinator.ComputeId(holder) != g.route.source.Coordinator.SelfId() {
			return errDirectHolderRoute
		}
		if err := directEOA(accounts, holder); err != nil {
			return err
		}
	}
	s, err := g.route.heads(g.binding.token, g.caller)
	if err != nil {
		return err
	}
	d, err := g.route.heads(g.binding.token, g.recipient)
	if err != nil {
		return err
	}
	return g.route.host.VerifyForward(cloneDirectBinding(g.binding), bytes.Clone(g.caller), bytes.Clone(g.recipient), s, d, g.header)
}
func (g *directHolderRouteGate) IsInterfaceNil() bool { return g == nil }

// The caller's authenticated buffers must not become aliases of a host
// callback or of the native operation. These clones are for the bounded FT
// shape only, after rejecting async arguments and incoming transfer vectors.
func cloneDirectInput(in *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
	out := *in
	out.CallerAddr, out.RecipientAddr = bytes.Clone(in.CallerAddr), bytes.Clone(in.RecipientAddr)
	out.OriginalTxHash, out.CurrentTxHash, out.PrevTxHash = bytes.Clone(in.OriginalTxHash), bytes.Clone(in.CurrentTxHash), bytes.Clone(in.PrevTxHash)
	out.TxGuardian, out.OriginalCallerAddr = bytes.Clone(in.TxGuardian), bytes.Clone(in.OriginalCallerAddr)
	out.RelayerAddr = bytes.Clone(in.RelayerAddr)
	out.CallValue = new(big.Int).Set(in.CallValue)
	out.Arguments = [][]byte{bytes.Clone(in.Arguments[0]), bytes.Clone(in.Arguments[1])}
	return &out
}

func cloneDirectBinding(in positionTransferBinding) positionTransferBinding {
	out := in
	out.token, out.cebHash = bytes.Clone(in.token), bytes.Clone(in.cebHash)
	if in.leafVersion != nil {
		version := *in.leafVersion
		out.leafVersion = &version
	}
	return out
}

// execute obtains the public shape charge before private factor checks and
// delegates native debit/credit and position accounting to the original
// journal. The returned gate charge is separate from the native output (in
// particular a denied regulated call has no publishable VM output). An
// installed processor must account for this charge on both outcomes.
func (r *directHolderRoute) execute(owner *rollbackOperation, header *HeaderTimeContext,
	tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, binding positionTransferBinding,
	resolve routeNativeResolver) (*vmcommon.VMOutput, uint64, error) {
	return r.executeInNativeJournal(owner, header, input, binding, resolve, func() error {
		if err := r.authenticate(tx, input); err != nil {
			return err
		}
		frozen, err := r.source.ProtoMarshalizer.Marshal(tx)
		if err != nil {
			return err
		}
		copyTx := &nativeTx.Transaction{}
		if err = r.source.ProtoMarshalizer.Unmarshal(copyTx, frozen); err != nil {
			return err
		}
		return r.host.NativePrelude(copyTx, cloneDirectInput(input), header)
	})
}

// executeInNativeJournal owns the single regulated effect. The original
// native processor supplies its own prelude, never fees or a second nonce.
func (r *directHolderRoute) executeInNativeJournal(owner *rollbackOperation, header *HeaderTimeContext,
	input *vmcommon.ContractCallInput, binding positionTransferBinding, resolve routeNativeResolver,
	checkOriginal func() error) (output *vmcommon.VMOutput, gateGas uint64, err error) {
	accounts := r.reader.current.current.codec.state.accounts
	var reduced *vmcommon.ContractCallInput
	binding = cloneDirectBinding(binding)
	err = owner.withWrite(r.reader.current.boundary, accounts, func() error {
		if header == nil || input == nil || checkOriginal == nil || len(input.Arguments) != 2 ||
			!bytes.Equal(input.Arguments[0], binding.token) || input.Function != core.BuiltInFunctionESDTTransfer {
			return errDirectHolderRoute
		}
		_, e := r.reader.current.withCurrent(header, binding.token, binding.epoch, binding.cebHash, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
			if view.activation != "Active" || view.lifecycle != "OPEN" || view.tokenType != uint32(core.Fungible) ||
				!bytes.Equal(view.closurePlan, []byte("preserve-and-close")) {
				return nil, errDirectHolderRoute
			}
			e := verifyRegistrationState(r.reader.current.boundary.stores, func() error {
				if err := checkOriginal(); err != nil {
					return err
				}
				reduced = cloneDirectInput(input)
				var err error
				gateGas, err = r.host.GateGas(cloneDirectBinding(binding), header)
				if err != nil {
					return err
				}
				if gateGas == 0 || reduced.GasProvided < gateGas {
					return ErrCarrierUnderfunded
				}
				reduced.GasProvided -= gateGas
				return nil
			})
			return nil, e
		})
		return e
	})
	if err != nil {
		return nil, gateGas, err
	}
	g := &directHolderRouteGate{route: r, binding: binding, header: header, caller: bytes.Clone(reduced.CallerAddr), recipient: bytes.Clone(reduced.RecipientAddr)}
	output, _, err = r.operation.executeOwnedPositions(owner, r.reader, header, reduced, g, resolve, binding)
	if err != nil {
		return nil, gateGas, err
	}
	err = owner.withWrite(r.reader.current.boundary, accounts, func() error {
		if plainFTNativeOutput(output, reduced.GasProvided) {
			return nil
		}
		// The same-shard plain holder call has no value carrier. Preserve the
		// original native fee calculation, but never hand it an output that
		// exceeds the admitted post-gate provision or creates another leg.
		return vm.DRWAConfigFault("invariant: executeInNativeJournal")
	})
	if err != nil {
		return nil, gateGas, err
	}
	return output, gateGas, nil
}

// executeWithNativeAccounts is the bounded direct route's native resolver
// handoff. The original transaction owner must still supply the journal and
// current binding, and account for the public charge and native output.
func (r *directHolderRoute) executeWithNativeAccounts(owner *rollbackOperation, header *HeaderTimeContext,
	tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, binding positionTransferBinding) (*vmcommon.VMOutput, uint64, error) {
	return r.execute(owner, header, tx, input, binding, resolveExistingDirectHolderAccounts)
}

// plainFTNativeOutput checks the existing no-carrier native FT result before
// its original journal can publish it. It grants neither a gas allocation
// nor terminal authority and does not calculate or charge a second fee.
func plainFTNativeOutput(output *vmcommon.VMOutput, provided uint64) bool {
	count, valid := batchCarrierCount(output)
	return valid && count == 0 && output.GasRemaining <= provided
}

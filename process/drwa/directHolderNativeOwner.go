package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
)

// directHolderExecutionContext is the current owning reader, not an original
// transaction argument. It provides the existing continuing position contract.
// A readiness-only zero-initialization reader cannot
// satisfy the continuing position contract. C/D, profile and restrictions
// come separately from the installed native FINAL holder policy.
type directHolderExecutionContext interface {
	setupLocalStateHost
	CurrentDirectPositionBinding(*HeaderTimeContext, []byte) (positionTransferBinding, error)
}

// The existing native ordered-batch source owner binds its own per-original
// host to the opaque local source-account/guardian/relay observation. The
// binding is read-only, is not canonical execution or carrier evidence, and
// does not authorize the batch. ReserveSourceBatch and FinishSourceBatch still
// own the actual funded source effect inside the original journal.
type nativeOrderedBatchSourceOwner interface {
	BindNativeSourceOriginal(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization) (orderedBatchSourceHost, error)
	IsInterfaceNil() bool
}

// ArgsNativeDirectHolderOwner binds the original execution-shard factory's
// existing owners and pinned synthetic resource inputs. Neither the caller
// nor transaction supplies a profile or current authority.
type ArgsNativeDirectHolderOwner struct {
	Classifier      *ShardClassification
	Setup           *SetupShard
	Holder          *HolderDecisionAdmission
	Builtins        nativeBuiltins.ArgsCreateBuiltInFunctionContainer
	NativeContainer vmcommon.BuiltInFunctionContainer
	TransferParser  vmcommon.ESDTTransferParser
	GasSchedule     core.GasScheduleNotifier
	Payable         vmcommon.PayableHandler
	Source          nativeValidation.NativeValidationSource
	// OriginalStorage is the classified shard factory's existing native
	// transaction storage. It supplies retained bytes, never canonicality.
	OriginalStorage dataRetriever.StorageService
	EnforcedAt      func(uint32, uint64) bool

	PositiveAmountBytes uint64
	DirectHolderGas     uint64
	// Current is deliberately absent until the actual continuing state and
	// complete policy owner is installed. The production original still
	// reaches this owner and deterministically refuses.
	Current directHolderExecutionContext
	// Only the actual ordered-batch source/continuation owner can install
	// these. A direct-route gas or record width is not a batch tariff.
	BatchSource                       nativeOrderedBatchSourceOwner
	ValueFunding                      *CarrierFunding
	DirectSource                      nativeDirectFTSourceOwner
	BatchMaxLegs, BatchMaxAmountBytes int
	// Only the real source-effect carrier owner can provide exact native
	// recipient context; the original importer alone acquires its proofs.
	// Membership alone cannot satisfy it.
	RecipientSourceEffect nativeRecipientSourceEffectOwner
	// The actual original destination resource owner supplies the selected
	// allocation and retained continuation. Absent until qualified.
	RecipientResources      nativeDirectFTRecipientResourceOwner
	SourceTerminalResources nativeDirectFTSourceTerminalResources
	// The actual §7.5 source/destination carrier owner must establish the
	// original, source non-execution and native accounting observations.
	// Nil keeps the read-only handoff unavailable; it is not a route switch.
	HolderDecisionCarrier nativeHolderDecisionCarrierSource
}

// NativeDirectHolderOwner is the production consumer for classified native
// holder value originals. The same-shard direct FT route uses the one
// position owner; other route classes require their actual source and
// continuation owners. There is no ordinary or alternate carrier fallback.
type NativeDirectHolderOwner struct {
	args          ArgsNativeDirectHolderOwner
	initialSupply nativeInitialSupplyIngress
}

func NewNativeDirectHolderOwner(args ArgsNativeDirectHolderOwner) (*NativeDirectHolderOwner, error) {
	if args.Classifier == nil || args.Setup == nil || args.Holder == nil ||
		args.Setup.args.Accounts != args.Holder.args.Accounts ||
		args.Setup.args.Accounts != args.Builtins.Accounts ||
		args.Setup.args.Coordinator.SelfId() != args.Holder.args.Coordinator.SelfId() ||
		check.IfNil(args.Payable) || args.EnforcedAt == nil || check.IfNil(args.GasSchedule) ||
		check.IfNil(args.NativeContainer) || check.IfNil(args.TransferParser) ||
		check.IfNil(args.Setup.source) ||
		check.IfNil(args.Builtins.ShardCoordinator) ||
		args.Builtins.ShardCoordinator.SelfId() != args.Setup.args.Coordinator.SelfId() ||
		args.Source.CheckCompleteForLeaseAuthentication() != nil ||
		args.Source.Coordinator.SelfId() != args.Setup.args.Coordinator.SelfId() ||
		args.Source.Coordinator.NumberOfShards() != args.Setup.args.Coordinator.NumberOfShards() {
		return nil, errDirectHolderRoute
	}
	owner := &NativeDirectHolderOwner{args: args}
	// The initial supply dependency can come only from the reserved entry
	// attached to this exact SetupShard and native container at construction.
	// Existing value-only contexts have no supply entry and remain unchanged.
	if entry, err := nativeInitialSupplyOriginalOf(args.NativeContainer, args.Setup); err == nil {
		owner.initialSupply = entry.ingress
	}
	return owner, nil
}

// nativeValueOriginal is an ephemeral native parser result and local
// classification, not a holder admission or a source effect receipt.
type nativeValueOriginal struct {
	header      *HeaderTimeContext
	function    string
	arguments   [][]byte
	destination []byte
	token       []byte
}

// SelectOriginal uses the existing native parser and identifier seam on the
// original bytes. An ordinary, unclassified, or unsupported application
// shape keeps the public native guard; selection never grants permission.
func (o *NativeDirectHolderOwner) SelectOriginal(tx *nativeTx.Transaction) bool {
	if o.selectInitialSetupSupply(tx) {
		return true
	}
	_, err := o.selectedOriginal(tx)
	return err == nil
}

func (o *NativeDirectHolderOwner) selectedOriginal(tx *nativeTx.Transaction) (nativeValueOriginal, error) {
	var selected nativeValueOriginal
	if o == nil || tx == nil || tx.Value == nil || tx.Value.Sign() != 0 ||
		(len(tx.RelayerAddr) == 0) != (len(tx.RelayerSignature) == 0) {
		return selected, errDirectHolderRoute
	}
	coordinator := o.args.Setup.args.Coordinator
	if len(tx.SndAddr) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(tx.SndAddr) ||
		core.IsSystemAccountAddress(tx.SndAddr) || len(tx.RcvAddr) != len(core.SystemAccountAddress) {
		return selected, errDirectHolderRoute
	}
	function, args, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil {
		return selected, err
	}
	switch function {
	case core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTNFTTransfer, core.BuiltInFunctionMultiESDTNFTTransfer:
	default:
		return selected, errDirectHolderRoute
	}
	parsed, err := o.args.TransferParser.ParseESDTTransfers(tx.SndAddr, tx.RcvAddr, function, args)
	if err != nil {
		return selected, errors.Join(errDirectHolderRoute, vm.DRWAKeepClass(err, err))
	}
	if parsed == nil || parsed.CallFunction != "" || len(parsed.CallArgs) != 0 ||
		len(parsed.RcvAddr) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(parsed.RcvAddr) ||
		core.IsSystemAccountAddress(parsed.RcvAddr) ||
		(coordinator.ComputeId(tx.SndAddr) != coordinator.SelfId() && coordinator.ComputeId(parsed.RcvAddr) != coordinator.SelfId()) {
		return selected, errDirectHolderRoute
	}
	// Only the plain holder execution form can reach this owner. A source
	// NFT/multi uses the original self-call; the receiver-side native SCR
	// is not an original transaction and must never enter this method.
	if function != core.BuiltInFunctionESDTTransfer && !bytes.Equal(tx.SndAddr, tx.RcvAddr) {
		return selected, errDirectHolderRoute
	}
	header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return selected, err
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	if err != nil {
		return selected, err
	}
	if !o.args.EnforcedAt(epoch, round) {
		return selected, errDirectHolderRoute
	}
	fn, err := o.args.NativeContainer.Get(function)
	missingNativeBuiltin := check.IfNil(fn)
	if err != nil || missingNativeBuiltin {
		// Only on a failed local builtin lookup, use the native parser's
		// legs to distinguish an ordinary fallback from a protected result.
		// The available-builtin route below retains its original gate order.
		protected := false
		for _, leg := range parsed.ESDTTransfers {
			if leg == nil || string(leg.ESDTTokenName) == vmcommon.EGLDIdentifier {
				continue
			}
			regulated, classifyErr := o.args.Classifier.ClassifyToken(leg.ESDTTokenName)
			if classifyErr != nil {
				if check.IfNil(fn) && errors.Is(classifyErr, ErrClassificationUnresolved) &&
					vm.ClassOfDRWAError(classifyErr) == vm.DRWADeterministic {
					// During ordinary startup neither the builtin nor its
					// projection can identify a protected original. The
					// unchanged public native route owns that absence.
					return selected, errDirectHolderRoute
				}
				return selected, vm.DRWAKeepClass(classifyErr, classifyErr)
			}
			protected = protected || regulated
		}
		if !protected {
			return selected, errDirectHolderRoute
		}
		if err != nil {
			return selected, vm.DRWAConfigFault("protected native builtin lookup", err)
		}
	}
	if missingNativeBuiltin {
		return selected, vm.DRWAConfigFault("protected native builtin unavailable")
	}
	probe := &vmcommon.ContractCallInput{
		Function: function, RecipientAddr: bytes.Clone(tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(args), CallValue: new(big.Int).Set(tx.Value), GasPrice: tx.GasPrice, GasProvided: tx.GasLimit},
	}
	ids, err := builtInIdentifiers(fn, probe)
	if err != nil {
		return selected, errors.Join(errDirectHolderRoute, vm.DRWAKeepClass(err, err))
	}
	if len(ids) != len(parsed.ESDTTransfers) {
		return selected, errDirectHolderRoute
	}
	for i, id := range ids {
		leg := parsed.ESDTTransfers[i]
		if leg == nil || !bytes.Equal(id, leg.ESDTTokenName) {
			return selected, errDirectHolderRoute
		}
		if string(id) == vmcommon.EGLDIdentifier {
			continue
		}
		regulated, e := o.args.Classifier.ClassifyToken(id)
		if e != nil {
			return selected, e
		}
		if regulated {
			if len(selected.token) == 0 {
				selected.token = bytes.Clone(id)
			} else if !bytes.Equal(selected.token, id) {
				return selected, errDirectHolderRoute
			}
		}
	}
	if len(selected.token) == 0 {
		return selected, errDirectHolderRoute
	}
	selected.header, selected.function, selected.arguments, selected.destination = header, function, args, bytes.Clone(parsed.RcvAddr)
	return selected, nil
}

// The native state owner's local EOA payability predicate needs no protected
// account read. Scope the existing hook to the exact sender and recipient,
// never to an unexpected destination or application contract.
type directHolderPayability struct {
	native            vmcommon.PayableHandler
	sender, recipient []byte
}

func (p *directHolderPayability) IsPayable(sender, recipient []byte) (bool, error) {
	if p == nil || !bytes.Equal(sender, p.sender) || !bytes.Equal(recipient, p.recipient) {
		return false, errDirectHolderRoute
	}
	return p.native.IsPayable(sender, recipient)
}

func (p *directHolderPayability) IsInterfaceNil() bool { return p == nil }

func (o *NativeDirectHolderOwner) IsInterfaceNil() bool { return o == nil }

// ExecuteOriginal is reached only after the original transaction's existing
// checkTxValues/guardian path, its native authentication receipt, and the
// processor's existing payment and nonce snapshot. Its one journal belongs to
// the same native store; it neither charges, refunds, commits nor forwards.
func (o *NativeDirectHolderOwner) ExecuteOriginal(tx *nativeTx.Transaction,
	auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) (result *vmcommon.VMOutput, resultErr error) {
	defer func() {
		// The rule of holderDecisionOutcome: only a content refusal becomes
		// the public refusal. A node-local cause carried under a sentinel
		// (an unavailable validator set, a missing trie node) stops this
		// node; another node that can serve the read applies the original
		// (entries 326 and 334).
		switch {
		case resultErr == nil || errors.Is(resultErr, vm.ErrDRWAExecution):
		case nodeLocalFault(resultErr):
			resultErr = vm.DRWAMarkNodeLocal(resultErr)
		case nativeDirectHolderRefusal(resultErr):
			resultErr = vm.NewDRWAPublicError("DRWA native operation refused", fmt.Errorf("%w: %w", vm.ErrDRWADirectHolderRefused, resultErr))
		}
	}()
	if o.selectInitialSetupSupply(tx) {
		return o.executeInitialSetupSupply(tx, auth, input)
	}
	if o == nil || checkNativeValueOriginalShape(tx, input) != nil || auth == nil ||
		!sameNativeOriginalRelayer(tx, input, auth) ||
		!bytes.Equal(input.CurrentTxHash, auth.Hash()) || !bytes.Equal(input.OriginalTxHash, auth.Hash()) ||
		!bytes.Equal(input.PrevTxHash, auth.Hash()) || !bytes.Equal(input.TxGuardian, tx.GuardianAddr) ||
		(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr)) {
		return nil, errDirectHolderRoute
	}
	sourceAuthorization := auth.NativeSourceAuthorization()
	if !sourceAuthorization.MatchesOriginal(tx, o.args.Setup.args.Coordinator.SelfId()) {
		return nil, errDirectHolderRoute
	}
	selected, err := o.selectedOriginal(tx)
	if err != nil {
		return nil, err
	}
	if selected.function != input.Function || !slices.EqualFunc(selected.arguments, input.Arguments, bytes.Equal) ||
		o.args.Setup.args.Coordinator.ComputeId(tx.SndAddr) != o.args.Setup.args.Coordinator.SelfId() {
		return nil, errDirectHolderRoute
	}
	if selected.function == core.BuiltInFunctionMultiESDTNFTTransfer {
		return o.executeOriginalBatch(tx, input, selected, sourceAuthorization)
	}
	// Standalone FT source uses the one existing native original and
	// source-position/accounting owner. NFT and all other carrier classes
	// retain their own pending dependency; never use an ordinary fallback.
	if selected.function != core.BuiltInFunctionESDTTransfer || len(input.Arguments) != 2 {
		return nil, errDirectHolderRoute
	}
	if o.args.Setup.args.Coordinator.ComputeId(selected.destination) != o.args.Setup.args.Coordinator.SelfId() {
		return o.executeOriginalDirectFTSource(tx, input, selected, sourceAuthorization)
	}
	header := selected.header
	// A real original still pays the native failure outcome when any of the
	// required current state, authority, profile or resource owners is absent.
	policy := o.args.Holder.NativeHolderPolicy()
	if check.IfNil(policy) || check.IfNil(o.args.Current) || o.args.PositiveAmountBytes == 0 || o.args.DirectHolderGas == 0 {
		return nil, errDirectHolderRoute
	}
	boundary, _, reader, err := o.args.Setup.localState(o.args.Current)
	if err != nil {
		return nil, err
	}
	// Borrow the original native lifecycle reader; do not open a nested
	// rollback containment for holder facts or current route policy.
	originalPolicy, err := policy.directPolicyForAuthenticatedOriginal(reader.current, tx, sourceAuthorization)
	if err != nil {
		return nil, err
	}
	host := &nativeDirectHolderHost{profile: directHolderRouteProfile{o.args.PositiveAmountBytes, o.args.DirectHolderGas}, policy: originalPolicy}
	var out *vmcommon.VMOutput
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var binding positionTransferBinding
		e := op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var err error
				binding, err = o.args.Current.CurrentDirectPositionBinding(header, bytes.Clone(input.Arguments[0]))
				if err != nil {
					return err
				}
				if !bytes.Equal(binding.token, input.Arguments[0]) {
					return errDirectHolderRoute
				}
				return nil
			}, errDirectHolderRoute)
		})
		if e != nil {
			return nil, e
		}
		builtins := o.args.Builtins
		builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
		operation, e := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
			func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
				return &directHolderPayability{o.args.Payable, bytes.Clone(tx.SndAddr), bytes.Clone(tx.RcvAddr)}, nil
			})
		if e != nil {
			return nil, e
		}
		route, e := newDirectHolderRoute(reader, operation, o.args.Source, host)
		if e != nil {
			return nil, e
		}
		provided := input.GasProvided
		var gateGas uint64
		out, gateGas, e = route.executeInNativeJournal(op, header, input, binding, resolveExistingDirectHolderAccounts,
			func() error {
				// The original native owner has already authenticated and
				// validated precisely these bytes. Do not re-run signature,
				// guardian, fee, nonce or payment validation here.
				return host.checkAmount(input)
			})
		if e != nil {
			return nil, e
		}
		if e = verifyNativeLocalValueGasPartition(builtins.GasMap, core.BuiltInFunctionESDTTransfer, provided, gateGas, out); e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	if err != nil {
		// A failed native rollback is not a business refusal.
		if boundary.failure != nil {
			return nil, vm.DRWAConfigFault("ExecuteOriginal", err)
		}
		return nil, err
	}
	if out == nil || out.ReturnCode != vmcommon.Ok {
		return nil, vm.DRWAConfigFault("invariant: ExecuteOriginal")
	}
	return out, nil
}

// CheckIncomingValueSCR selects an existing native value-result route only
// from the native built-in identifier seam and the actual local registry.
// An incoming holder transfer or return is not trusted merely because its
// SCR is native-shaped. In the absence of the value effect/terminal owner,
// stay pending: do not generate an ordinary error refund or apply a credit.
// A second source may be pending while the first has already proved a local
// fault. Keep the pending source's diagnostic causes without its retry marker:
// the local failure must stop rather than turn into a retry.
type nativePendingDiagnostic struct{ cause error }

func (d nativePendingDiagnostic) Error() string { return d.cause.Error() }
func (d nativePendingDiagnostic) Is(target error) bool {
	if vm.ClassOfDRWAError(target) == vm.DRWAPending || target == vm.ErrDRWAExecution {
		return false
	}
	return errors.Is(d.cause, target)
}

func joinIncomingNativeSources(first, second error) error {
	firstClass, secondClass := vm.ClassOfDRWAError(first), vm.ClassOfDRWAError(second)
	if firstClass != vm.DRWANodeLocal && secondClass != vm.DRWANodeLocal {
		return errors.Join(first, second)
	}
	if firstClass == vm.DRWAPending {
		first = nativePendingDiagnostic{first}
	} else if firstClass == vm.DRWANodeLocal {
		first = vm.DRWAMarkNodeLocal(first)
	}
	if secondClass == vm.DRWAPending {
		second = nativePendingDiagnostic{second}
	} else if secondClass == vm.DRWANodeLocal {
		second = vm.DRWAMarkNodeLocal(second)
	}
	return errors.Join(first, second)
}

func (o *NativeDirectHolderOwner) CheckIncomingValueSCR(scr *smartContractResult.SmartContractResult, hash []byte) (bool, error) {
	if o == nil || scr == nil {
		return false, nil
	}
	// Owner215 reserves these two exact result discriminators for the sole
	// protected terminal owner on classified deployments. Recognizing that
	// name is not admission; until the actual canonical result, retained
	// resource and atomic completion owners exist, never dispatch it as an
	// ordinary result or invoke generic credit/refund on it.
	name, _, _ := bytes.Cut(scr.Data, []byte{'@'})
	if directFTTerminalKind(string(name)) {
		// The name alone is not the terminal: an ordinary contract or a
		// relayed v1/v2 inner transaction can send a result with this name
		// and even the authentic user->user shape. Only a result whose
		// original this shard's owner recorded as a source can be its
		// terminal; any other takes its ordinary path (Part A L3797-3799).
		candidate, err := o.directFTTerminalCandidate(scr)
		if err != nil {
			return true, err
		}
		if !candidate {
			return false, nil
		}
		return true, vm.DRWAConfigFault("invariant: CheckIncomingValueSCR")
	}
	if scr.Value == nil || scr.Value.Sign() < 0 {
		return false, nil
	}
	coord := o.args.Setup.args.Coordinator
	for _, address := range [][]byte{scr.SndAddr, scr.RcvAddr} {
		if len(address) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(address) || core.IsSystemAccountAddress(address) {
			return false, nil
		}
	}
	if coord.ComputeId(scr.SndAddr) == coord.SelfId() || coord.ComputeId(scr.RcvAddr) != coord.SelfId() {
		return false, nil
	}
	fnName, args, err := o.args.Source.ArgsParser.ParseCallData(string(scr.Data))
	if err != nil {
		return false, nil
	}
	switch fnName {
	case core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTNFTTransfer, core.BuiltInFunctionMultiESDTNFTTransfer:
	default:
		return false, nil
	}
	// A failed header or native identifier probe cannot claim an ordinary
	// SCR, but it also cannot release a protected one to public credit/refund.
	unresolvedProjection := false
	protectedNativeLegs := func() (bool, error) {
		parsed, parseErr := o.args.TransferParser.ParseESDTTransfers(scr.SndAddr, scr.RcvAddr, fnName, args)
		if parseErr != nil || parsed == nil || parsed.CallFunction != "" || len(parsed.CallArgs) != 0 {
			return false, nil
		}
		protected := false
		for _, leg := range parsed.ESDTTransfers {
			if leg == nil || string(leg.ESDTTokenName) == vmcommon.EGLDIdentifier {
				continue
			}
			regulated, classifyErr := o.args.Classifier.ClassifyToken(leg.ESDTTokenName)
			if classifyErr != nil {
				if errors.Is(classifyErr, ErrClassificationUnresolved) &&
					vm.ClassOfDRWAError(classifyErr) == vm.DRWADeterministic {
					unresolvedProjection = true
					return true, vm.DRWALocalRecordFault("CheckIncomingValueSCR unresolved projection", classifyErr)
				}
				return true, vm.DRWAKeepClass(classifyErr, classifyErr)
			}
			protected = protected || regulated
		}
		return protected, nil
	}
	header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		protected, classifyErr := protectedNativeLegs()
		if classifyErr != nil {
			if errors.Is(err, ErrInactiveHeaderTime) && unresolvedProjection &&
				vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
				// With no evaluated block and no projected token identity,
				// this selector has no positive protected route to claim.
				// Leave the unchanged public admission its ordinary SCR.
				return false, nil
			}
			return true, joinIncomingNativeSources(classifyErr, err)
		}
		if !protected {
			return false, nil
		}
		return true, vm.DRWAKeepClass(err, err)
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	if err != nil {
		protected, classifyErr := protectedNativeLegs()
		if classifyErr != nil {
			return true, joinIncomingNativeSources(classifyErr, err)
		}
		if !protected {
			return false, nil
		}
		if !header.WasBound() {
			return true, vm.DRWAConfigFault("incoming native header unissued", err)
		}
		return true, vm.DRWAKeepClass(err, err)
	}
	if !o.args.EnforcedAt(epoch, round) {
		return false, nil
	}
	fn, err := o.args.NativeContainer.Get(fnName)
	if err != nil || check.IfNil(fn) {
		// Without this node's builtin identifier gate, the native parser
		// and committed registry still distinguish an ordinary SCR from a
		// protected one. Keep ordinary upstream routing; stop a protected
		// result whose local builtin cannot be inspected.
		parsed, parseErr := o.args.TransferParser.ParseESDTTransfers(scr.SndAddr, scr.RcvAddr, fnName, args)
		if parseErr != nil || parsed == nil || parsed.CallFunction != "" || len(parsed.CallArgs) != 0 {
			return false, nil
		}
		for _, leg := range parsed.ESDTTransfers {
			if leg == nil || string(leg.ESDTTokenName) == vmcommon.EGLDIdentifier {
				continue
			}
			regulated, classifyErr := o.args.Classifier.ClassifyToken(leg.ESDTTokenName)
			if classifyErr != nil {
				if check.IfNil(fn) && errors.Is(classifyErr, ErrClassificationUnresolved) &&
					vm.ClassOfDRWAError(classifyErr) == vm.DRWADeterministic {
					// With neither a loaded native builtin nor a projected
					// member, this selector has no protected route to claim.
					// Leave the ordinary SCR with public native dispatch.
					return false, nil
				}
				if errors.Is(classifyErr, ErrClassificationUnresolved) &&
					vm.ClassOfDRWAError(classifyErr) == vm.DRWADeterministic {
					return true, vm.DRWALocalRecordFault("CheckIncomingValueSCR unresolved projection", classifyErr)
				}
				return true, vm.DRWAKeepClass(classifyErr, classifyErr)
			}
			if regulated {
				if err != nil {
					return true, vm.DRWAConfigFault("protected incoming native builtin lookup", err)
				}
				return true, vm.DRWAConfigFault("protected incoming native builtin unavailable")
			}
		}
		return false, nil
	}
	probe := &vmcommon.ContractCallInput{Function: fnName, RecipientAddr: bytes.Clone(scr.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(scr.SndAddr), CallValue: new(big.Int).Set(scr.Value),
			Arguments: cloneFields(args), CallType: scr.CallType, GasProvided: scr.GasLimit, GasPrice: scr.GasPrice,
			ReturnCallAfterError: len(scr.ReturnMessage) != 0}}
	ids, err := builtInIdentifiers(fn, probe)
	if err != nil {
		protected, classifyErr := protectedNativeLegs()
		if classifyErr != nil {
			return true, joinIncomingNativeSources(classifyErr, err)
		}
		if !protected {
			return false, nil
		}
		return true, vm.DRWAKeepClass(err, err)
	}
	for _, id := range ids {
		if string(id) == vmcommon.EGLDIdentifier {
			continue
		}
		regulated, e := o.args.Classifier.ClassifyToken(id)
		if e != nil {
			if errors.Is(e, ErrClassificationUnresolved) && vm.ClassOfDRWAError(e) == vm.DRWADeterministic {
				// A projection that has not loaded its committed members is
				// this node's unavailable native classification, not evidence
				// that an otherwise ordinary-looking SCR may bypass the gate.
				return true, vm.DRWALocalRecordFault("CheckIncomingValueSCR unresolved projection", e)
			}
			return true, vm.DRWAKeepClass(e, e)
		}
		if regulated {
			actual, e := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, scr)
			if e != nil {
				return true, vm.DRWAKeepClass(e, e)
			}
			if !bytes.Equal(hash, actual) {
				return true, vm.DRWAConfigFault("invariant: CheckIncomingValueSCR")
			}
			// No canonical source/terminal receipt is available to the
			// native value owner. An SCR hash is not a value outcome. The
			// result stays pending in its miniblock; a sender of regulated
			// value must not be able to stop the destination's blocks.
			return true, vm.ErrDRWAValueCarrierPending
		}
	}
	return false, nil
}

// directFTTerminalCandidate reports whether a result can be the terminal of
// a native direct FT original: the committed shard state holds the source
// receipt that the source owner writes for that original
// (sourceReceipt.go sourceReceiptKey, write), keyed by the original hash the
// terminal carries as its OriginalTxHash, with its terminal slot reserved.
// The read is of the shard state only; a failed read is a node-local store
// failure, never an ordinary answer.
func (o *NativeDirectHolderOwner) directFTTerminalCandidate(scr *smartContractResult.SmartContractResult) (bool, error) {
	codec := o.args.Setup.codec
	if codec == nil || codec.state == nil || check.IfNil(codec.state.accounts) || check.IfNil(codec.hasher) ||
		len(scr.OriginalTxHash) != codec.hasher.Size() {
		return false, nil
	}
	key, err := sourceReceiptKey(codec, scr.OriginalTxHash)
	if err != nil {
		return false, nil
	}
	loaded, err := codec.state.accounts.GetExistingAccount(bytes.Clone(core.SystemAccountAddress))
	if errors.Is(err, state.ErrAccNotFound) {
		return false, nil
	}
	if err != nil {
		return true, vm.DRWALocalRecordFault("store: directFTTerminalCandidate", err)
	}
	account, ok := loaded.(state.UserAccountHandler)
	if !ok || check.IfNil(account) {
		return true, vm.DRWAConfigFault("directFTTerminalCandidate")
	}
	if len(account.GetRootHash()) == 0 {
		return false, nil
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return true, vm.DRWALocalRecordFault("store: directFTTerminalCandidate", err)
	}
	if len(raw) == 0 {
		return false, nil
	}
	// Only a direct-FT source original reserves the terminal slot
	// (recordPendingSourceReceipt); an ordered-batch receipt does not, so a
	// terminal name naming it takes the ordinary path. The receipt bytes are
	// committed shard state, identical on every node: a receipt that does
	// not decode is a deterministic cause (error class rules r1 §1.2, rule
	// P) and also takes the ordinary path, never a node-local stop.
	receipt, err := decodeSourceReceipt(codec, scr.OriginalTxHash, raw)
	if err != nil {
		return false, nil
	}
	return receipt.TerminalSlotReserved, nil
}

// CheckDestinationOriginal is the actual original receiver boundary for
// native cross-shard FT. Until the owning source carrier and canonical
// result reader are bound, a classified original cannot create a credit,
// return, or result. The source payer's authentication, nonce and fee are
// not repeated on this shard.
func (o *NativeDirectHolderOwner) CheckDestinationOriginal(tx *nativeTx.Transaction, originalHash []byte, input *vmcommon.ContractCallInput) error {
	_, _, err := o.authenticateDestinationOriginal(tx, originalHash, input)
	return err
}

// authenticateDestinationOriginal acquires the source prerequisite once from
// the existing canonical native importer. Its result is private to the native
// recipient application owner: it is neither a destination admission nor an
// outcome, and does not grant continuation resources or terminal authority.
// A future native recipient application must still consume it inside its
// existing rollback and current-policy boundary.
func (o *NativeDirectHolderOwner) authenticateDestinationOriginal(tx *nativeTx.Transaction, originalHash []byte,
	input *vmcommon.ContractCallInput) (nativeValueOriginal, *recipientSourceEffectBinding, error) {
	selected, err := o.selectedOriginal(tx)
	if err != nil {
		if err == errDirectHolderRoute {
			// The native destination owner must only be called for a
			// selected protected original. A bare route-shape refusal here
			// means that its caller's reservation was not established.
			return nativeValueOriginal{}, nil, vm.DRWAConfigFault("invariant: authenticateDestinationOriginal", err)
		}
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	if selected.function != core.BuiltInFunctionESDTTransfer ||
		len(selected.arguments) != 2 || !bytes.Equal(selected.arguments[0], selected.token) {
		return nativeValueOriginal{}, nil, vm.DRWAContextChanged(nil)
	}
	coordinator := o.args.Setup.args.Coordinator
	if coordinator.ComputeId(tx.SndAddr) == coordinator.SelfId() ||
		coordinator.ComputeId(selected.destination) != coordinator.SelfId() ||
		!bytes.Equal(tx.RcvAddr, selected.destination) {
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("invariant: authenticateDestinationOriginal")
	}
	actual, err := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, tx)
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	if input == nil {
		// A selected protected destination has no native processor input at
		// all. This is a missing local execution resource, not a malformed
		// value supplied by the authenticated original.
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("native destination VM input unavailable", errDirectHolderRoute)
	}
	shapeErr := checkNativeValueOriginalShape(tx, input)
	if shapeErr != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(shapeErr, shapeErr)
	}
	if !bytes.Equal(actual, originalHash) ||
		!bytes.Equal(input.CurrentTxHash, actual) || !bytes.Equal(input.OriginalTxHash, actual) ||
		!bytes.Equal(input.PrevTxHash, actual) || !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr) ||
		!bytes.Equal(input.TxGuardian, tx.GuardianAddr) || !bytes.Equal(input.RelayerAddr, tx.RelayerAddr) ||
		input.Function != selected.function || !slices.EqualFunc(input.Arguments, selected.arguments, bytes.Equal) {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, vm.DRWAConfigFault("invariant: authenticateDestinationOriginal", err))
	}
	// The original recipient's exact native block importer owns the
	// canonical membership, not the transaction or a caller-provided proof.
	o.args.Holder.mut.RLock()
	finality := o.args.Holder.finality
	o.args.Holder.mut.RUnlock()
	membership, err := finality.readRecipientNativeOriginal(coordinator, coordinator.ComputeId(tx.SndAddr), originalHash)
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	if membership == nil {
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("authenticateDestinationOriginal")
	}
	// Membership is not an admitted debit/OpenEffect. The exclusive native
	// carrier owner must bind actual retained-source availability, selected
	// physical limits and an independent payload observation. No provider
	// supplies the protected items or chooses their source root.
	if check.IfNil(o.args.RecipientSourceEffect) {
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("authenticateDestinationOriginal")
	}
	limits, payloadDigest, err := o.args.RecipientSourceEffect.nativeRecipientSourceContext(finality, membership)
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	if len(payloadDigest) != o.args.Setup.codec.hasher.Size() {
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("authenticateDestinationOriginal")
	}
	payloadDigest = bytes.Clone(payloadDigest)
	if _, err = boundedDirectFTCodec(o.args.Setup.codec, limits); err != nil {
		if err == errDirectHolderRoute {
			return nativeValueOriginal{}, nil, vm.DRWAConfigFault("recipient physical limits unavailable", err)
		}
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	// The network domain is the actual classified holder owner's native
	// domain, not a claimed value in the source witness. Decode the exact
	// authenticated protected record using the sole F6 physical codec.
	current := o.args.Holder.inputs().nativeCurrent
	if current == nil || current.setup != o.args.Setup {
		return nativeValueOriginal{}, nil, vm.DRWAConfigFault("authenticateDestinationOriginal")
	}
	domain, err := current.verifiedNetworkDomain(o.args.Setup.codec.hasher.Size())
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	// Acquire exactly the four associated protected items from already-held
	// native nodes at this source root. The importer is the only verifier;
	// neither the original nor the carrier context owner supplies proofs.
	evidence, err := finality.readRecipientDirectFTItemsFromHeldTrie(membership, o.args.Setup.codec, domain,
		limits, o.args.Setup.args.Effects, o.args.ValueFunding)
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	evidence.nativePayloadDigest = payloadDigest
	effect, err := membership.decodeSourceEffect(evidence, o.args.Setup.codec, domain,
		selected.token, selected.destination, selected.arguments[1])
	if err != nil {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, err)
	}
	if !membership.bindsSourceEffect(effect, selected.token, selected.destination, o.args.Source,
		o.args.Setup.codec, o.args.Setup.args.Effects, o.args.ValueFunding) ||
		!bytes.Equal(effect.roles.Sender, input.CallerAddr) ||
		!bytes.Equal(effect.roles.Guardian, input.TxGuardian) ||
		!bytes.Equal(effect.roles.Relayer, input.RelayerAddr) {
		return nativeValueOriginal{}, nil, vm.DRWAKeepClass(err, vm.DRWAConfigFault("invariant: authenticateDestinationOriginal", err))
	}
	// This is only the authenticated source prerequisite. The existing
	// V2 destination owner still requires its actual terminal application.
	return selected, effect, nil
}

// boundNativeBatchSource keeps the existing batch owner on the same native
// classifier and original holder/receiver identity selected by this shard.
type boundNativeBatchSource struct {
	orderedBatchSourceHost
	classifier *ShardClassification
	nativeValueSourceAccounting
}

// nativeValueSourceAccounting is the one source liability/funding writer for
// an admitted native value original. Its identity is supplied by the actual
// selected transport owner, never synthesized from the original hash.
type nativeValueSourceAccounting struct {
	token, source, destination []byte
	sourceAuth                 *nativeValidation.NativeOriginalSourceAuthorization
	funding                    *CarrierFunding
	effects                    *OpenEffects
	available                  uint64
	remote                     bool
	stores                     []state.AccountsAdapter
	identity                   *valueEffectIdentity
	reservation                *CarrierReservation
}

func (b *boundNativeBatchSource) IsInterfaceNil() bool {
	return b == nil || check.IfNil(b.orderedBatchSourceHost)
}

func (b *boundNativeBatchSource) ClassifyToken(id []byte) (bool, error) {
	return b.classifier.ClassifyToken(id)
}

func (b *boundNativeBatchSource) CheckBatch(batch orderedBatch) error {
	if !bytes.Equal(batch.token, b.token) || !bytes.Equal(batch.source, b.source) || !bytes.Equal(batch.destination, b.destination) {
		return errOrderedBatch
	}
	return b.orderedBatchSourceHost.CheckBatch(batch)
}

// nativeBatchCarrierOwner is the admitted existing source transport owner.
// It supplies the exact already-authorized effect identity (including the
// full original/context commitment), and retains responsibility for the
// actual transport, position write and published native carrier. It does
// not own a second funding record or accumulator. The legacy component
// interface is not sufficient for a production remote source.
type nativeBatchCarrierOwner interface {
	PrepareNativeBatchEffect(orderedBatch, *nativeValidation.NativeOriginalSourceAuthorization) (valueEffectIdentity, error)
	FinishNativeBatchEffect(orderedBatch, valueEffectIdentity, CarrierReservation, *vmcommon.VMOutput) error
	ReadNativeBatchEffect(orderedBatch, *nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity) (valueEffectIdentity, error)
}

func (b *boundNativeBatchSource) ReserveSourceBatch(batch orderedBatch) error {
	owner, ok := b.orderedBatchSourceHost.(nativeBatchCarrierOwner)
	if !ok || !b.readyToReserve() {
		return errOrderedBatch
	}
	var identity valueEffectIdentity
	err := verifyReadOnlyNativeState(b.stores, func() error {
		var err error
		identity, err = owner.PrepareNativeBatchEffect(batch.detached(), b.sourceAuth)
		return err
	}, errOrderedBatch)
	if err != nil {
		return err
	}
	return b.reserve("DIRECT_BATCH", identity)
}

func (b *nativeValueSourceAccounting) readyToReserve() bool {
	return b != nil && b.remote && b.identity == nil && b.funding != nil && b.effects != nil &&
		b.funding.codec != nil && b.effects.codec != nil && len(b.stores) == 1 &&
		b.funding.codec.state.accounts == b.stores[0] && b.effects.codec.state.accounts == b.stores[0] &&
		b.sourceAuth != nil
}

func (b *nativeValueSourceAccounting) reserve(class string, identity valueEffectIdentity) error {
	if !b.readyToReserve() || (class != "DIRECT_BATCH" && class != "DIRECT_TRANSFER") ||
		identity.class != class || !bytes.Equal(identity.token, b.token) ||
		len(identity.effect) != b.funding.codec.hasher.Size() || len(identity.commitment) != b.effects.codec.hasher.Size() {
		return errOrderedBatch
	}
	facts := b.sourceAuth.Snapshot()
	if !bytes.Equal(facts.Sender, b.source) || len(facts.FeePayer) != len(core.SystemAccountAddress) {
		return errOrderedBatch
	}
	// A retained original receipt is not authority to open a new effect,
	// even when its old carrier identity is unknown or already terminal.
	// This read is on the native source store in the same original journal.
	key, err := sourceReceiptKey(b.funding.codec, facts.OriginalHash)
	if err != nil {
		return err
	}
	account, err := b.funding.codec.state.systemAccount()
	if err != nil {
		return err
	}
	prior, _, err := account.RetrieveValue(key)
	if err != nil {
		return err
	}
	if len(prior) != 0 {
		return errOrderedBatch
	}
	identity = detachNativeValueEffect(identity)
	// The actual exclusive native accounting write occurs before debit.
	// Any subsequent failure reverts both these records and the native
	// value/position effects in the original operation's one journal.
	reservation, err := b.funding.Accept(identity.class, identity.effect, 1, b.available)
	if err != nil {
		return err
	}
	if err = b.effects.Add(identity.token, identity.effect, identity.commitment); err != nil {
		return err
	}
	b.identity, b.reservation = &identity, reservation
	return nil
}

func sameNativeValueEffect(expected, held valueEffectIdentity) bool {
	return expected.class == held.class && bytes.Equal(expected.token, held.token) &&
		bytes.Equal(expected.effect, held.effect) && bytes.Equal(expected.commitment, held.commitment)
}

func detachNativeValueEffect(identity valueEffectIdentity) valueEffectIdentity {
	return valueEffectIdentity{identity.class, bytes.Clone(identity.token), bytes.Clone(identity.effect), bytes.Clone(identity.commitment)}
}

func (b *boundNativeBatchSource) FinishSourceBatch(batch orderedBatch, output *vmcommon.VMOutput) error {
	if !b.remote {
		return b.orderedBatchSourceHost.FinishSourceBatch(batch, output)
	}
	owner, ok := b.orderedBatchSourceHost.(nativeBatchCarrierOwner)
	if !ok || b.identity == nil || b.reservation == nil {
		return errOrderedBatch
	}
	identity := *b.identity
	reservation := *b.reservation
	reservation.Identity = bytes.Clone(reservation.Identity)
	if err := owner.FinishNativeBatchEffect(batch.detached(), detachNativeValueEffect(identity), reservation, output); err != nil {
		return err
	}
	err := verifyReadOnlyNativeState(b.stores, func() error {
		held, err := owner.ReadNativeBatchEffect(batch.detached(), b.sourceAuth, detachNativeValueEffect(identity))
		if err != nil {
			return err
		}
		if !sameNativeValueEffect(identity, held) {
			return errOrderedBatch
		}
		return nil
	}, errOrderedBatch)
	if err != nil {
		return err
	}
	if err := b.verifyOpen(); err != nil {
		return err
	}
	view, err := observeBatchOutcome(output)
	if err != nil || !bytes.Equal(view.receiver, b.destination) ||
		view.transfer.GasLimit != reservation.LegGas || view.gasRemaining > reservation.Remaining {
		return errOrderedBatch
	}
	return nil
}

func (b *nativeValueSourceAccounting) verifyOpen() error {
	if b == nil || b.identity == nil || b.reservation == nil || b.funding == nil || b.effects == nil {
		return errOrderedBatch
	}
	identity, reservation := *b.identity, *b.reservation
	// Retained funding and accumulator membership must still match the
	// exact source record; a successful native output alone proves neither.
	state, err := b.funding.Read(identity.class, identity.effect)
	if err != nil {
		return err
	}
	if state == nil || state.Phase != CarrierOpen || state.Legs != 1 || state.HasOutcome(0) ||
		state.Redrives != 0 || state.Price != reservation.Price || !bytes.Equal(state.Identity, b.reservation.Identity) {
		return errOrderedBatch
	}
	account, _, set, err := b.effects.load(identity.token)
	if err != nil {
		return err
	}
	key, _, err := b.effects.member(identity.token, identity.effect, identity.commitment)
	if err != nil {
		return err
	}
	held, _, err := account.RetrieveValue(key)
	if err != nil {
		return err
	}
	if set.count == 0 || !bytes.Equal(held, identity.commitment) {
		return errOrderedBatch
	}
	return nil
}

// recordPendingSourceReceipt writes the existing native original-scoped
// receipt at precisely the successful local debit/transport emission
// boundary. Neither a pending receipt nor its canonical inclusion proves
// the remote effect or terminal completion.
func (b *nativeValueSourceAccounting) recordPendingSourceReceipt(operation *rollbackOperation, boundary *RollbackContainment, header *HeaderTimeContext) error {
	if b.identity == nil || b.reservation == nil || b.funding == nil || b.sourceAuth == nil || header == nil {
		return errOrderedBatch
	}
	facts := b.sourceAuth.Snapshot()
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil {
		return err
	}
	if shard != facts.SourceShard || !bytes.Equal(facts.Sender, b.source) || len(facts.OriginalHash) != b.funding.codec.hasher.Size() ||
		len(facts.FeePayer) != len(core.SystemAccountAddress) {
		return errOrderedBatch
	}
	receipts, err := newSourceReceiptRecords(b.funding.codec, b.funding.args.Limits, boundary)
	if err != nil {
		return err
	}
	coords := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	want := SourceReceipt{
		OriginalHash: facts.OriginalHash, Payer: facts.FeePayer,
		RefundBeneficiary:    make([]byte, len(core.SystemAccountAddress)),
		TerminalSlotReserved: b.identity.class == directFTKind,
		Outcome:              SourceReceiptPending, Source: coords, Updated: coords,
	}
	if err = receipts.write(operation, want); err != nil {
		return err
	}
	// The native source original succeeds only when its actual committed-to-
	// journal receipt reads back exactly. This is not finality at a future S.
	return operation.withWrite(boundary, b.funding.codec.state.accounts, func() error {
		return verifyReadOnlyNativeState(boundary.stores, func() error {
			held, err := receipts.readLocal(facts.OriginalHash)
			if err != nil {
				return err
			}
			actual, err := encodeSourceReceipt(b.funding.codec, *held)
			if err != nil {
				return err
			}
			expected, err := encodeSourceReceipt(b.funding.codec, want)
			if err != nil {
				return errors.Join(ErrSourceReceiptInvalid, vm.DRWAKeepClass(err, err))
			}
			if !bytes.Equal(actual, expected) {
				return ErrSourceReceiptInvalid
			}
			return nil
		}, errOrderedBatch)
	})
}

// currentNativeValueBinding observes the existing protected current pointer.
// It supplies a local binding only; withNativeValueOpen below authenticates
// the complete CEB/lifecycle. No caller or carrier supplies this pointer.
func currentNativeValueBinding(reader *currentLifecycleReader, token []byte) (uint64, []byte, error) {
	if reader == nil {
		return 0, nil, errCurrentLifecycle
	}
	return currentNativeValueBindingFromDependencies(reader.current, token)
}

func currentNativeValueBindingFromDependencies(current *currentLocalDependencies, token []byte) (uint64, []byte, error) {
	if current == nil || current.codec == nil {
		return 0, nil, errCurrentLifecycle
	}
	codec := current.codec
	key, err := codec.frame(token)
	if err != nil {
		return 0, nil, err
	}
	pointer, err := current.read(append([]byte(currentLocalPointerPrefix), key...))
	if err != nil {
		return 0, nil, err
	}
	fields, err := codec.unframe(pointer, 2)
	if err != nil || len(fields[0]) != 8 || len(fields[1]) != codec.hasher.Size() {
		return 0, nil, errCurrentLifecycle
	}
	epoch := binary.BigEndian.Uint64(fields[0])
	if epoch == 0 {
		return 0, nil, errCurrentLifecycle
	}
	return epoch, bytes.Clone(fields[1]), nil
}

// withNativeValueOpen checks the exact original's local CEB on both sides
// of a source value write. SETUP and SETUP_SEALED never admit holder forward.
// The actual batch owner still supplies current authority, factors, position
// continuity and protected source/transport; local OPEN alone authorizes none.
func withNativeValueOpen(reader *currentLifecycleReader, header *HeaderTimeContext, token []byte, epoch uint64, hash []byte) error {
	_, err := reader.withCurrent(header, token, epoch, hash, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
		if view.activation != "Active" || view.lifecycle != "OPEN" {
			return nil, errLifecycleClosed
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
	return err
}

// executeOriginalBatch joins the existing ordered-batch implementation to
// the original native payment journal. The owner, bounds and funding must
// be bound by the real SP2-47 source; no direct-route profile is a fallback.
func (o *NativeDirectHolderOwner) executeOriginalBatch(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, selected nativeValueOriginal,
	sourceAuthorization *nativeValidation.NativeOriginalSourceAuthorization) (*vmcommon.VMOutput, error) {
	if check.IfNil(o.args.BatchSource) || o.args.BatchMaxLegs <= 0 || o.args.BatchMaxAmountBytes <= 0 || sourceAuthorization == nil {
		return nil, errOrderedBatch
	}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{o.args.Setup.args.Accounts}, nativeOwned: true}
	current, err := o.args.Setup.currentLifecycleInBoundary(boundary)
	if err != nil {
		return nil, err
	}
	var output *vmcommon.VMOutput
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var sourceHost orderedBatchSourceHost
		var epoch uint64
		var hash []byte
		e := op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				// Preserve the existing read-only native role observation even
				// when the per-original host is unavailable. Only an available
				// host can proceed to the independent current OPEN guard.
				var err error
				sourceHost, err = o.args.BatchSource.BindNativeSourceOriginal(selected.header, sourceAuthorization)
				if err != nil {
					return err
				}
				if check.IfNil(sourceHost) {
					return errOrderedBatch
				}
				epoch, hash, err = currentNativeValueBinding(current, selected.token)
				if err != nil {
					return err
				}
				return withNativeValueOpen(current, selected.header, selected.token, epoch, hash)
			}, errOrderedBatch)
		})
		if e != nil {
			return nil, e
		}
		builtins := o.args.Builtins
		builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
		operation, e := newRouteNativeOperation(builtins, selected.function,
			func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
				return &directHolderPayability{o.args.Payable, bytes.Clone(tx.SndAddr), bytes.Clone(selected.destination)}, nil
			})
		if e != nil {
			return nil, e
		}
		owner := &boundNativeBatchSource{orderedBatchSourceHost: sourceHost, classifier: o.args.Classifier,
			nativeValueSourceAccounting: nativeValueSourceAccounting{
				token: bytes.Clone(selected.token), source: bytes.Clone(tx.SndAddr), destination: bytes.Clone(selected.destination),
				sourceAuth: sourceAuthorization, funding: o.args.ValueFunding, effects: o.args.Setup.args.Effects,
				available: input.GasProvided, stores: boundary.stores,
				remote: o.args.Setup.args.Coordinator.ComputeId(selected.destination) != o.args.Setup.args.Coordinator.SelfId()}}
		output, e = operation.executeOrderedBatch(op, boundary, o.args.Setup.codec, owner,
			input, resolveOriginalNativeValueAccounts, o.args.BatchMaxLegs, o.args.BatchMaxAmountBytes)
		if e != nil {
			return nil, e
		}
		if owner.remote {
			// The original receipt owns only native source accounting;
			// the effect's exact immutable identity remains separately
			// bound by its admitted transport. Do not assert final gas,
			// a credited refund, destination completion or admission.
			if e = owner.recordPendingSourceReceipt(op, boundary, selected.header); e != nil {
				return nil, e
			}
		}
		// Recheck the same binding after accounting/position/output and receipt
		// writes; a changed CEB or non-OPEN lifecycle reverts the whole original.
		e = op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				return withNativeValueOpen(current, selected.header, selected.token, epoch, hash)
			}, errOrderedBatch)
		})
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		if boundary.failure != nil {
			return nil, vm.DRWAConfigFault("executeOriginalBatch", err)
		}
		return nil, err
	}
	return output, nil
}

// sameNativeOriginalRelayer accepts only the exact V3 classification from
// the original native transaction owner. The payer remains the native
// processor's relayer, while the holder is always the authenticated sender.
func sameNativeOriginalRelayer(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, auth *nativeValidation.LeaseOriginalAuthentication) bool {
	if tx == nil || input == nil || auth == nil {
		return false
	}
	if !auth.Relayed() {
		return len(tx.RelayerAddr) == 0 && len(tx.RelayerSignature) == 0 && len(input.RelayerAddr) == 0
	}
	return len(tx.RelayerAddr) == len(core.SystemAccountAddress) && len(tx.RelayerSignature) != 0 &&
		bytes.Equal(tx.RelayerAddr, input.RelayerAddr)
}

// nativeDirectHolderRefusal restricts public refusal to known business or
// unavailable-state outcomes. An unknown native store/execution error
// retains its fatal classification instead of being disguised as absence.
func nativeDirectHolderRefusal(err error) bool {
	if core.IsGetNodeFromDBError(err) {
		return false
	}
	return errors.Is(err, errDirectHolderRoute) || errors.Is(err, errOrderedBatch) || errors.Is(err, errLifecycleClosed) ||
		errors.Is(err, errCurrentLifecycle) || errors.Is(err, errCurrentLocalDependency) ||
		errors.Is(err, errSetupLocalState) || errors.Is(err, errSupplyAccounting) || errors.Is(err, ErrHolderDecisionAdmission) ||
		errors.Is(err, ErrCarrierUnderfunded) || errors.Is(err, state.ErrAccNotFound) ||
		nativeDirectHolderContentRefusal(err)
}

// nativeDirectHolderContentRefusal lists the outcomes the original's own
// content decides (BLOCKABORT): its holder factors, an active emergency head,
// its certificates and authority signatures, and the errors the native
// built-in itself returns for gas, funds, frozen or paused state, roles and
// arguments. Upstream ends a failing built-in as an ordinary failed
// transaction (processorV2 resolveBuiltInFunctions); so does this owner,
// instead of returning a raw error that drops the transaction from the block
// without its fee and keeps it in the pool.
func nativeDirectHolderContentRefusal(err error) bool {
	for _, refusal := range []error{errForwardEligibilityFactor, errForwardComplianceFactor, ErrEmergencyHead,
		errCertificate, errInvalidAuthoritySignatures,
		nativeBuiltins.ErrNotEnoughGas, nativeBuiltins.ErrInsufficientFunds, nativeBuiltins.ErrESDTIsFrozenForAccount,
		nativeBuiltins.ErrESDTTokenIsPaused, nativeBuiltins.ErrActionNotAllowed, nativeBuiltins.ErrInvalidArguments,
		nativeBuiltins.ErrNegativeValue} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

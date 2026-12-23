package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The two exact A7.5 P03 names. Other holder operations are not installed by
// this synthetic decision owner.
const (
	NativeHolderEligibilityFunction    = "DRWASetEligibilityDecision"
	NativeHolderFinancialCrimeFunction = "DRWASetFinancialCrimeDecision"
)

func holderDecisionOriginalClass(name string) (HolderDecisionClass, bool) {
	switch name {
	case NativeHolderEligibilityFunction:
		return HolderEligibilityDecision, true
	case NativeHolderFinancialCrimeFunction:
		return HolderFinancialCrimeDecision, true
	default:
		return "", false
	}
}

// The reserved native container entries classify only. Generic VM dispatch
// never owns an original holder decision or its journal.
type holderDecisionOriginalFunction struct {
	setup     *SetupShard
	admission *HolderDecisionAdmission
	class     HolderDecisionClass
}

func (f *holderDecisionOriginalFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if f != nil && f.setup != nil && !check.IfNil(f.setup.source) {
		_, err := f.setup.source.EvaluatedHeaderTimeContext()
		if errors.Is(err, ErrHeaderTimeBeforeEnforcement) && vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
			return nil, vm.NewDRWAPublicError("DRWA not enabled", err)
		}
		if err != nil {
			return nil, vm.DRWAKeepClass(err,
				vm.NewDRWAPublicError("DRWA native operation refused", errors.Join(ErrHolderDecisionAdmission, err)))
		}
	}
	return nil, vm.NewDRWAPublicError("DRWA native operation refused", ErrHolderDecisionAdmission)
}

func (*holderDecisionOriginalFunction) SetNewGasConfig(*vmcommon.GasCost) {}
func (*holderDecisionOriginalFunction) IsActive() bool                    { return false }

// IsDRWANativeOriginal marks the native original entry (NativeOriginal): its
// name is off the user-callable built-in surface; only a call naming a
// registered token is classified as it (owner entry 331, option E).
func (*holderDecisionOriginalFunction) IsDRWANativeOriginal() bool { return true }
func (f *holderDecisionOriginalFunction) IsInterfaceNil() bool     { return f == nil }

// InstallNativeHolderDecisionOriginals reserves both names only during the
// classified synthetic shard's native container construction. A duplicate or
// inconsistent owner aborts construction rather than publishing an alias.
func InstallNativeHolderDecisionOriginals(container vmcommon.BuiltInFunctionContainer, setup *SetupShard, admission *HolderDecisionAdmission) error {
	if check.IfNil(container) || setup == nil || admission == nil || admission.codec == nil ||
		admission.codec.maxBytes != holderSyntheticRecordBytes || setup.args.Accounts != admission.args.Accounts ||
		check.IfNil(setup.args.Coordinator) || check.IfNil(admission.args.Coordinator) ||
		setup.args.Coordinator.SelfId() != admission.args.Coordinator.SelfId() {
		return ErrHolderDecisionAdmission
	}
	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		class, _ := holderDecisionOriginalClass(name)
		if err := container.Add(name, &holderDecisionOriginalFunction{setup: setup, admission: admission, class: class}); err != nil {
			return err
		}
	}
	return nil
}

// holderDecisionOriginalEntry is the exact classified factory's reservation,
// not an argument supplied by a native call.
func (o *NativeDirectHolderOwner) holderDecisionOriginalEntry(name string) (*holderDecisionOriginalFunction, error) {
	class, ok := holderDecisionOriginalClass(name)
	if !ok || o == nil || check.IfNil(o.args.NativeContainer) || o.args.Setup == nil || o.args.Holder == nil {
		return nil, ErrHolderDecisionAdmission
	}
	fn, err := o.args.NativeContainer.Get(name)
	entry, ok := fn.(*holderDecisionOriginalFunction)
	if err != nil || !ok || entry == nil || entry.class != class ||
		entry.setup != o.args.Setup || entry.admission != o.args.Holder {
		return nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return entry, nil
}

// SelectHolderDecisionOriginal is the existing original transaction owner's
// decision-only selection. Recognition is not admission: an unavailable
// dependency or invalid frame remains closed, never a value-route fallback.
func (o *NativeDirectHolderOwner) SelectHolderDecisionOriginal(tx *nativeTx.Transaction) bool {
	if tx == nil {
		return false
	}
	// The name is caller-controlled data. Only the shape the decision
	// original has (ExecuteDRWAHolderDecisionOriginal; drwaOriginalValidation
	// processDRWAHolderDecisionOriginal) is selected: zero value, unguarded,
	// unrelayed, sender and receiver in this shard. Any other transaction
	// naming the reserved built-in keeps the upstream built-in path and its
	// public refusal (holderDecisionOriginalFunction.ProcessBuiltinFunction),
	// never a DRWA execution error that aborts block creation.
	if o == nil || o.args.Setup == nil || tx.Value == nil || tx.Value.Sign() != 0 ||
		len(tx.GuardianAddr) != 0 || len(tx.GuardianSignature) != 0 ||
		len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 {
		return false
	}
	coord := o.args.Setup.args.Coordinator
	if coord.ComputeId(tx.SndAddr) != coord.SelfId() || coord.ComputeId(tx.RcvAddr) != coord.SelfId() {
		return false
	}
	name, _, _ := bytes.Cut(tx.Data, []byte{'@'})
	_, err := o.holderDecisionOriginalEntry(string(name))
	return err == nil
}

type nativeHolderDecisionOriginal struct {
	name               string
	class              HolderDecisionClass
	body, certificates []byte
	header             *HeaderTimeContext
}

// parseHolderDecisionOriginal uses the already selected native function and
// exactly two canonical native hexadecimal arguments. Argument 2 is the
// existing outer certificate-set frame B(one complete proof), not the proof
// by itself. Authentication, currentness, and terminal outcome are separate.
func (o *NativeDirectHolderOwner) parseHolderDecisionOriginal(tx *nativeTx.Transaction) (nativeHolderDecisionOriginal, error) {
	var none nativeHolderDecisionOriginal
	if tx == nil || !o.SelectHolderDecisionOriginal(tx) || tx.Value == nil || tx.Value.Sign() != 0 ||
		len(tx.SndAddr) != len(core.SystemAccountAddress) || len(tx.RcvAddr) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(tx.SndAddr) || core.IsSystemAccountAddress(tx.SndAddr) ||
		core.IsSmartContractAddress(tx.RcvAddr) || core.IsSystemAccountAddress(tx.RcvAddr) ||
		len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 {
		return none, ErrHolderDecisionAdmission
	}
	coord := o.args.Holder.args.Coordinator
	if coord.ComputeId(tx.SndAddr) != coord.SelfId() || coord.ComputeId(tx.RcvAddr) != coord.SelfId() {
		return none, ErrHolderDecisionAdmission
	}
	return o.parseHolderDecisionFrame(tx)
}

// parseHolderDecisionFrame decodes only the canonical body/certificate frame
// at the evaluated destination header. It does not select or authorize an
// execution route. The plain original and the read-only carrier consumer
// independently establish their own route premises before calling this.
func (o *NativeDirectHolderOwner) parseHolderDecisionFrame(tx *nativeTx.Transaction) (nativeHolderDecisionOriginal, error) {
	var none nativeHolderDecisionOriginal
	name, _, _ := bytes.Cut(tx.Data, []byte{'@'})
	// The existing per-record bounds imply this pre-decode allocation bound.
	// Native original transaction limits still apply independently.
	if len(tx.Data) > len(name)+2+4*holderSyntheticRecordBytes {
		return none, ErrHolderDecisionAdmission
	}
	entry, err := o.holderDecisionOriginalEntry(string(name))
	if err != nil {
		return none, err
	}
	function, args, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil || function != string(name) || len(args) != 2 || len(args[0]) == 0 ||
		len(args[0]) > holderSyntheticRecordBytes || len(args[1]) == 0 || len(args[1]) > holderSyntheticRecordBytes {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	canonical := function + "@" + hex.EncodeToString(args[0]) + "@" + hex.EncodeToString(args[1])
	if !bytes.Equal(tx.Data, []byte(canonical)) {
		return none, ErrHolderDecisionAdmission
	}
	if slots, e := registrationBoundedFields(entry.admission.codec, args[1], 1, 1, holderSyntheticRecordBytes); e != nil || len(slots) != 1 || len(slots[0]) == 0 {
		return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
	}
	header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil || header == nil {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	if err != nil || !o.args.EnforcedAt(epoch, round) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return nativeHolderDecisionOriginal{name: function, class: entry.class, body: bytes.Clone(args[0]), certificates: bytes.Clone(args[1]), header: header}, nil
}

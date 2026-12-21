package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// NativeInitialSupplyFunctionName is Part A §4.5.1's protected native
// supply entrypoint. Its name is reserved on an admitted DRWA deployment;
// recognition does not enable or authorize supply.
const NativeInitialSupplyFunctionName = "DRWASupplyChange"

// initialSupplyOriginalFunction is the actual native container entry for
// the original transaction owner. A generic VM/built-in invocation (including
// a non-original native dispatch) can never perform a supply mutation here.
type initialSupplyOriginalFunction struct {
	setup   *SetupShard
	ingress nativeInitialSupplyIngress
}

func (f *initialSupplyOriginalFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	return nil, f.refusal()
}

func (f *initialSupplyOriginalFunction) refusal() error {
	var source HeaderTimeSource
	if f != nil && f.setup != nil {
		source = f.setup.source
	}
	if !check.IfNil(source) {
		_, err := source.EvaluatedHeaderTimeContext()
		if errors.Is(err, ErrHeaderTimeBeforeEnforcement) {
			return vm.NewDRWAPublicError("DRWA not enabled", err)
		}
	}
	return vm.NewDRWAPublicError("DRWA native operation refused", errSupplyAccounting)
}

func (*initialSupplyOriginalFunction) SetNewGasConfig(*vmcommon.GasCost) {}
func (*initialSupplyOriginalFunction) IsActive() bool                    { return false }

// IsDRWANativeOriginal marks the native original entry (NativeOriginal): its
// name is off the user-callable built-in surface; only a call naming a
// registered token is classified as it (owner entry 331, option E).
func (*initialSupplyOriginalFunction) IsDRWANativeOriginal() bool { return true }
func (f *initialSupplyOriginalFunction) IsInterfaceNil() bool     { return f == nil }

// InstallNativeInitialSupplyOriginal reserves the exact approved entry in
// the classified execution shard's native processing container. This runs
// before its native transaction type handler or VM is constructed. Duplicate
// registration is an error, not an alternate owner.
func InstallNativeInitialSupplyOriginal(container vmcommon.BuiltInFunctionContainer, setup *SetupShard) error {
	if check.IfNil(container) || setup == nil {
		return errSupplyAccounting
	}
	return container.Add(NativeInitialSupplyFunctionName, &initialSupplyOriginalFunction{setup: setup})
}

func nativeInitialSupplyOriginalOf(container vmcommon.BuiltInFunctionContainer, setup *SetupShard) (*initialSupplyOriginalFunction, error) {
	if check.IfNil(container) || setup == nil {
		return nil, errSupplyAccounting
	}
	registered, err := container.Get(NativeInitialSupplyFunctionName)
	entry, ok := registered.(*initialSupplyOriginalFunction)
	if err != nil || !ok || entry == nil || entry.setup != setup {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	return entry, nil
}

// nativeInitialSupplyResources combines selected structural limits and the
// full deterministic gate budget. Neither is a caller-provided value.
type nativeInitialSupplyResources struct {
	limits initialSupplyPhysicalLimits
	// Exact selected public-shape gate budget; no fallback to a transfer
	// tariff or to the ordinary mint intrinsic charge.
	gateGas uint64
}

func (r nativeInitialSupplyResources) remainingGas(available uint64) (uint64, error) {
	if r.gateGas == 0 || available < r.gateGas {
		return 0, ErrCarrierUnderfunded
	}
	return available - r.gateGas, nil
}

// nativeInitialSupplyResourceOwner is the independent actual selected P4
// resource owner. No static limits or gas are provided by this ingress.
type nativeInitialSupplyResourceOwner interface {
	InitialSupplyResources(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization, [2]int) (nativeInitialSupplyResources, error)
	IsInterfaceNil() bool
}

// nativeFirstSupplyIngress is the concrete P05 original decoder and native
// inner-plan owner. It can only be bound to the classified Setup owner and
// the existing independent competent action/programme policy readers and
// selected resource owner. Merely decoding P05 never proves authority.
type nativeFirstSupplyIngress struct {
	setup     *SetupShard
	holder    *HolderDecisionAdmission
	resources nativeInitialSupplyResourceOwner
	policy    supplyActionPolicyReader
	programme supplyProgrammePolicyOwner
}

func (r *nativeFirstSupplyIngress) IsInterfaceNil() bool { return r == nil }

// NewClassifiedNativeInitialSupplyIngress creates the actual native ingress
// owner for the classified shard, tied to the same Setup and current holder
// authority source. The independent selected P4 and competent policy
// owners remain absent until their actual approved attachments exist.
func NewClassifiedNativeInitialSupplyIngress(setup *SetupShard, holder *HolderDecisionAdmission) (*nativeFirstSupplyIngress, error) {
	r := &nativeFirstSupplyIngress{setup: setup, holder: holder}
	if !r.belongsTo(setup) {
		return nil, errSupplyAccounting
	}
	return r, nil
}

func (r *nativeFirstSupplyIngress) belongsTo(setup *SetupShard) bool {
	return r != nil && setup != nil && r.setup == setup && setup.codec != nil &&
		r.holder != nil && r.holder.args.Setup == setup && r.holder.args.Accounts == setup.args.Accounts &&
		r.holder.args.Dependencies == setup.args.Dependencies &&
		r.holder.args.Coordinator.SelfId() == setup.args.Coordinator.SelfId()
}

func (r *nativeFirstSupplyIngress) ready(setup *SetupShard) bool {
	return r.belongsTo(setup) &&
		!check.IfNil(r.resources) && !check.IfNil(r.policy) && !check.IfNil(r.programme)
}
func (r *nativeFirstSupplyIngress) InitialSupplyResources(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, argumentBytes [2]int) (nativeInitialSupplyResources, error) {
	if r == nil || !r.ready(r.setup) || header == nil || auth == nil {
		return nativeInitialSupplyResources{}, errSupplyAccounting
	}
	// Only the two public byte lengths of the authenticated first-mint
	// original accompany the fixed first-FT operation class. A future
	// admitted resource owner chooses the actual approved shape bucket;
	// no private factor or caller budget selects the gate tariff.
	resources, err := r.resources.InitialSupplyResources(header, auth, argumentBytes)
	if err != nil {
		return nativeInitialSupplyResources{}, err
	}
	if _, err = boundedInitialSupplyCodec(r.setup.codec, resources.limits); err != nil {
		return nativeInitialSupplyResources{}, err
	}
	if argumentBytes[0] <= 0 || argumentBytes[1] <= 0 ||
		argumentBytes[0] > resources.limits.argumentBytes ||
		argumentBytes[1] > resources.limits.argumentBytes-argumentBytes[0] {
		return nativeInitialSupplyResources{}, errSupplyAccounting
	}
	if resources.gateGas == 0 {
		return nativeInitialSupplyResources{}, ErrCarrierUnderfunded
	}
	return resources, nil
}
func (r *nativeFirstSupplyIngress) VerifiedInitialSupply(header *HeaderTimeContext, tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization, outer *vmcommon.ContractCallInput,
	limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	var none nativeInitialSupply
	if r == nil || !r.ready(r.setup) || header == nil ||
		!auth.MatchesOriginal(tx, r.setup.args.Coordinator.SelfId()) ||
		checkNativeValueOriginalShape(tx, outer) != nil || outer.Function != NativeInitialSupplyFunctionName ||
		!bytes.Equal(tx.SndAddr, tx.RcvAddr) || len(outer.Arguments) != 2 {
		return none, errSupplyAccounting
	}
	plan, err := decodeFirstSupplyPhysical(r.setup.codec, outer.Arguments, limits)
	if err != nil || !bytes.Equal(plan.body.origin, tx.SndAddr) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	// Preserve the actual native caller, original identities, payer and
	// available gas from the already authenticated original. Only the exact
	// decoded inner local-mint function/arguments replace the outer fields.
	// Native direct input has already proved its async metadata empty.
	inner := *outer
	inner.Function, inner.Arguments = plan.body.function, plan.inner.Arguments
	inner.AsyncArguments = nil
	plan.inner = cloneDirectInput(&inner)
	plan.policy, plan.programme = r.policy, r.programme
	if err = matchFirstSupplyPhysical(r.setup.codec, outer.Arguments[0], plan, plan, limits); err != nil {
		return none, err
	}
	return plan, nil
}

// BindNativeInitialSupplyIngress is the construction-time attachment for
// the exclusive supply owner's exact private verified-plan implementation.
// The registration cannot be replaced, rebound, or used as a second handler.
func BindNativeInitialSupplyIngress(container vmcommon.BuiltInFunctionContainer, setup *SetupShard, ingress nativeInitialSupplyIngress) error {
	entry, err := nativeInitialSupplyOriginalOf(container, setup)
	actual, ok := ingress.(*nativeFirstSupplyIngress)
	if err != nil || !ok || !actual.belongsTo(setup) || !check.IfNil(entry.ingress) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	entry.ingress = actual
	return nil
}

// NativeInitialSupplyIngressOf returns the registered owner's one actual
// private dependency to the native processor factory. Before construction
// it may be nil; a constructed owner without independently admitted inputs
// still refuses, not falling back to raw mint.
func NativeInitialSupplyIngressOf(container vmcommon.BuiltInFunctionContainer, setup *SetupShard) (nativeInitialSupplyIngress, error) {
	entry, err := nativeInitialSupplyOriginalOf(container, setup)
	if err != nil {
		return nil, err
	}
	return entry.ingress, nil
}

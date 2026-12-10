package drwa

import (
	"bytes"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A genuine signature observation, without the separate native processor
// account/guardian observation, remains insufficient for the supply owner.
func TestDep2SetupPartialSignatureObservationRefused(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			auth, err := nativeValidation.AuthenticateLeaseOriginal(o.args.Source, tx)
			require.NoError(t, err)
			require.Nil(t, auth.NativeSourceAuthorization())
			name, args, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
			require.NoError(t, err)
			input := &vmcommon.ContractCallInput{Function: name, RecipientAddr: bytes.Clone(tx.RcvAddr),
				VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), CallValue: new(big.Int),
					CallType: vmData.DirectCall, Arguments: args, GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
					CurrentTxHash: auth.Hash(), OriginalTxHash: auth.Hash(), PrevTxHash: auth.Hash(),
					AsyncArguments: &vmcommon.AsyncArguments{}}}
			require.NoError(t, checkNativeValueOriginalShape(tx, input))
			require.NotNil(t, o.initialSupply)
			root, journal := qualSP224State(t, o.args.Setup.args.Accounts)
			out, err := o.executeInitialSetupSupply(tx, auth, input)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Nil(t, out)
			after, afterJournal := qualSP224State(t, o.args.Setup.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

// Test-only fault of the detached original-copy service; the actual source
// authenticator and the original signed transaction remain unchanged.
type dep2SetupPartialCopyMismatch struct {
	marshal.Marshalizer
	copies int
}

func (f *dep2SetupPartialCopyMismatch) Unmarshal(v interface{}, raw []byte) error {
	if err := f.Marshalizer.Unmarshal(v, raw); err != nil {
		return err
	}
	if tx, ok := v.(*nativeTx.Transaction); ok {
		f.copies++
		tx.Nonce++
	}
	return nil
}

func TestDep2SetupPartialDetachedCopyMismatchRefused(t *testing.T) {
	var fault *dep2SetupPartialCopyMismatch
	var budget *dep2FirstSupplyBudget
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ingress := o.initialSupply.(*nativeFirstSupplyIngress)
			budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: o.args.Setup.args.Coordinator.SelfId(), gas: 1}
			ingress.resources, ingress.policy, ingress.programme = budget, policy, &f09ProgrammeOwner{}
			fault = &dep2SetupPartialCopyMismatch{Marshalizer: o.args.Source.ProtoMarshalizer}
			o.args.Source.ProtoMarshalizer = fault
		})
	require.Equal(t, 1, fault.copies)
	require.Zero(t, budget.calls, "an inconsistent detached copy cannot request the work budget")
	require.Zero(t, policy.calls)
}

// The real classified decoder still reads a structurally bounded plan.
// This TEST ONLY collaborator returns an inconsistent gas identity, never an
// accepting policy or native supply result.
type dep2SetupPartialPlanMismatch struct {
	nativeInitialSupplyIngress
	calls int
	err   error
	body  supplyActionBody
}

func (m *dep2SetupPartialPlanMismatch) VerifiedInitialSupply(h *HeaderTimeContext, tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization, outer *vmcommon.ContractCallInput, limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	m.calls++
	plan, err := m.nativeInitialSupplyIngress.VerifiedInitialSupply(h, tx, auth, outer, limits)
	m.err = err
	if err == nil {
		m.body = plan.body
		plan.inner = cloneDirectInput(plan.inner)
		plan.inner.GasPrice++
	}
	return plan, err
}

func TestDep2SetupPartialInconsistentPlanRefused(t *testing.T) {
	var expected supplyActionBody
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		var raw []byte
		raw, _, expected = claudeF09P3Payload(t, setup, sender, token, 20)
		return raw
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var observe *dep2SetupPartialPlanMismatch
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ingress := o.initialSupply.(*nativeFirstSupplyIngress)
			ingress.resources = &dep2FirstSupplyBudget{t: t, tx: tx, shard: o.args.Setup.args.Coordinator.SelfId(), gas: 1}
			ingress.policy, ingress.programme = policy, &f09ProgrammeOwner{}
			observe = &dep2SetupPartialPlanMismatch{nativeInitialSupplyIngress: ingress}
			o.initialSupply = observe
		})
	require.Equal(t, 1, observe.calls)
	require.NoError(t, observe.err)
	require.Equal(t, expected, observe.body)
	require.Zero(t, policy.calls, "inconsistent inner identity must not reach programme policy")
}

// The local origin's own registered F07 classes must retain their identity
// together. Withholding either class leaves the same canonical refusal and
// never makes a profile or a supply state out of the other class.
func TestDep2SetupPartialMissingF07PairRefused(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, _ HolderAppliedPlaneBinding) {
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			require.NotNil(t, a.NativeHolderPolicy())
			classes := a.inputs().finality.args.Classes
			root, journal := qualSP224State(t, a.args.Accounts)
			for _, prefix := range []string{HolderDecisionKeyPrefix, holderProfileKeyPrefix} {
				t.Run(prefix, func(t *testing.T) {
					original := classes[prefix]
					require.NotNil(t, original)
					defer func() { classes[prefix] = original }()
					delete(classes, prefix) // TEST ONLY unavailable collaborator, not a guard change
					require.ErrorIs(t, verifyNativeFirstSupplyHolderFactors(a, h, view), ErrHolderDecisionAdmission)
					after, afterJournal := qualSP224State(t, a.args.Accounts)
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
				})
			}
			require.NotNil(t, classes[HolderDecisionKeyPrefix])
			require.NotNil(t, classes[holderProfileKeyPrefix])
		})
}

// The decoded plan is detached data. A missing bounded native state reader
// must refuse even that valid data, before policy or native mint construction.
func TestDep2SetupPartialUnavailableLocalReaderRefused(t *testing.T) {
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		raw, _, _ := claudeF09P3Payload(t, setup, sender, token, 20)
		return raw
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var observation *dep2FirstSupplyReadback
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ingress := o.initialSupply.(*nativeFirstSupplyIngress)
			ingress.resources = &dep2FirstSupplyBudget{t: t, tx: tx, shard: o.args.Setup.args.Coordinator.SelfId(), gas: 1}
			ingress.policy, ingress.programme = policy, &f09ProgrammeOwner{}
			observation = &dep2FirstSupplyReadback{nativeInitialSupplyIngress: ingress}
			o.initialSupply = observation
			// TEST ONLY invalid read-resource configuration, not a policy
			// relaxation: the actual bounded reader must refuse construction.
			setup := o.args.Setup
			original := setup.args.AmountBytes
			setup.args.AmountBytes = 0
			t.Cleanup(func() { setup.args.AmountBytes = original })
		})
	require.Equal(t, 1, observation.calls)
	require.NoError(t, observation.err)
	require.Zero(t, policy.calls)
}

// An activation observation withdrawn after both real native selector
// reads cannot become a supply operation. This supplier denies only the
// final enforcement recheck; the signed original's native fee/nonce and
// unchanged token state are then checked by the existing fixture.
func TestDep2SetupPartialFinalEnforcementRefused(t *testing.T) {
	var checks int
	var budget *dep2FirstSupplyBudget
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ingress := o.initialSupply.(*nativeFirstSupplyIngress)
			budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: o.args.Setup.args.Coordinator.SelfId(), gas: 1}
			ingress.resources, ingress.policy, ingress.programme = budget, policy, &f09ProgrammeOwner{}
			original := o.args.EnforcedAt
			o.args.EnforcedAt = func(epoch uint32, round uint64) bool {
				checks++
				return original(epoch, round) && checks < 3
			}
		})
	require.Equal(t, 3, checks, "native selection twice, then the original's final evaluated enforcement")
	require.Zero(t, budget.calls)
	require.Zero(t, policy.calls)
}

// This deliberately inconsistent TEST ONLY plan reader alters its detached
// copy after a successful decode. The native owner's second original
// identity check must reject rather than continuing with stale read data.
type dep2SetupPartialChangedCopy struct {
	nativeInitialSupplyIngress
	calls int
	err   error
}

func (r *dep2SetupPartialChangedCopy) VerifiedInitialSupply(h *HeaderTimeContext, tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization, outer *vmcommon.ContractCallInput, limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	r.calls++
	plan, err := r.nativeInitialSupplyIngress.VerifiedInitialSupply(h, tx, auth, outer, limits)
	r.err = err
	if err == nil {
		tx.Nonce++
	}
	return plan, err
}

func TestDep2SetupPartialDetachedObservationChangedRefused(t *testing.T) {
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		raw, _, _ := claudeF09P3Payload(t, setup, sender, token, 20)
		return raw
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var observation *dep2SetupPartialChangedCopy
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ingress := o.initialSupply.(*nativeFirstSupplyIngress)
			ingress.resources = &dep2FirstSupplyBudget{t: t, tx: tx, shard: o.args.Setup.args.Coordinator.SelfId(), gas: 1}
			ingress.policy, ingress.programme = policy, &f09ProgrammeOwner{}
			observation = &dep2SetupPartialChangedCopy{nativeInitialSupplyIngress: ingress}
			o.initialSupply = observation
		})
	require.Equal(t, 1, observation.calls)
	require.NoError(t, observation.err)
	require.Zero(t, policy.calls)
}

// A real classified CEB whose origin differs from the independently
// authenticated signer refuses. No holder fact or mint is synthesized.
func TestDep2SetupPartialOtherSelectedOriginRefused(t *testing.T) {
	dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{differentOrigin: true})
}

func TestDep2SetupPartialNativeConstructorUnavailable(t *testing.T) {
	dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{unavailableNative: true})
}

type dep2SetupPartialUnavailableHeader struct {
	HeaderTimeSource
	calls int
}

func (h *dep2SetupPartialUnavailableHeader) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	h.calls++
	return nil, ErrUnavailableHeaderTime
}

func TestDep2SetupPartialEvaluatedHeaderUnavailable(t *testing.T) {
	dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{unavailableHeader: true})
}

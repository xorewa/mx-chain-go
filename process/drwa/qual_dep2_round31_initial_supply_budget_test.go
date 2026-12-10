package drwa

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY selected-resource data supplier. It never supplies a PA/SA
// decision, current plane, live role, or competent programme observation.
type dep2FirstSupplyBudget struct {
	t     *testing.T
	tx    *nativeTx.Transaction
	shard uint32
	gas   uint64
	calls int
}

func (b *dep2FirstSupplyBudget) IsInterfaceNil() bool { return b == nil }
func (b *dep2FirstSupplyBudget) InitialSupplyResources(h *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization, lengths [2]int) (nativeInitialSupplyResources, error) {
	b.calls++
	require.NotNil(b.t, h)
	require.True(b.t, auth.MatchesOriginal(b.tx, b.shard))
	parts := bytes.Split(b.tx.Data, []byte("@"))
	require.Len(b.t, parts, 3)
	for i := range lengths {
		raw, err := hex.DecodeString(string(parts[i+1]))
		require.NoError(b.t, err)
		require.Equal(b.t, len(raw), lengths[i])
	}
	return nativeInitialSupplyResources{limits: claudeF09P3Limits(), gateGas: b.gas}, nil
}

// Observe the real decoder without changing its result or authorizing work.
type dep2FirstSupplyReadback struct {
	nativeInitialSupplyIngress
	calls  int
	result nativeInitialSupply
	err    error
}

func (r *dep2FirstSupplyReadback) VerifiedInitialSupply(h *HeaderTimeContext, tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization, outer *vmcommon.ContractCallInput, limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	r.calls++
	r.result, r.err = r.nativeInitialSupplyIngress.VerifiedInitialSupply(h, tx, auth, outer, limits)
	return r.result, r.err
}

func TestDep2Round31InitialSupplyBudgetAndPayloadRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		gas  uint64
	}{
		{"zero budget", 0},
		{"insufficient available gas", math.MaxUint64},
		{"budget sufficient but malformed action", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var budget *dep2FirstSupplyBudget
			var observation *dep2FirstSupplyReadback
			policy := &f6UnavailableSupplyActionPolicy{}
			// The shared real processor fixture checks exact paid refusal,
			// nonce, fee, unchanged supply and roots, and committed readback.
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
				func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
					real, ok := o.initialSupply.(*nativeFirstSupplyIngress)
					require.True(t, ok)
					budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: real.setup.args.Coordinator.SelfId(), gas: tc.gas}
					real.resources = budget
					real.policy = policy
					real.programme = &f09ProgrammeOwner{}
					observation = &dep2FirstSupplyReadback{nativeInitialSupplyIngress: real}
					o.initialSupply = observation
				})
			require.NotNil(t, budget)
			require.Equal(t, 1, budget.calls)
			require.NotNil(t, observation)
			require.Zero(t, observation.calls, "before verified-plan construction")
			require.Zero(t, policy.calls, "no competent action evaluation")
		})
	}
}

// The authenticated original carries a detached, structurally valid TEST
// ONLY payload naming a different origin. The existing fixture produces the
// bytes; no real supply or authority is asserted by the test.
func TestDep2Round31InitialSupplyDecoderWrongOriginRefused(t *testing.T) {
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		other := bytes.Clone(sender)
		other[0] ^= 1
		data, _, _ := claudeF09P3Payload(t, setup, other, token, 20)
		return data
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var budget *dep2FirstSupplyBudget
	var observation *dep2FirstSupplyReadback
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			real, ok := o.initialSupply.(*nativeFirstSupplyIngress)
			require.True(t, ok)
			budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: real.setup.args.Coordinator.SelfId(), gas: 1}
			real.resources = budget
			real.policy = policy
			real.programme = &f09ProgrammeOwner{}
			observation = &dep2FirstSupplyReadback{nativeInitialSupplyIngress: real}
			o.initialSupply = observation
		})
	require.NotNil(t, budget)
	require.Equal(t, 1, budget.calls)
	require.NotNil(t, observation)
	require.Equal(t, 1, observation.calls)
	require.ErrorIs(t, observation.err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupply{}, observation.result)
	require.Zero(t, policy.calls)
}

// Correct origin and shape alone are not enough for issuance. The decoder
// must preserve the authenticated transaction identities and exact mint
// arguments, while the real owner still refuses the absent current CEB.
func TestDep2Round31InitialSupplyDetachedPlanDoesNotAuthorizeMint(t *testing.T) {
	var want supplyActionBody
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		var data []byte
		data, _, want = claudeF09P3Payload(t, setup, sender, token, 20)
		return data
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var budget *dep2FirstSupplyBudget
	var observation *dep2FirstSupplyReadback
	var signed *nativeTx.Transaction
	policy := &f6UnavailableSupplyActionPolicy{}
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			signed = tx
			real, ok := o.initialSupply.(*nativeFirstSupplyIngress)
			require.True(t, ok)
			budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: real.setup.args.Coordinator.SelfId(), gas: 1}
			real.resources = budget
			real.policy = policy
			real.programme = &f09ProgrammeOwner{}
			observation = &dep2FirstSupplyReadback{nativeInitialSupplyIngress: real}
			o.initialSupply = observation
		})
	require.NotNil(t, budget)
	require.Equal(t, 1, budget.calls)
	require.NotNil(t, observation)
	require.Equal(t, 1, observation.calls)
	require.NoError(t, observation.err, "only the decoding stage completed")
	plan := observation.result
	require.Equal(t, want, plan.body)
	require.NotNil(t, plan.inner)
	require.Equal(t, signed.SndAddr, plan.inner.CallerAddr)
	require.Equal(t, signed.RcvAddr, plan.inner.RecipientAddr)
	require.Equal(t, signed.GasPrice, plan.inner.GasPrice)
	require.Equal(t, want.function, plan.inner.Function)
	require.Equal(t, [][]byte{want.token, {20}}, plan.inner.Arguments)
	require.NotEmpty(t, plan.inner.CurrentTxHash)
	require.Equal(t, plan.inner.CurrentTxHash, plan.inner.OriginalTxHash)
	require.Equal(t, plan.inner.CurrentTxHash, plan.inner.PrevTxHash)
	require.Nil(t, plan.inner.AsyncArguments)
	require.Same(t, policy, plan.policy)
	require.Zero(t, policy.calls, "unmatched current CEB precedes competent policy")
}

// TEST ONLY availability failure of the owner's copy service. The native
// processor's source authenticator retains its separate original codec.
type dep2FirstSupplyFreezeFault struct {
	marshal.Marshalizer
	failMarshal          bool
	marshals, unmarshals int
}

func (f *dep2FirstSupplyFreezeFault) Marshal(v interface{}) ([]byte, error) {
	if _, ok := v.(*nativeTx.Transaction); ok {
		f.marshals++
		if f.failMarshal {
			return nil, errSupplyAccounting
		}
	}
	return f.Marshalizer.Marshal(v)
}
func (f *dep2FirstSupplyFreezeFault) Unmarshal(v interface{}, raw []byte) error {
	if _, ok := v.(*nativeTx.Transaction); ok {
		f.unmarshals++
		return errSupplyAccounting
	}
	return f.Marshalizer.Unmarshal(v, raw)
}

func TestDep2Round31InitialSupplyAuthenticatedCopyUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name          string
		failMarshal   bool
		wantUnmarshal int
	}{
		{"serialization unavailable", true, 0},
		{"deserialization unavailable", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fault *dep2FirstSupplyFreezeFault
			var budget *dep2FirstSupplyBudget
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
				func(o *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
					real, ok := o.initialSupply.(*nativeFirstSupplyIngress)
					require.True(t, ok)
					fault = &dep2FirstSupplyFreezeFault{Marshalizer: o.args.Source.ProtoMarshalizer, failMarshal: tc.failMarshal}
					o.args.Source.ProtoMarshalizer = fault
					budget = &dep2FirstSupplyBudget{t: t, tx: tx, shard: real.setup.args.Coordinator.SelfId(), gas: 1}
					real.resources = budget
					real.policy = &f6UnavailableSupplyActionPolicy{}
					real.programme = &f09ProgrammeOwner{}
				})
			require.NotNil(t, fault)
			require.Equal(t, 1, fault.marshals)
			require.Equal(t, tc.wantUnmarshal, fault.unmarshals)
			require.NotNil(t, budget)
			require.Zero(t, budget.calls, "the unavailable frozen original cannot request selected budget")
		})
	}
}

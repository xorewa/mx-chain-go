package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Read-only policy consumer cases over test-scoped observations. The
// fixture is neither a native action nor a production programme decision.
// These expectations exercise the existing separated pathways; no actual
// legal fulfilment, certificate or native effect is constructed.
func TestQualR50SP248ProgrammeStages(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	at := HeaderMilliseconds(112)
	body := supplyActionBody{class: supplyOrdinaryDecrease, function: core.BuiltInFunctionESDTLocalBurn,
		family: uint32(core.Fungible), token: []byte("DEMO-abcdef"), origin: bytes.Repeat([]byte{2}, 32),
		epoch: 3, cebHash: codec.hasher.Compute("test-only CEB"), quantity: big.NewInt(1)}
	view := lifecycleReadView{token: body.token, cebHash: body.cebHash, cebEpoch: body.epoch,
		supplyOrigin: body.origin, tokenType: body.family, activation: "Active", lifecycle: "OPEN"}
	factors := ordinarySupplyFactorTable{required: supplyAllFactors}
	p := supplyActionPolicy{
		scope: []byte("test-only-programme"), digest: codec.hasher.Compute("test-only policy"),
		profileResolved: true, capability: true, nativeOriginSigned: true, normalPlane: true,
		tokenSupplyDecreaseClear: true, ownershipClear: true, ordinaryLifecycleAllowed: true,
		factors: factors, positive: supplyAllFactors,
		disposal: disposalApplies, disposalObservation: disposalObservedClear,
		fulfilmentBound: true, redemptionRequirementsMet: true,
	}
	o := supplyProgrammeObservation{scope: p.scope, digest: p.digest, class: body.class,
		increase: supplyProgrammeRow{factors: factors, open: true},
		decrease: supplyProgrammeRow{factors: factors, open: true},
		disposal: p.disposal}
	subject := redemptionControlSubject{body.token, body.origin, body.cebHash, p.scope, body.epoch}
	t.Run("unrelated ordinary decrease", func(t *testing.T) {
		row := o
		row.redemptionUse = supplyUnrelatedOpenBurn
		row.control = sp248Control(subject, redemptionIdle, at)
		row.control.actionDigest = p.digest
		require.NoError(t, validateSupplyProgramme(codec, body, view, p, row, at, 16))
	})
	t.Run("fulfilled held cycle", func(t *testing.T) {
		row := o
		row.redemptionUse = supplyControlledOpenBurn
		row.control = sp248Control(subject, redemptionHeld, at)
		row.control.actionDigest = p.digest
		row.control.fulfilled = big.NewInt(1)
		row.redemptionCycle = row.control.cycle
		require.NoError(t, validateSupplyProgramme(codec, body, view, p, row, at, 16))
	})
	t.Run("separate terminal profile", func(t *testing.T) {
		b, v, policy, row := body, view, p, o
		b.class = supplyTerminalDecrease
		b.retirement = []byte("test-only retirement")
		v.activation, v.lifecycle, v.closurePlan = "WindDownDeny", "WIND_DOWN", []byte("burn-and-retire")
		policy.terminalFlag, policy.retireProgramInProgress, policy.retirement = true, true, b.retirement
		row.class, row.retirement = b.class, b.retirement
		require.NoError(t, validateSupplyProgramme(codec, b, v, policy, row, at, 16))
	})
	t.Run("no programme selected", func(t *testing.T) {
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, supplyActionPolicy{}, supplyProgrammeObservation{}, at, 16), errSupplyAccounting)
	})
	t.Run("legacy family unsupported", func(t *testing.T) {
		b, v := body, view
		b.family, v.tokenType = uint32(core.NonFungible), uint32(core.NonFungible)
		b.function = core.BuiltInFunctionESDTNFTBurn
		require.ErrorIs(t, validateSupplyProgramme(codec, b, v, p, o, at, 16), errSupplyAccounting)
	})
	t.Run("direction table not supplied", func(t *testing.T) {
		row := o
		row.increase = supplyProgrammeRow{}
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, p, row, at, 16), errSupplyAccounting)
	})
	t.Run("operation not switched on", func(t *testing.T) {
		row := o
		row.decrease.open = false
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, p, row, at, 16), errSupplyAccounting)
	})
	t.Run("disposal policy not supplied", func(t *testing.T) {
		row := o
		row.disposal = 0
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, p, row, at, 16), errSupplyAccounting)
	})
	t.Run("capability not offered", func(t *testing.T) {
		policy := p
		policy.capability = false
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, policy, o, at, 16), errSupplyAccounting)
	})
	t.Run("redemption workflow not specified", func(t *testing.T) {
		require.ErrorIs(t, validateSupplyProgramme(codec, body, view, p, o, at, 16), errSupplyAccounting)
	})
}

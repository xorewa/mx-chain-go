package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"
)

// The readiness specimen checks only the source owner's delegation. The
// canonical destination and return service is exercised by U13 separately.
type x40SourceReadinessSpecimen struct{ calls int }

func (s *x40SourceReadinessSpecimen) IsInterfaceNil() bool { return s == nil }
func (s *x40SourceReadinessSpecimen) VerifyNativeDirectFTContinuation(_ *HeaderTimeContext,
	identity valueEffectIdentity, reserve CarrierReservation) error {
	s.calls++
	if identity.class != directFTKind || reserve.Legs != 1 {
		return errDirectHolderRoute
	}
	return nil
}

func TestC2JNativeDirectFTSourceOwnerRetainsBudgetedRecord(t *testing.T) {
	signerKey, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	// Q01 r4 admits this synthetic address for in-process engineering. This
	// test still exercises only the source component, not a full paid route.
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, false, &x40SourceOriginalOptions{
		key: signerKey, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
	})
	require.Equal(t, payer, w.facts.FeePayer)
	w.price = price
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: w.price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	w.payload = bytes.Clone(w.facts.OriginalHash)
	raw, identity := w.identity(t)
	readiness := &x40SourceReadinessSpecimen{}
	gasSchedule := qualNativeCreateMockGasScheduleNotifierWithCustomGasSchedule(func(gasMap wasmConfig.GasScheduleMap) {
		gasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	})
	owner, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding,
		GasSchedule: gasSchedule, Continuation: readiness,
		RecordBytes: claudeDirectFTLimits.recordBytes, AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	verified, err := owner.VerifyNativeDirectFTSource(w.ctx, w.binding, w.auth,
		&nativeOriginalHolderPolicy{}, w.destination, new(big.Int).Set(w.quantity), directHolderHeads{})
	require.NoError(t, err)
	require.True(t, sameNativeValueEffect(identity, verified))
	reservation := CarrierReservation{Identity: w.priceIdentity(t), Price: w.price,
		Legs: 1, LegGas: 590, Total: 1590}
	require.Equal(t, fee.ComputeGasLimit(w.tx)+builtInCost+reservation.Total, w.tx.GasLimit,
		"the signed original covers native base, native built-in and Q01 retention")
	nativeBuiltInCost := owner.args.GasSchedule.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer]
	require.NotZero(t, nativeBuiltInCost)
	require.ErrorIs(t, owner.VerifyNativeDirectFTTerminalReadiness(w.ctx, w.auth, identity, reservation), ErrCarrierUnderfunded,
		"the source built-in cannot consume the retained Source partition")
	reservation.Remaining = nativeBuiltInCost
	q01PriceIdentity, err := hex.DecodeString("ebbeea9fa26cfafbbb81945f31a895d35f751f9e4e80afe006eace9fe1db2d17")
	require.NoError(t, err)
	require.Equal(t, q01PriceIdentity, reservation.Identity, "admitted Q01 DIRECT_TRANSFER price identity")
	require.NoError(t, owner.VerifyNativeDirectFTTerminalReadiness(w.ctx, w.auth, identity, reservation))
	require.Equal(t, 1, readiness.calls)
	overprovided := reservation
	overprovided.Remaining++
	require.ErrorIs(t, owner.VerifyNativeDirectFTTerminalReadiness(w.ctx, w.auth, identity, overprovided),
		ErrCarrierUnderfunded, "unaccounted source surplus must deny before debit")
	underfunded := reservation
	underfunded.LegGas--
	require.ErrorIs(t, owner.VerifyNativeDirectFTTerminalReadiness(w.ctx, w.auth, identity, underfunded), ErrCarrierUnderfunded)
	underfunded = reservation
	underfunded.Total--
	require.ErrorIs(t, owner.VerifyNativeDirectFTTerminalReadiness(w.ctx, w.auth, identity, underfunded), ErrCarrierUnderfunded)
	require.Equal(t, 1, readiness.calls)
	require.NoError(t, owner.FinishNativeDirectFTSource(w.ctx, w.tx, w.auth, identity, reservation, reservation.Total),
		"the native remainder may hold the entire retained partition")
	require.ErrorIs(t, owner.FinishNativeDirectFTSource(w.ctx, w.tx, w.auth, identity, reservation, reservation.Total+1),
		errDirectHolderRoute, "a remainder other than the exact retained partition is malformed")
	require.Equal(t, 2, readiness.calls, "malformed remainder is refused before another readiness observation")
	limits, digest, err := owner.NativeDirectFTPhysicalContext(w.ctx, w.binding, w.auth)
	require.NoError(t, err)
	require.Equal(t, claudeDirectFTLimits, limits)
	require.Equal(t, w.facts.OriginalHash, digest)
	key := w.recordKey(t)
	foreignJournal, err := newRegistrationRecords(&qualNativeStore{AccountsAdapter: w.store.AccountsAdapter},
		w.codec.marshaller, w.codec.hasher, w.codec.maxBytes)
	require.NoError(t, err)
	require.ErrorIs(t, owner.PersistNativeDirectFTRecord(w.ctx, w.auth, identity, foreignJournal, key, raw),
		errDirectHolderRoute, "a codec over another account adapter cannot write the source record")
	require.NoError(t, owner.ReserveNativeDirectFTRecord(w.ctx, w.auth, identity, key, uint64(len(raw))))
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	beforeBudget := w.systemValue(t, budgetKey)
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(boundary, w.store, func() error {
			return owner.PersistNativeDirectFTRecord(w.ctx, w.auth, identity, w.codec, key, raw)
		})
	})
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	require.Equal(t, raw, w.systemValue(t, key))
	require.NotEqual(t, beforeBudget, w.systemValue(t, budgetKey), "retention must update the scoped budget")
	_, cebHash, err := currentNativeValueBindingFromDependencies(w.setup.args.Dependencies.current, w.token)
	require.NoError(t, err)
	indexKey, err := directFTPaidIndexKey(w.codec, w.token, cebHash, w.binding.epoch)
	require.NoError(t, err)
	otherCEB := bytes.Clone(cebHash)
	otherCEB[0] ^= 1
	otherCEBKey, err := directFTPaidIndexKey(w.codec, w.token, otherCEB, w.binding.epoch)
	require.NoError(t, err)
	require.NotEqual(t, indexKey, otherCEBKey, "two CEBs in one epoch cannot share a paid-original index")
	otherEpochKey, err := directFTPaidIndexKey(w.codec, w.token, cebHash, w.binding.epoch+1)
	require.NoError(t, err)
	require.NotEqual(t, indexKey, otherEpochKey, "one unchanged CEB cannot merge paid originals across epochs")
	index, err := decodeDirectFTPaidIndex(w.codec, w.systemValue(t, indexKey),
		w.token, cebHash, w.binding.epoch, claudeDirectFTLimits.recordBytes)
	require.NoError(t, err)
	require.Equal(t, [][]byte{w.facts.OriginalHash}, index, "the paid original is enumerable from its exact position subject")
	system, err := w.codec.state.systemAccount()
	require.NoError(t, err)
	_, _, err = nextDirectFTPaidIndex(w.codec, system, w.token, cebHash,
		w.facts.OriginalHash, w.binding.epoch, claudeDirectFTLimits.recordBytes)
	require.Error(t, err, "the same paid original cannot be indexed twice")
	other := w.codec.hasher.Compute("synthetic second paid original")
	_, nextIndex, err := nextDirectFTPaidIndex(w.codec, system, w.token, cebHash,
		other, w.binding.epoch, claudeDirectFTLimits.recordBytes)
	require.NoError(t, err)
	second, err := decodeDirectFTPaidIndex(w.codec, nextIndex, w.token, cebHash,
		w.binding.epoch, claudeDirectFTLimits.recordBytes)
	require.NoError(t, err)
	require.Equal(t, [][]byte{w.facts.OriginalHash, other}, second)
	got, err := owner.ReadNativeDirectFTSource(w.ctx, w.auth, identity)
	require.NoError(t, err)
	require.True(t, sameNativeValueEffect(identity, got))
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	require.Error(t, owner.PersistNativeDirectFTRecord(w.ctx, w.auth, identity, w.codec, key, bad))
}

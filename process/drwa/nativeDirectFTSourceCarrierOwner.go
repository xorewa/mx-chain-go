package drwa

import (
	"bytes"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
)

// NativeDirectFTContinuationReadiness is the installed terminal result,
// refund, source-application and retained-resource service. A source cannot
// debit while that complete service is absent. This is a construction-time
// owner dependency, never a transaction-supplied permission.
type NativeDirectFTContinuationReadiness interface {
	VerifyNativeDirectFTContinuation(*HeaderTimeContext, valueEffectIdentity, CarrierReservation) error
	IsInterfaceNil() bool
}

// ArgsNativeDirectFTSourceCarrierOwner binds the existing native owners and
// explicit physical limits. The only carrier is the original transaction;
// its authenticated hash is the digest of its exact native carried bytes.
type ArgsNativeDirectFTSourceCarrierOwner struct {
	Setup                    *SetupShard
	Holder                   *HolderDecisionAdmission
	Funding                  *CarrierFunding
	GasSchedule              core.GasScheduleNotifier
	Continuation             NativeDirectFTContinuationReadiness
	RecordBytes, AmountBytes int
}

type NativeDirectFTSourceCarrierOwner struct {
	args ArgsNativeDirectFTSourceCarrierOwner
}

var _ nativeDirectFTSourceOwner = (*NativeDirectFTSourceCarrierOwner)(nil)
var _ nativeRecipientSourceEffectOwner = (*NativeDirectFTSourceCarrierOwner)(nil)

func NewNativeDirectFTSourceCarrierOwner(args ArgsNativeDirectFTSourceCarrierOwner) (*NativeDirectFTSourceCarrierOwner, error) {
	if args.Setup == nil || args.Setup.codec == nil || args.Setup.codec.state == nil ||
		args.Holder == nil || args.Holder.inputs().nativeCurrent == nil || args.Holder.NativeHolderPolicy() == nil ||
		args.Funding == nil || args.Funding.codec == nil || args.Funding.codec.state == nil ||
		args.Setup.args.Accounts != args.Funding.codec.state.accounts ||
		args.Setup.args.Accounts != args.Holder.args.Accounts ||
		check.IfNil(args.Continuation) || check.IfNil(args.GasSchedule) || args.RecordBytes <= 0 || args.AmountBytes <= 0 ||
		args.AmountBytes > args.RecordBytes || args.RecordBytes > args.Setup.codec.maxBytes {
		return nil, errDirectHolderRoute
	}
	return &NativeDirectFTSourceCarrierOwner{args: args}, nil
}

func (o *NativeDirectFTSourceCarrierOwner) IsInterfaceNil() bool { return o == nil }

func (o *NativeDirectFTSourceCarrierOwner) limits() directFTRecordLimits {
	return directFTRecordLimits{recordBytes: o.args.RecordBytes, amountBytes: o.args.AmountBytes}
}

func (o *NativeDirectFTSourceCarrierOwner) domain() ([]byte, error) {
	return o.args.Holder.inputs().nativeCurrent.verifiedNetworkDomain(o.args.Setup.codec.hasher.Size())
}

func (o *NativeDirectFTSourceCarrierOwner) VerifyNativeDirectFTSource(header *HeaderTimeContext,
	binding positionTransferBinding, auth *nativeValidation.NativeOriginalSourceAuthorization,
	policy *nativeOriginalHolderPolicy, destination []byte, quantity *big.Int, _ directHolderHeads) (valueEffectIdentity, error) {
	var none valueEffectIdentity
	if o == nil || header == nil || auth == nil || policy == nil ||
		quantity == nil || quantity.Sign() <= 0 ||
		len(quantity.Bytes()) > o.args.AmountBytes || len(binding.token) == 0 {
		return none, errDirectHolderRoute
	}
	facts := auth.Snapshot()
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || shard != facts.SourceShard || facts.Guarded || facts.Relayed ||
		len(facts.OriginalHash) != o.args.Setup.codec.hasher.Size() ||
		!bytes.Equal(facts.FeePayer, facts.Sender) ||
		len(destination) != len(core.SystemAccountAddress) ||
		o.args.Setup.args.Coordinator.ComputeId(destination) == shard {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	price, err := o.args.Funding.args.Prices.CarrierPrice(directFTKind)
	if err != nil {
		return none, err
	}
	domain, err := o.domain()
	if err != nil {
		return none, err
	}
	record := &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, token: bytes.Clone(binding.token)},
		roles: facts, origin: SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round},
		destination: bytes.Clone(destination), cebEpoch: binding.epoch, quantity: new(big.Int).Set(quantity),
		nativePayloadDigest: bytes.Clone(facts.OriginalHash), receiptIdentity: bytes.Clone(facts.OriginalHash),
		priceIdentity:  o.args.Funding.priceIdentity(directFTKind, price),
		destinationGas: price.Destination, successGas: price.Success, refundGas: price.Refund, completionGas: price.Completion}
	_, identity, err := encodeDirectFTSourceRecord(o.args.Setup.codec, domain, record, o.limits())
	if err != nil {
		return none, err
	}
	return identity, nil
}

func (o *NativeDirectFTSourceCarrierOwner) NativeDirectFTPhysicalContext(header *HeaderTimeContext,
	binding positionTransferBinding, auth *nativeValidation.NativeOriginalSourceAuthorization) (directFTRecordLimits, []byte, error) {
	if o == nil || header == nil || auth == nil || len(binding.token) == 0 {
		return directFTRecordLimits{}, nil, errDirectHolderRoute
	}
	shard, _, _, _, err := header.ExecutionCoordinates()
	facts := auth.Snapshot()
	if err != nil || shard != facts.SourceShard || len(facts.OriginalHash) != o.args.Setup.codec.hasher.Size() {
		return directFTRecordLimits{}, nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return o.limits(), bytes.Clone(facts.OriginalHash), nil
}

func (o *NativeDirectFTSourceCarrierOwner) ReserveNativeDirectFTRecord(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity, key []byte, size uint64) error {
	if o == nil || header == nil || auth == nil || identity.class != directFTKind ||
		size == 0 || size > uint64(o.args.RecordBytes) || len(identity.effect) != o.args.Setup.codec.hasher.Size() {
		return errDirectHolderRoute
	}
	expected, err := directFTSourceRecordKey(o.args.Setup.codec, auth.Snapshot().OriginalHash)
	if err != nil || !bytes.Equal(expected, key) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	shard, epoch, _, _, err := header.ExecutionCoordinates()
	if err != nil || shard != auth.Snapshot().SourceShard {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	account, err := o.args.Setup.codec.state.systemAccount()
	if err != nil {
		return err
	}
	cebEpoch, cebHash, err := currentNativeValueBindingFromDependencies(o.args.Setup.args.Dependencies.current, identity.token)
	if err != nil {
		return err
	}
	indexKey, indexValue, err := nextDirectFTPaidIndex(o.args.Setup.codec, account,
		identity.token, cebHash, auth.Snapshot().OriginalHash, cebEpoch, o.args.RecordBytes)
	if err != nil {
		return err
	}
	return o.args.Funding.budget().admitsRecords(account, epoch, true,
		scopedAdmissionWrite{key: bytes.Clone(key), value: make([]byte, size)},
		scopedAdmissionWrite{key: indexKey, value: indexValue})
}

func (o *NativeDirectFTSourceCarrierOwner) PersistNativeDirectFTRecord(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity,
	codec *registrationRecords, key, raw []byte) error {
	if o == nil || header == nil || auth == nil || codec == nil || codec.state == nil ||
		codec.state.accounts != o.args.Setup.args.Accounts ||
		identity.class != directFTKind || len(raw) == 0 || len(raw) > o.args.RecordBytes {
		return errDirectHolderRoute
	}
	// SetupShard constructs a fresh current-lifecycle codec for each native
	// original. It shares the same account journal, but has a distinct pointer.
	// Validate the supplied journal and decode through our pinned codec so a
	// caller cannot substitute a different framing or hash implementation.
	canonical := o.args.Setup.codec
	expected, err := directFTSourceRecordKey(canonical, auth.Snapshot().OriginalHash)
	if err != nil || !bytes.Equal(expected, key) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	domain, err := o.domain()
	if err != nil {
		return err
	}
	record, err := decodeDirectFTSourceRecord(canonical, domain, raw, o.limits())
	if err != nil || !sameNativeValueEffect(identity, record.identity) ||
		!bytes.Equal(record.roles.OriginalHash, auth.Snapshot().OriginalHash) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || record.origin != (SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}) ||
		shard != auth.Snapshot().SourceShard {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	account, err := canonical.state.systemAccount()
	if err != nil {
		return err
	}
	cebEpoch, cebHash, err := currentNativeValueBindingFromDependencies(o.args.Setup.args.Dependencies.current, record.identity.token)
	if err != nil || cebEpoch != record.cebEpoch {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	indexKey, indexValue, err := nextDirectFTPaidIndex(canonical, account,
		record.identity.token, cebHash, record.roles.OriginalHash, cebEpoch, o.args.RecordBytes)
	if err != nil {
		return err
	}
	return o.args.Funding.budget().retainRecords(account, epoch, true,
		scopedAdmissionWrite{key: bytes.Clone(key), value: bytes.Clone(raw)},
		scopedAdmissionWrite{key: indexKey, value: indexValue})
}

func (o *NativeDirectFTSourceCarrierOwner) VerifyNativeDirectFTTerminalReadiness(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity, reservation CarrierReservation) error {
	if o == nil || header == nil || auth == nil || check.IfNil(o.args.Continuation) ||
		identity.class != directFTKind || reservation.Legs != 1 ||
		!bytes.Equal(reservation.Identity, o.args.Funding.priceIdentity(directFTKind, reservation.Price)) ||
		reservation.LegGas == 0 || reservation.Price.Source == 0 || reservation.Price.Destination == 0 ||
		reservation.Price.Success == 0 || reservation.Price.Refund == 0 || reservation.Price.Completion == 0 {
		return errDirectHolderRoute
	}
	leg, err := carrierLegGas(reservation.Price)
	if err != nil || leg != reservation.LegGas ||
		reservation.Price.Source > math.MaxUint64-leg || reservation.Total != reservation.Price.Source+leg {
		return keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	// This one native direct-FT route has a single retained leg and no
	// authenticated surplus-gas carrier. Until the source economic owner can
	// refund an over-provisioned original, admit only the exact native built-in
	// and pinned Source+leg provision. The check precedes any token debit.
	builtInCost := o.args.GasSchedule.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer]
	if builtInCost == 0 || reservation.Remaining != builtInCost {
		return ErrCarrierUnderfunded
	}
	if _, err := o.remainingAfterSourceBuiltIn(reservation); err != nil {
		return keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	return o.args.Continuation.VerifyNativeDirectFTContinuation(header, detachNativeValueEffect(identity), reservation)
}

// remainingAfterSourceBuiltIn keeps the native built-in outside the entire
// retained Source+leg partition and caps the eventual native VM remainder.
func (o *NativeDirectFTSourceCarrierOwner) remainingAfterSourceBuiltIn(reservation CarrierReservation) (uint64, error) {
	schedule := o.args.GasSchedule.LatestGasSchedule()
	builtInCost, present := schedule["BuiltInCost"][core.BuiltInFunctionESDTTransfer]
	if !present || builtInCost == 0 || reservation.Total > math.MaxUint64-reservation.Remaining ||
		builtInCost > reservation.Remaining {
		return 0, ErrCarrierUnderfunded
	}
	return reservation.Total + reservation.Remaining - builtInCost, nil
}

func (o *NativeDirectFTSourceCarrierOwner) FinishNativeDirectFTSource(header *HeaderTimeContext,
	tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization,
	identity valueEffectIdentity, reservation CarrierReservation, remaining uint64) error {
	if o == nil || header == nil || auth == nil || tx == nil || identity.class != directFTKind ||
		remaining != reservation.Total || reservation.Legs != 1 ||
		!auth.MatchesOriginal(tx, o.args.Setup.args.Coordinator.SelfId()) {
		return errDirectHolderRoute
	}
	if err := o.VerifyNativeDirectFTTerminalReadiness(header, auth, identity, reservation); err != nil {
		return err
	}
	maximum, err := o.remainingAfterSourceBuiltIn(reservation)
	if err != nil || remaining > maximum {
		return keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	return nil
}

func (o *NativeDirectFTSourceCarrierOwner) ReadNativeDirectFTSource(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity) (valueEffectIdentity, error) {
	var none valueEffectIdentity
	if o == nil || header == nil || auth == nil || identity.class != directFTKind {
		return none, errDirectHolderRoute
	}
	key, err := directFTSourceRecordKey(o.args.Setup.codec, auth.Snapshot().OriginalHash)
	if err != nil {
		return none, err
	}
	account, err := o.args.Setup.codec.state.systemAccount()
	if err != nil {
		return none, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil || len(raw) == 0 {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	domain, err := o.domain()
	if err != nil {
		return none, err
	}
	record, err := decodeDirectFTSourceRecord(o.args.Setup.codec, domain, raw, o.limits())
	if err != nil || !sameNativeValueEffect(identity, record.identity) ||
		!bytes.Equal(record.roles.OriginalHash, auth.Snapshot().OriginalHash) {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || record.origin != (SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}) {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return detachNativeValueEffect(record.identity), nil
}

// NativeRecipientSourceContext supplies the independent original-carrier
// digest and selected physical limits to the existing finality importer.
func (o *NativeDirectFTSourceCarrierOwner) nativeRecipientSourceContext(importer *FinalityImport,
	m *recipientNativeOriginal) (directFTRecordLimits, []byte, error) {
	if o == nil || importer == nil || m == nil || m.owner != importer || m.original == nil ||
		importer != o.args.Holder.inputs().finality || len(m.originalHash) != o.args.Setup.codec.hasher.Size() {
		return directFTRecordLimits{}, nil, ErrFinalityImport
	}
	return o.limits(), bytes.Clone(m.originalHash), nil
}

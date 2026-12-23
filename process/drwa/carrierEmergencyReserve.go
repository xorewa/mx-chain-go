package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
)

// This is a record of gas already allocated by the original native output,
// not a source of gas for a later call. The original output must carry every
// LegGas in an actual SCR; upstream gas conservation checks that output.
const emergencyReservePrefix = core.ProtectedKeyPrefix + "DRWA@emergencyReserve@"
const emergencyReserveTag = "DRWA/EMERGENCY_RESERVE/candidate1"

// EmergencyGasReserve binds the prepaid native result to one token/head
// transition and the exact active price. A settled bit is written only with
// the authenticated final destination outcome and its funding outcome.
type EmergencyGasReserve struct {
	Token, Transition, Effect, PriceIdentity []byte
	Payer, OriginalHash                      []byte
	Version, LegGas, Total, GasPrice         uint64
	Legs                                     uint32
	Settled                                  []byte
	// Unspent is the per-leg gas returned by the proved native callback
	// after completion work. This record is not a refund transaction.
	Unspent []byte
}

// EmergencyFundingIdentity is supplied by protected native original ingress
// from the actual transaction and its authenticated payer, never from head
// or SCR arguments.
type EmergencyFundingIdentity struct {
	Payer, OriginalHash []byte
	GasPrice            uint64
}

func (f *CarrierFunding) emergencyReserveKey(effect []byte) ([]byte, error) {
	binding, err := f.binding(emergencyHeadCarrierClass, effect)
	if err != nil {
		return nil, err
	}
	return append([]byte(emergencyReservePrefix), binding...), nil
}

func (f *CarrierFunding) encodeEmergencyReserve(s *EmergencyGasReserve) ([]byte, error) {
	if f == nil || s == nil || len(s.Token) == 0 || len(s.Transition) != f.codec.hasher.Size() ||
		len(s.Effect) != f.codec.hasher.Size() || len(s.PriceIdentity) != f.codec.hasher.Size() ||
		len(s.Payer) != len(core.ESDTSCAddress) || len(s.OriginalHash) != f.codec.hasher.Size() || s.GasPrice == 0 ||
		s.Version == 0 || s.Legs == 0 || s.Legs > maxCarrierLegs || len(s.Settled) != 32 ||
		len(s.Unspent) != int(s.Legs)*8 {
		return nil, ErrCarrierFunding
	}
	return f.codec.frame([]byte(emergencyReserveTag), s.Token, s.Transition,
		binary.BigEndian.AppendUint64(nil, s.Version), s.Effect, s.PriceIdentity,
		binary.BigEndian.AppendUint64(nil, s.LegGas), binary.BigEndian.AppendUint64(nil, s.Total),
		binary.BigEndian.AppendUint32(nil, s.Legs), s.Settled, s.Unspent,
		s.Payer, s.OriginalHash, binary.BigEndian.AppendUint64(nil, s.GasPrice))
}

func (f *CarrierFunding) decodeEmergencyReserve(raw []byte) (*EmergencyGasReserve, error) {
	fields, err := f.codec.unframe(raw, 14)
	if err != nil {
		return nil, errors.Join(ErrCarrierFunding, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(fields[0], []byte(emergencyReserveTag)) || len(fields[3]) != 8 ||
		len(fields[6]) != 8 || len(fields[7]) != 8 || len(fields[8]) != 4 || len(fields[13]) != 8 {
		return nil, ErrCarrierFunding
	}
	s := &EmergencyGasReserve{Token: bytes.Clone(fields[1]), Transition: bytes.Clone(fields[2]),
		Version: binary.BigEndian.Uint64(fields[3]), Effect: bytes.Clone(fields[4]),
		PriceIdentity: bytes.Clone(fields[5]), LegGas: binary.BigEndian.Uint64(fields[6]),
		Total: binary.BigEndian.Uint64(fields[7]), Legs: binary.BigEndian.Uint32(fields[8]),
		Settled: bytes.Clone(fields[9]), Unspent: bytes.Clone(fields[10]),
		Payer: bytes.Clone(fields[11]), OriginalHash: bytes.Clone(fields[12]), GasPrice: binary.BigEndian.Uint64(fields[13])}
	if s.Legs == 0 || s.Legs > maxCarrierLegs || len(s.Settled) != 32 || len(s.Unspent) != int(s.Legs)*8 {
		return nil, ErrCarrierFunding
	}
	for leg := s.Legs; leg < 256; leg++ {
		if s.Settled[leg/8]&(1<<(leg%8)) != 0 {
			return nil, ErrCarrierFunding
		}
	}
	for leg := uint32(0); leg < s.Legs; leg++ {
		unspent := binary.BigEndian.Uint64(s.Unspent[leg*8 : (leg+1)*8])
		if unspent > s.LegGas || (s.Settled[leg/8]&(1<<(leg%8)) == 0 && unspent != 0) {
			return nil, ErrCarrierFunding
		}
	}
	canonical, err := f.encodeEmergencyReserve(s)
	if err != nil {
		return nil, errors.Join(ErrCarrierFunding, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(canonical, raw) {
		return nil, ErrCarrierFunding
	}
	return s, nil
}

// emergencyReservePlan checks the complete source reserve and accounts for
// the funding and custody records under one chain-global retained budget.
// Prior writes are the caller's other writes in the same native journal.
func (f *CarrierFunding) emergencyReservePlan(identity EmergencyFundingIdentity, token, transition, effect []byte, version uint64,
	legs uint32, available uint64, prior ...scopedAdmissionWrite) (scopedAdmissionWrite, *CarrierReservation, error) {
	if f == nil || len(token) == 0 || len(transition) != f.codec.hasher.Size() || version == 0 {
		return scopedAdmissionWrite{}, nil, ErrCarrierFunding
	}
	account, _, _, fundingState, err := f.acceptPlan(emergencyHeadCarrierClass, effect, legs)
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	legGas, total, remaining, err := carrierReserve(available, fundingState.Price.Source, legs, fundingState.Price)
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	key, err := f.emergencyReserveKey(effect)
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	priorValue, _, err := account.RetrieveValue(key)
	if err != nil {
		return scopedAdmissionWrite{}, nil, keepNodeLocalFault(err, ErrCarrierFunding)
	} else if len(priorValue) != 0 {
		return scopedAdmissionWrite{}, nil, ErrCarrierFunding
	}
	state := &EmergencyGasReserve{Token: bytes.Clone(token), Transition: bytes.Clone(transition),
		Effect: bytes.Clone(effect), PriceIdentity: bytes.Clone(fundingState.Identity), Version: version,
		LegGas: legGas, Total: total, Legs: legs, Settled: make([]byte, 32), Unspent: make([]byte, int(legs)*8),
		Payer: bytes.Clone(identity.Payer), OriginalHash: bytes.Clone(identity.OriginalHash), GasPrice: identity.GasPrice}
	value, err := f.encodeEmergencyReserve(state)
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	write := scopedAdmissionWrite{key: key, value: value}
	fundingWrite, err := f.acceptWrite(emergencyHeadCarrierClass, effect, legs)
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	_, _, epoch, err := f.args.Block.ExecutingBlock()
	if err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	writes := append(append(append([]scopedAdmissionWrite(nil), prior...), fundingWrite), write)
	if err = f.budget().admitsRecords(account, epoch, true, writes...); err != nil {
		return scopedAdmissionWrite{}, nil, err
	}
	return write, &CarrierReservation{Identity: bytes.Clone(fundingState.Identity), Price: fundingState.Price,
		Legs: legs, LegGas: legGas, Total: total, Remaining: remaining}, nil
}

// AcceptEmergencyReserve is called by the original token transition only.
// The caller must retain every original gas-bearing leg in the same VM output
// and journal. A later call can settle the record, but cannot spend its gas.
func (f *CarrierFunding) AcceptEmergencyReserve(identity EmergencyFundingIdentity, token, transition, effect []byte, version uint64,
	legs uint32, available uint64) (*CarrierReservation, error) {
	write, quoted, err := f.emergencyReservePlan(identity, token, transition, effect, version, legs, available)
	if err != nil {
		return nil, err
	}
	reserved, err := f.Accept(emergencyHeadCarrierClass, effect, legs, available)
	if err != nil {
		return nil, err
	}
	if reserved.Total != quoted.Total || reserved.LegGas != quoted.LegGas || !bytes.Equal(reserved.Identity, quoted.Identity) {
		return nil, ErrCarrierFunding
	}
	account, err := f.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	_, _, epoch, err := f.args.Block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	if err = f.budget().retain(account, epoch, write); err != nil {
		return nil, err
	}
	return reserved, nil
}

// ReadEmergencyReserve returns the exact retained custody record. Absence is
// not a completed or refundable effect.
func (f *CarrierFunding) ReadEmergencyReserve(effect []byte) (*EmergencyGasReserve, error) {
	key, err := f.emergencyReserveKey(effect)
	if err != nil {
		return nil, err
	}
	account, err := f.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	s, err := f.decodeEmergencyReserve(raw)
	if err != nil {
		return nil, errors.Join(ErrCarrierFunding, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(s.Effect, effect) {
		return nil, ErrCarrierFunding
	}
	return s, nil
}

// settleEmergencyReserve is entered only after the emergency owner verifies
// the exact canonical-final destination item. It applies the original priced
// outcome and custody bit in the same native journal as that proof's history
// slot. The result's Remaining is returned to the native callback executor;
// this retained record is never used to create a later gas-bearing output.
func (f *CarrierFunding) settleEmergencyReserve(effect []byte, leg uint32, provided uint64) (CarrierOutcomeResult, error) {
	s, err := f.ReadEmergencyReserve(effect)
	if err != nil || s == nil || leg >= s.Legs || provided > s.LegGas {
		return CarrierOutcomeResult{}, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	funding, err := f.Read(emergencyHeadCarrierClass, effect)
	if err != nil || funding == nil || funding.Legs != s.Legs || !bytes.Equal(funding.Identity, s.PriceIdentity) {
		return CarrierOutcomeResult{}, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	legGas, total, _, err := carrierReserve(^uint64(0), funding.Price.Source, s.Legs, funding.Price)
	if err != nil || legGas != s.LegGas || total != s.Total {
		return CarrierOutcomeResult{}, ErrCarrierFunding
	}
	settled := s.Settled[leg/8]&(1<<(leg%8)) != 0
	if settled != funding.HasOutcome(leg) {
		return CarrierOutcomeResult{}, ErrCarrierFunding
	}
	result, err := f.Outcome(emergencyHeadCarrierClass, effect, leg, provided)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	if result.Applied == settled {
		return CarrierOutcomeResult{}, ErrCarrierFunding
	}
	if !result.Applied {
		return result, nil
	}
	s.Settled[leg/8] |= 1 << (leg % 8)
	binary.BigEndian.PutUint64(s.Unspent[leg*8:(leg+1)*8], result.Remaining)
	value, err := f.encodeEmergencyReserve(s)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	key, err := f.emergencyReserveKey(effect)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	account, err := f.codec.state.systemAccount()
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	_, _, epoch, err := f.args.Block.ExecutingBlock()
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	if err = f.budget().retain(account, epoch, scopedAdmissionWrite{key, value}); err != nil {
		return CarrierOutcomeResult{}, err
	}
	return result, nil
}

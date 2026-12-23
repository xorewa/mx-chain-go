package drwa

import (
	"math/bits"

	"github.com/multiversx/mx-chain-go/vm"
)

// recipientGasPlan is symbolic. No production tariff is selected here; a
// future admitted resource owner must supply and verify every component.
// The recipient route is closed and tests use explicitly synthetic units.
type recipientGasPlan struct {
	gate, queue, evaluation, evaluations, outcome, completion uint64
}

func (p recipientGasPlan) retained(provided uint64) (uint64, error) {
	if p.evaluation == 0 || p.evaluations == 0 || p.outcome == 0 || p.completion == 0 {
		return 0, vm.DRWAConfigFault("recipient funded plan")
	}
	hi, evaluationTotal := bits.Mul64(p.evaluation, p.evaluations)
	if hi != 0 {
		return 0, vm.DRWAConfigFault("recipient funded plan overflow")
	}
	components := []uint64{p.gate, p.queue, evaluationTotal, p.outcome, p.completion}
	var required uint64
	for _, component := range components {
		var carry uint64
		required, carry = bits.Add64(required, component, 0)
		if carry != 0 {
			return 0, vm.DRWAConfigFault("recipient funded plan overflow")
		}
	}
	if provided < required {
		return 0, vm.DRWAConfigFault("recipient funded plan underprovisioned")
	}
	return provided - p.gate - p.queue, nil
}

// consumeEvaluation debits one caller-verified unit amount from a PENDING
// effect and asks the installed fee owner to book exactly those used units in
// the same rollback operation. A terminal duplicate books nothing. It emits
// no carrier and chooses no gas value or tariff.
func (s *recipientPendingRecords) consumeEvaluation(op *rollbackOperation, epoch uint32, effect []byte,
	units uint64, book func(*rollbackOperation, uint64, uint64) error) error {
	if err := s.readyEnabled(op); err != nil {
		return err
	}
	if units == 0 || book == nil {
		return vm.DRWAConfigFault("recipient evaluation charge")
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return vm.DRWALocalRecordFault("recipient evaluation account", err)
	}
	record, err := s.readEffect(account, effect)
	if err != nil {
		return err
	}
	if record.phase != recipientEffectPending {
		return nil // exactly-once terminal barrier
	}
	if record.retainedUnits <= units {
		return vm.DRWALocalRecordFault("recipient retained units exhausted", errRecipientPendingRecord)
	}
	next := *record
	next.retainedUnits -= units
	if err = s.write(op, epoch, next); err != nil {
		return err
	}
	return op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		if err := book(op, record.gasPrice, units); err != nil {
			return vm.DRWALocalRecordFault("recipient deferred fee booking", err)
		}
		return nil
	})
}

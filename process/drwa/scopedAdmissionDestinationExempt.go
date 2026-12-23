package drwa

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// OQ4 is deliberately unwired. A candidate genesis for a test-enabled route
// must provision this exact 32-byte item alongside the existing budget and
// withdrawal-exempt items. Missing or malformed data is never treated as zero.
const scopedDestinationExemptKey = scopedAdmissionPrefix + "destinationExempt"

func (s *scopedAdmissionRecords) readDestinationExempt(read retainedRead, epoch uint32) (retainedUsage, error) {
	var none retainedUsage
	if s == nil || !s.EnableOQ4DestinationExemptBudget || read == nil {
		return none, vm.DRWAConfigFault("OQ4 destination exempt reader")
	}
	raw, err := read([]byte(scopedDestinationExemptKey))
	if err != nil {
		return none, vm.DRWALocalRecordFault("OQ4 destination exempt record", err)
	}
	if len(raw) != 32 {
		return none, errScopedAdmission
	}
	if uint64(epoch) < binary.BigEndian.Uint64(raw[16:]) {
		return none, errScopedAdmission
	}
	rate := binary.BigEndian.Uint64(raw[24:])
	if uint64(epoch) > binary.BigEndian.Uint64(raw[16:]) {
		rate = 0
	}
	return retainedUsage{count: binary.BigEndian.Uint64(raw), size: binary.BigEndian.Uint64(raw[8:]), rate: rate}, nil
}

// retainDestinationExempt records an already-debited obligation without
// raising the ordinary budget record beyond any of its three limits. Its own
// count, bytes and per-epoch rate are truthful, and ordinary admissions sum
// these dimensions when the OQ4 switch is enabled.
func (s *scopedAdmissionRecords) retainDestinationExempt(account state.UserAccountHandler, epoch uint32, write scopedAdmissionWrite) error {
	if s == nil || !s.EnableOQ4DestinationExemptBudget || len(write.key) == 0 || len(write.value) == 0 {
		return errScopedAdmission
	}
	if _, err := s.retainedBudget(account, epoch); err != nil {
		return err
	}
	if _, _, err := s.exemptWrites(account, epoch); err != nil {
		return err
	}
	usage, err := s.readDestinationExempt(accountRetainedRead(account), epoch)
	if err != nil {
		return err
	}
	prior, _, err := account.RetrieveValue(write.key)
	if err != nil {
		return err
	}
	if len(prior) != 0 && len(prior) != len(write.value) {
		return errScopedAdmission
	}
	if len(prior) == 0 {
		room := uint64(len(write.key)) + uint64(len(write.value))
		if usage.count == math.MaxUint64 || usage.rate == math.MaxUint64 || room > math.MaxUint64-usage.size {
			return errScopedAdmission
		}
		usage.count++
		usage.size += room
		usage.rate++
	}
	if err = account.SaveKeyValue(write.key, bytes.Clone(write.value)); err != nil {
		return err
	}
	if len(prior) == 0 {
		next := make([]byte, 32)
		binary.BigEndian.PutUint64(next, usage.count)
		binary.BigEndian.PutUint64(next[8:], usage.size)
		binary.BigEndian.PutUint64(next[16:], uint64(epoch))
		binary.BigEndian.PutUint64(next[24:], usage.rate)
		if err = account.SaveKeyValue([]byte(scopedDestinationExemptKey), next); err != nil {
			return err
		}
	}
	return s.codec.state.accounts.SaveAccount(account)
}

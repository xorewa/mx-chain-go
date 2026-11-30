package transaction_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/transaction"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): ObserveNativeValidation, 14/16. Its two uncovered refusals are
// the observation that cannot be reproduced from the bytes it was made of:
// L78-80 (CheckValidity passed but the intercepted object gives no receipt)
// and L81-83 (the receipt does not verify against the transaction it was made
// from). With a deterministic marshalizer neither happens; a marshalizer
// whose output changes after the first n calls reaches each. Both are
// refusals with ErrNativeValidationNotObserved, never a receipt.

// qualCICovShiftingMarshalizer returns the gogo encoding for its first `stable`
// Marshal calls and that encoding with one byte appended afterwards; Unmarshal
// is the gogo one.
type qualCICovShiftingMarshalizer struct {
	marshal.GogoProtoMarshalizer
	stable, calls int
}

func (m *qualCICovShiftingMarshalizer) Marshal(obj interface{}) ([]byte, error) {
	m.calls++
	raw, err := m.GogoProtoMarshalizer.Marshal(obj)
	if err != nil || m.stable < 0 || m.calls <= m.stable {
		return raw, err
	}
	return append(raw, 0), nil
}
func (m *qualCICovShiftingMarshalizer) IsInterfaceNil() bool { return m == nil }

func TestQualCICovObservationThatCannotBeReproducedIsRefused(t *testing.T) {
	// The control and the count: with a marshalizer that never shifts, the
	// observation succeeds; the number of Marshal calls it makes is measured.
	w := qualSP223HNew(t)
	counting := &qualCICovShiftingMarshalizer{stable: -1}
	w.source.ProtoMarshalizer = counting
	tx := w.signed(core.ESDTSCAddress, "DRWARegisterToken@00@01@02", nil)
	receipt, err := transaction.ObserveNativeValidation(w.source, tx)
	require.NoError(t, err)
	require.NotNil(t, receipt)
	total := counting.calls
	t.Logf("CI-COV ObserveNativeValidation: %d Marshal calls on the protocol marshalizer", total)
	require.GreaterOrEqual(t, total, 3, "the encoding, the receipt's re-encoding, the verification's re-encoding")

	// Every later call shifted, from each position after the first: the
	// observation is refused at whichever check meets the changed bytes first.
	for stable := 1; stable < total; stable++ {
		w := qualSP223HNew(t)
		w.source.ProtoMarshalizer = &qualCICovShiftingMarshalizer{stable: stable}
		tx := w.signed(core.ESDTSCAddress, "DRWARegisterToken@00@01@02", nil)
		receipt, err := transaction.ObserveNativeValidation(w.source, tx)
		require.ErrorIs(t, err, transaction.ErrNativeValidationNotObserved, "shifted after call %d", stable)
		require.Nil(t, receipt, "shifted after call %d", stable)
	}
}

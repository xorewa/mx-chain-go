package transaction

import (
	"math"
	"reflect"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// qualSP223HugeCapacity returns an empty slice over one real byte whose
// header claims the given capacity. Nothing is allocated for that capacity
// and nothing reads past the one byte: only cap() is ever taken of it.
func qualSP223HugeCapacity(capacity int) []byte {
	s := make([]byte, 0, 1)
	(*reflect.SliceHeader)(unsafe.Pointer(&s)).Cap = capacity
	return s
}

// RetainedSize adds the receipt's buffer capacities and refuses with -1 when
// the sum would pass the largest signed size. No buffer of such a capacity
// can be allocated, so the refusal cannot be reached by a receipt the product
// builds; this test reaches it with a slice HEADER that claims the capacity
// (see qualSP223HugeCapacity) - a hand-built input, not a product path. It
// shows what the guard does when it fires: -1 for each of the three buffers,
// at the exact boundary, and the ordinary size one byte below it.
func TestQualSP223ReceiptRetainedSizeRefusesACapacityThatOverflows(t *testing.T) {
	base := (&NativeValidationReceipt{}).RetainedSize()
	require.Positive(t, base, "the receipt's own bytes")
	largest := math.MaxInt - int(base)
	for name, build := range map[string]func(int) *NativeValidationReceipt{
		"original": func(c int) *NativeValidationReceipt {
			return &NativeValidationReceipt{original: qualSP223HugeCapacity(c)}
		},
		"inner": func(c int) *NativeValidationReceipt { return &NativeValidationReceipt{inner: qualSP223HugeCapacity(c)} },
		"hash":  func(c int) *NativeValidationReceipt { return &NativeValidationReceipt{hash: qualSP223HugeCapacity(c)} },
	} {
		require.EqualValues(t, math.MaxInt, build(largest).RetainedSize(), "%s: the largest capacity that still fits", name)
		require.EqualValues(t, -1, build(largest+1).RetainedSize(), "%s: one more does not", name)
		require.EqualValues(t, -1, build(math.MaxInt).RetainedSize(), name)
	}
	// Two buffers that fit alone and not together.
	both := &NativeValidationReceipt{original: qualSP223HugeCapacity(largest), hash: qualSP223HugeCapacity(1)}
	require.EqualValues(t, -1, both.RetainedSize())
}

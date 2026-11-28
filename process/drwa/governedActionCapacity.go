package drwa

import "encoding/binary"

// governedActionCapacityFits verifies that the configured total can actually
// be represented by the existing native Batch aggregate within its byte bound.
// Every member has a fixed-size action ID and one category byte. This computes
// the native framed size arithmetically, without allocating a full aggregate or
// selecting any profile's numeric capacity.
func governedActionCapacityFits(total, hashBytes, maxBytes uint64) bool {
	if total == 0 {
		return false
	}
	_, fits := governedActionAggregateEncodedBytes(total, hashBytes, maxBytes)
	return fits
}

// governedActionAggregateEncodedBytes measures a single aggregate at the given
// member count, including its empty framing. It does not select profile
// capacities, allocate any member entries or measure native storage/gas costs.
func governedActionAggregateEncodedBytes(count, hashBytes, maxBytes uint64) (uint64, bool) {
	// The native codec takes int-sized inputs. Keeping the inputs within this
	// range makes the small framing additions below safe in uint64.
	if hashBytes == 0 || hashBytes > maxBytes || maxBytes > uint64(^uint(0)>>1) {
		return 0, false
	}
	width := func(payload uint64) uint64 {
		var encoded [binary.MaxVarintLen64]byte
		return 1 + uint64(binary.PutUvarint(encoded[:], payload)) + payload
	}
	member := width(width(hashBytes) + width(1))
	fixed := 2*width(8) + width(hashBytes)
	if fixed >= maxBytes || count > (maxBytes-fixed)/member {
		return 0, false
	}
	// The division above also proves that this multiplication cannot overflow.
	entries := width(count * member)
	if entries > maxBytes-fixed {
		return 0, false
	}
	return fixed + entries, true
}

// governedActionCapacityFootprint reports four occupancy observations of the
// SAME authoritative aggregate. The ordinary-only and protected-only sizes are
// not separate stores and must never be added as separate state allocations.
type governedActionCapacityFootprint struct {
	emptyBytes, ordinaryOnlyBytes, protectedOnlyBytes, totalBytes uint64
}

// measureGovernedActionCapacity presents the encoded aggregate footprint of a
// caller-supplied finite partition. No release profile, scheduling, funding or
// authorization choice is implied by a representable configuration.
func measureGovernedActionCapacity(total, ordinary, protected, hashBytes, maxBytes uint64) (governedActionCapacityFootprint, bool) {
	if ordinary > total || protected != total-ordinary || protected == 0 {
		return governedActionCapacityFootprint{}, false
	}
	totalBytes, fits := governedActionAggregateEncodedBytes(total, hashBytes, maxBytes)
	if !fits {
		return governedActionCapacityFootprint{}, false
	}
	// The encoded size is nondecreasing in member count. The smaller counts
	// have the same framing and are bounded by the verified full size.
	emptyBytes, _ := governedActionAggregateEncodedBytes(0, hashBytes, maxBytes)
	ordinaryBytes, _ := governedActionAggregateEncodedBytes(ordinary, hashBytes, maxBytes)
	protectedBytes, _ := governedActionAggregateEncodedBytes(protected, hashBytes, maxBytes)
	return governedActionCapacityFootprint{emptyBytes, ordinaryBytes, protectedBytes, totalBytes}, true
}

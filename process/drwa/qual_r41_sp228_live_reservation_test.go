package drwa

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The reservation arithmetic is tested on independent, detached document
// representations: no authority, credentials, operation or target is used.
func TestQualR41SP228LiveReservationArithmetic(t *testing.T) {
	for _, c := range []struct {
		used, addition, limit uint64
		want                  bool
	}{
		{0, 10, 10, true},
		{4, 6, 10, true},
		{4, 7, 10, false},
		{11, 0, 10, false},
		{math.MaxUint64 - 1, 1, math.MaxUint64, true},
		{math.MaxUint64, 1, math.MaxUint64, false},
	} {
		require.Equal(t, c.want, protectedReservationFits(c.used, c.addition, c.limit))
	}

	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	for _, envelope := range [][]byte{[]byte("document"), make([]byte, 127), make([]byte, 128)} {
		digest := []byte("document digest")
		encode := func(status string) int {
			raw, err := batch.New(envelope, digest, []byte(status), []byte{1}, make([]byte, 8), make([]byte, 8), nil).Marshal()
			require.NoError(t, err)
			return len(raw)
		}
		for _, status := range []string{"PROPOSED", "EXECUTABLE", "IN_PROGRESS"} {
			got, err := protectedLiveRecordGrowth(codec, envelope, digest, status)
			require.NoError(t, err)
			require.Equal(t, uint64(encode("IN_PROGRESS")-encode(status)), got)
		}
	}
	// Unavailable document framing and non-live record shapes cannot yield
	// a usable live reservation.
	small := &registrationRecords{marshaller: codec.marshaller, maxBytes: 1}
	_, err := protectedLiveRecordGrowth(small, []byte("document"), []byte("digest"), "PROPOSED")
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	_, err = protectedLiveRecordGrowth(codec, []byte("document"), []byte("digest"), "non-live document status")
	require.ErrorIs(t, err, errGovernedActionRecord)
	doc, contentDigest := []byte("document"), []byte("digest")
	proposed, err := batch.New(doc, contentDigest, []byte("PROPOSED"), []byte{1}, make([]byte, 8), make([]byte, 8), nil).Marshal()
	require.NoError(t, err)
	exactCurrent := &registrationRecords{marshaller: codec.marshaller, maxBytes: len(proposed)}
	_, err = protectedLiveRecordGrowth(exactCurrent, doc, contentDigest, "PROPOSED")
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
}

package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualX29D01CurrentizationRefusesLocalCEBDecodeFailure(t *testing.T) {
	source, world, request := qualFresh19D01Native(t, false)
	require.NoError(t, source.checkRetainedCurrentization(world.ctx, request))

	current, _, err := world.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	before, journal := qualSP224State(t, world.store)

	// The installed dependency decoder retains the original codec. Inject
	// the failure only in the consumer's decode of the same verified bytes.
	original := world.gate.codec
	consumer := *original
	decodeFailure := errors.New("test consumer CEB decode failure")
	attempts := 0
	consumer.marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled: original.marshaller.Marshal,
		UnmarshalCalled: func(value interface{}, raw []byte) error {
			if bytes.Equal(current.body, raw) {
				attempts++
				return decodeFailure
			}
			return original.marshaller.Unmarshal(value, raw)
		},
	}
	world.gate.codec = &consumer
	t.Cleanup(func() { world.gate.codec = original })

	require.ErrorIs(t, source.checkRetainedCurrentization(world.ctx, request), errD01Enrollment)
	require.Equal(t, 1, attempts)
	after, entries := qualSP224State(t, world.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, entries)
}

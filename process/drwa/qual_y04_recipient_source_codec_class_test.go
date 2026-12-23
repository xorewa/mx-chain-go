package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY04RecipientSourceCodecCauseAtFirstConsumer(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	for _, step := range []string{"record unframe", "record reencode"} {
		for _, local := range []bool{false, true} {
			name := step + "/deterministic"
			if local {
				name = step + "/node-local"
			}
			t.Run(name, func(t *testing.T) {
				codec := *s.codec
				original := codec.marshaller
				cause := errors.New("test recipient source codec cause")
				injected := error(cause)
				wantClass := vm.DRWADeterministic
				if local {
					injected = vm.DRWALocalRecordFault("test recipient codec unavailable", cause)
					wantClass = vm.DRWANodeLocal
				}
				calls, failAt := 0, 0
				codec.marshaller = &marshallerMock.MarshalizerStub{
					MarshalCalled: func(value interface{}) ([]byte, error) {
						calls++
						if step == "record reencode" && calls == failAt {
							return nil, injected
						}
						return original.Marshal(value)
					},
					UnmarshalCalled: func(value interface{}, raw []byte) error {
						if step == "record unframe" {
							if _, ok := value.(*batch.Batch); ok {
								return injected
							}
						}
						return original.Unmarshal(value, raw)
					},
				}
				if step == "record reencode" {
					got, err := s.m.decodeSourceEffect(s.undecoded(), &codec, s.domain, s.token, s.destination, s.amount)
					require.NoError(t, err)
					require.NotNil(t, got)
					require.Greater(t, calls, 1)
					failAt, calls = calls, 0
				}
				got, err := s.m.decodeSourceEffect(s.undecoded(), &codec, s.domain, s.token, s.destination, s.amount)
				require.Nil(t, got)
				require.ErrorIs(t, err, cause)
				if step == "record reencode" {
					require.ErrorIs(t, err, errInvalidRegistrationRecord)
				} else {
					require.ErrorIs(t, err, errDirectHolderRoute)
				}
				require.ErrorIs(t, err, ErrFinalityImport)
				require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			})
		}
	}
}

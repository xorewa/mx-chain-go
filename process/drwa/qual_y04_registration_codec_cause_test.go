package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY04RegistrationDecodeCanonicalCauseAtFirstConsumer(t *testing.T) {
	for _, step := range []string{"body canonical reencode", "intent identity reencode"} {
		for _, local := range []bool{false, true} {
			name := step + "/deterministic"
			if local {
				name = step + "/node-local"
			}
			t.Run(name, func(t *testing.T) {
				store, records, _, id := qualRecordStore(t)
				_, raw, _, _ := qualRecordBody()
				original := records.marshaller
				cause := errors.New("test canonical registration codec cause")
				injected := error(cause)
				want := vm.DRWADeterministic
				if local {
					injected = vm.DRWALocalRecordFault("test registration codec unavailable", cause)
					want = vm.DRWANodeLocal
				}
				calls, failAt := 0, 0
				records.marshaller = &marshallerMock.MarshalizerStub{
					MarshalCalled: func(value interface{}) ([]byte, error) {
						calls++
						if failAt > 0 && calls == failAt {
							return nil, injected
						}
						return original.Marshal(value)
					},
					UnmarshalCalled: func(value interface{}, encoded []byte) error {
						return original.Unmarshal(value, encoded)
					},
				}
				decode := func() error {
					if step == "body canonical reencode" {
						_, err := records.decodeBody(raw)
						return err
					}
					_, err := records.decodeIntentRecord(id, qualRecordFrame(raw, []byte("OPEN"), nil))
					return err
				}
				require.NoError(t, decode())
				require.Greater(t, calls, 1, "the last marshal follows the input unframe")
				failAt, calls = calls, 0
				root, err := store.RootHash()
				require.NoError(t, err)
				journal := store.JournalLen()
				fault := decode()
				require.Equal(t, failAt, calls, "the injected marshal is the final canonical reencode")
				require.ErrorIs(t, fault, cause)
				require.ErrorIs(t, fault, errInvalidRegistrationRecord)
				require.Equal(t, want, vm.ClassOfDRWAError(fault))
				if local {
					require.ErrorIs(t, fault, vm.ErrDRWAExecution)
				} else {
					require.NotErrorIs(t, fault, vm.ErrDRWAExecution)
				}
				after, err := store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, store.JournalLen())
			})
		}
	}
}

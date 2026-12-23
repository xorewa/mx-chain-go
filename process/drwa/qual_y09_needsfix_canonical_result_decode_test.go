package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixCanonicalResultNativeDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("canonical witness decoder", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCanonicalTestFixture(t, 1, 2)
			producerHeader, err := f.reader.header(f.w.Account.Header, 1)
			require.NoError(t, err)
			_, err = f.reader.decodeProof(f.w.HeaderProof, producerHeader, f.hash(f.w.Account.Header))
			require.NoError(t, err)
			before := f.snapshot(t)
			native := f.reader.accounts.args.Marshaller
			defer func() { f.reader.accounts.args.Marshaller = native }()
			for _, source := range []struct {
				name string
				raw  []byte
				read func() error
			}{
				{"header", f.w.Account.Header, func() error {
					_, e := f.reader.header(f.w.Account.Header, 1)
					return e
				}},
				{"proof", f.w.HeaderProof, func() error {
					_, e := f.reader.decodeProof(f.w.HeaderProof, producerHeader, f.hash(f.w.Account.Header))
					return e
				}},
			} {
				t.Run(source.name, func(t *testing.T) {
					cause := errors.New("selected native witness decoder unavailable")
					reached := 0
					f.reader.accounts.args.Marshaller = &testscommon.MarshallerStub{
						MarshalCalled: native.Marshal,
						UnmarshalCalled: func(obj interface{}, data []byte) error {
							if bytes.Equal(data, source.raw) {
								reached++
								return tc.wrap(cause)
							}
							return native.Unmarshal(obj, data)
						},
					}
					err := source.read()
					require.Equal(t, 1, reached, "the selected native witness decoder was reached")
					require.ErrorIs(t, err, ErrInvalidAccountWitness)
					require.ErrorIs(t, err, cause)
					require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
					require.Equal(t, before, f.snapshot(t))
				})
			}
		})
	}
}

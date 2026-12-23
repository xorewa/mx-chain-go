package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixCreatorRoleItemDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("creator role item", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp236New(t, core.NonFungibleV2)
			w.applied(w.create([]byte{1}))
			old := bytes.Clone(w.origin)
			_, legs := w.meta.open(w.handover(old, w.successor, "creator role decoder fault"))
			require.Len(t, legs, 1)
			roleItem := w.item(old, w.rolesKey())
			require.NotEmpty(t, roleItem)
			native := w.function.args.Marshaller
			defer func() { w.function.args.Marshaller = native }()
			cause := errors.New("selected creator role decoder unavailable")
			reads := 0
			w.function.args.Marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if _, ok := obj.(*esdt.ESDTRoles); ok && bytes.Equal(data, roleItem) {
						reads++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			err := w.refusedLeg("selected creator role item", legs[0])
			require.Equal(t, 1, reads, "the creator role item decoder was reached")
			require.ErrorIs(t, err, errAdminCarrier)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			w.function.args.Marshaller = native
			_, err = w.deliver(legs[0])
			require.NoError(t, err, "the unchanged leg succeeds after the decoder recovers")
		})
	}
}

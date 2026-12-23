package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixStoredBurnReadinessDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("burn readiness record", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := closingEActivationNew(t)
			token := []byte(closingEToken)
			require.NoError(t, c.inBlock(func() error {
				_, err := c.readiness.Open(&vmcommon.VMOutput{}, BurnForAllReadinessRequest{
					TokenID: token, Family: []byte(core.FungibleESDT), Origin: c.w.hash("registration"),
					Binding: "CURRENT_CEB", Epoch: 2}, 100000)
				return err
			}))
			selected, err := c.readiness.load(token)
			require.NoError(t, err)
			require.NotNil(t, selected)
			account, err := c.readiness.codec.state.systemAccount()
			require.NoError(t, err)
			raw, _, err := account.RetrieveValue(c.readiness.key(token))
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			root, journal := qualSP224State(t, c.f.store)
			codec := c.readiness.codec
			native := codec.marshaller
			defer func() { codec.marshaller = native }()
			cause := errors.New("stored burn readiness decoder unavailable")
			reached := 0
			codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			selected, err = c.readiness.load(token)
			require.Nil(t, selected)
			require.Equal(t, 1, reached, "the stored readiness decoder was reached")
			require.ErrorIs(t, err, ErrInvalidBurnForAllReadiness)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, c.f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestY09NeedsfixStoredBurnReadinessReencodeKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("burn readiness reencode", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := closingEActivationNew(t)
			token := []byte(closingEToken)
			require.NoError(t, c.inBlock(func() error {
				_, err := c.readiness.Open(&vmcommon.VMOutput{}, BurnForAllReadinessRequest{
					TokenID: token, Family: []byte(core.FungibleESDT), Origin: c.w.hash("registration"),
					Binding: "CURRENT_CEB", Epoch: 2}, 100000)
				return err
			}))
			selected, err := c.readiness.load(token)
			require.NoError(t, err)
			require.NotNil(t, selected)
			root, journal := qualSP224State(t, c.f.store)
			codec := c.readiness.codec
			native := codec.marshaller
			defer func() { codec.marshaller = native }()
			cause := errors.New("retained readiness canonical reencode unavailable")
			marshals := 0
			codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if _, ok := obj.(*batch.Batch); ok {
						marshals++
						if marshals == 2 {
							return nil, tc.wrap(cause)
						}
					}
					return native.Marshal(obj)
				},
				UnmarshalCalled: native.Unmarshal,
			}
			selected, err = c.readiness.load(token)
			require.Nil(t, selected)
			require.Equal(t, 2, marshals, "canonical reencode followed the successful stored decode")
			require.ErrorIs(t, err, ErrInvalidBurnForAllReadiness)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, c.f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

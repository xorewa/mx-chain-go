package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixStoredAdminHistoryDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("stored admin history", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp232New(t)
			token := []byte(sp232Token)
			open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
				Hasher: w.meta.hasher, RecordBytes: 4096})
			require.NoError(t, err)
			require.NoError(t, w.effects.SetOpenEffects(open))
			require.NoError(t, open.Initialize(token))
			id, _ := w.open(w.limited())
			account, err := w.effects.codec.state.systemAccount()
			require.NoError(t, err)
			raw, _, err := account.RetrieveValue(w.effects.historyEntryKey(id))
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			fields, err := w.effects.historyEntry(account, token, id)
			require.NoError(t, err, "the exact retained entry decodes before the source fault")
			require.Len(t, fields, 6)
			root, journal := qualSP224State(t, w.meta.store)

			codec := w.effects.codec
			native := codec.marshaller
			defer func() { codec.marshaller = native }()
			cause := errors.New("stored admin history decoder unavailable")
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
			fields, err = w.effects.historyEntry(account, token, id)
			require.Nil(t, fields)
			require.Equal(t, 1, reached, "the stored history entry decoder was reached")
			require.ErrorIs(t, err, ErrInvalidAdminEffect)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, w.meta.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

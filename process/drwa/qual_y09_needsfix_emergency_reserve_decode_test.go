package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixStoredEmergencyReserveDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("emergency reserve", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			token := []byte("RWA-abcdef")
			effect := w.o.codec.hasher.Compute("selected emergency reserve")
			transition := w.o.codec.hasher.Compute("selected emergency transition")
			identity := EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x46}, len(core.ESDTSCAddress)),
				OriginalHash: w.o.codec.hasher.Compute("selected emergency payer"), GasPrice: 1}
			_, err := w.funding.AcceptEmergencyReserve(identity, token, transition, effect, 1, 3, 1000)
			require.NoError(t, err)
			selected, err := w.funding.ReadEmergencyReserve(effect)
			require.NoError(t, err)
			require.Equal(t, effect, selected.Effect)
			key, err := w.funding.emergencyReserveKey(effect)
			require.NoError(t, err)
			account, err := w.funding.codec.state.systemAccount()
			require.NoError(t, err)
			raw, _, err := account.RetrieveValue(key)
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			root, journal := w.n.root(), w.n.store.JournalLen()
			codec := w.funding.codec
			native := codec.marshaller
			defer func() { codec.marshaller = native }()
			cause := errors.New("retained emergency reserve decoder unavailable")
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
			selected, err = w.funding.ReadEmergencyReserve(effect)
			require.Nil(t, selected)
			require.Equal(t, 1, reached, "the retained reserve decoder was reached")
			require.ErrorIs(t, err, ErrCarrierFunding)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())

			// A valid decoded record is re-encoded for canonical readback.
			// Its encoder can fail independently of the selected decoder.
			encodeCause := errors.New("retained emergency reserve encoder unavailable")
			encoded := 0
			decoded := false
			codec.marshaller = &testscommon.MarshallerStub{
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						decoded = true
					}
					return native.Unmarshal(obj, data)
				},
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if _, ok := obj.(*batch.Batch); ok && decoded {
						encoded++
						if encoded == 2 {
							return nil, tc.wrap(encodeCause)
						}
					}
					return native.Marshal(obj)
				},
			}
			selected, err = w.funding.ReadEmergencyReserve(effect)
			require.Nil(t, selected)
			require.Equal(t, 2, encoded, "the canonical reserve encoder followed successful unframe")
			require.ErrorIs(t, err, ErrCarrierFunding)
			require.ErrorIs(t, err, encodeCause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
		})
	}
}

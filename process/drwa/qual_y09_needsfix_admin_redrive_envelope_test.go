package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixAdminRedriveRetainedEnvelopeDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("retained admin leg", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp232New(t)
			id, _ := w.open(w.limited())
			raw, err := w.effects.Leg(id, 0)
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			carrier, err := w.effects.carrier()
			require.NoError(t, err)
			decoded, err := carrier.decode(raw)
			require.NoError(t, err)
			require.Equal(t, id, decoded.effectID)
			root, journal := qualSP224State(t, w.meta.store)
			codec := w.effects.codec
			native := codec.marshaller
			defer func() { codec.marshaller = native }()
			cause := errors.New("retained admin leg decoder unavailable")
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
			output := &vmcommon.VMOutput{}
			remaining, err := w.effects.Redrive(output, id, 0, 100+sp232LegGas+3)
			require.Zero(t, remaining)
			require.Empty(t, output.OutputAccounts)
			require.Equal(t, 1, reached, "the retained leg decoder was reached")
			require.ErrorIs(t, err, ErrInvalidAdminEffect)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, w.meta.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)

			codec.marshaller = native
			remaining, err = w.effects.Redrive(&vmcommon.VMOutput{}, id, 0, 100+sp232LegGas+3)
			require.NoError(t, err, "the retained leg still redrives after the decoder recovers")
			require.Equal(t, uint64(3), remaining)
		})
	}
}

func TestY09NeedsfixAdminAcknowledgeAndAnswerRetainedEnvelopeDecoderKeepsSourceFault(t *testing.T) {
	for _, path := range []string{"acknowledge", "answer"} {
		for _, tc := range []struct {
			name  string
			wrap  func(error) error
			class vm.DRWAErrorClass
		}{
			{"local", func(e error) error { return vm.DRWALocalRecordFault("retained admin leg", e) }, vm.DRWANodeLocal},
			{"pending", vm.DRWAWorkPending, vm.DRWAPending},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				w := sp232New(t)
				id, transfers := w.open(w.limited())
				output, err := w.shards[0].deliver(transfers[0])
				require.NoError(t, err)
				raw, err := w.effects.Leg(id, 0)
				require.NoError(t, err)
				carrier, err := w.effects.carrier()
				require.NoError(t, err)
				decoded, err := carrier.decode(raw)
				require.NoError(t, err)
				require.Equal(t, id, decoded.effectID)
				var evidence []byte
				if path == "acknowledge" {
					w.shards[0].settle()
					evidence = w.evidence(w.shards[0], id, 0)
				}
				root, journal := qualSP224State(t, w.meta.store)
				codec := w.effects.codec
				native := codec.marshaller
				defer func() { codec.marshaller = native }()
				cause := errors.New("retained admin leg decoder unavailable")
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
				if path == "acknowledge" {
					progress, ackErr := w.effects.Acknowledge(id, 0, evidence, 35)
					require.Equal(t, AdminEffectProgress{}, progress)
					err = ackErr
				} else {
					answer := sp238EAnswer(0, output.GasRemaining, output.ReturnData...)
					used, answerErr := w.effects.Answer(answer)
					require.Zero(t, used)
					err = answerErr
				}
				require.Equal(t, 1, reached, "the retained leg decoder was reached")
				require.ErrorIs(t, err, ErrInvalidAdminEffect)
				require.ErrorIs(t, err, cause)
				require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
				after, afterJournal := qualSP224State(t, w.meta.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)

				codec.marshaller = native
				if path == "acknowledge" {
					progress, err := w.effects.Acknowledge(id, 0, evidence, 35)
					require.NoError(t, err)
					require.True(t, progress.Applied)
				} else {
					used, err := w.effects.Answer(sp238EAnswer(0, output.GasRemaining, output.ReturnData...))
					require.NoError(t, err)
					require.Equal(t, sp232Price().Success, used)
				}
			})
		}
	}
}

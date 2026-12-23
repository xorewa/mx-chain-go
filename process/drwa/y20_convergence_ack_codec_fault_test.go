package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y20SelectedUnmarshalFault struct {
	marshal.Marshalizer
	target []byte
	fault  error
	hits   int
}

func (f *y20SelectedUnmarshalFault) Unmarshal(value interface{}, raw []byte) error {
	if bytes.Equal(raw, f.target) {
		f.hits++
		return f.fault
	}
	return f.Marshalizer.Unmarshal(value, raw)
}

func TestY20ConvergenceAckCodecFaultsKeepClassAndCause(t *testing.T) {
	for _, site := range []string{"ack", "witness", "nested evidence"} {
		t.Run(site, func(t *testing.T) {
			w := sp223New(t, sp223Ample())
			transition := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 150, true)
			require.NoError(t, w.records.create(transition))
			binding := w.binding(transition)
			good := sp223Acknowledge(t, 1, 11, binding)
			w.enter(good)
			ack := qualRecordFrame(binding, []byte{0, 0, 0, 1}, good.origin)
			evidence := good.evidence(t, binding)
			shard, err := w.host.VerifyAck(binding, ack, evidence)
			require.NoError(t, err)
			require.Equal(t, uint32(1), shard)

			codec, target := w.host.args.Records, ack
			switch site {
			case "witness":
				codec, target = w.host.evidence, evidence
			case "nested evidence":
				codec = w.host.evidence
				fields, decodeErr := codec.unframeBatch(true, evidence, 7)
				require.NoError(t, decodeErr)
				for _, nested := range fields[3:] {
					if len(nested) != 0 {
						target = nested
						break
					}
				}
				require.NotEqual(t, ack, target, "the witness needs a nested list")
			}
			cause := errors.New("synthetic local ACK codec unavailable")
			prior := codec.marshaller
			fault := &y20SelectedUnmarshalFault{Marshalizer: prior, target: target,
				fault: vm.DRWALocalRecordFault("convergence ACK codec", cause)}
			codec.marshaller = fault
			_, err = w.host.VerifyAck(binding, ack, evidence)
			codec.marshaller = prior
			require.Equal(t, 1, fault.hits)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

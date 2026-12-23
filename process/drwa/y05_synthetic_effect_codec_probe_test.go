package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC-FIXTURE: the new VM effect-token selector must keep a classified
// local codec fault while reading a real committed open-effect record.
type y05EffectCodecFault struct {
	marshal.Marshalizer
	fault error
	reads int
}

func (m *y05EffectCodecFault) Unmarshal(_ interface{}, _ []byte) error {
	m.reads++
	return m.fault
}

func TestY05SyntheticOpenEffectTokenKeepsCodecClassAndCause(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r, chain := j.e.r.w.candidate, j.chain
	r.drivers = chain.drivers
	id, _, err := chain.effects.Open(&vmcommon.VMOutput{}, chain.limited(), 1<<20)
	require.NoError(t, err)
	cause := errors.New("synthetic local effect codec unavailable")
	fault := &y05EffectCodecFault{Marshalizer: chain.effects.codec.marshaller,
		fault: vm.DRWALocalRecordFault("effect codec", cause)}
	chain.effects.codec.marshaller = fault
	_, _, err = r.DRWAOpenEffectToken(r.writer.state.accounts, id)
	require.Positive(t, fault.reads, "the committed effect decoder was reached")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

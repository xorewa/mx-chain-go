package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

type y20SecondEffectMarshalFault struct {
	marshal.Marshalizer
	cause error
	calls int
}

type y20SecondEffectUnmarshalFault struct {
	marshal.Marshalizer
	cause error
	calls int
}

func (f *y20SecondEffectUnmarshalFault) Unmarshal(value interface{}, raw []byte) error {
	f.calls++
	if f.calls == 2 {
		return vm.DRWALocalRecordFault("retained admin effect envelope", f.cause)
	}
	return f.Marshalizer.Unmarshal(value, raw)
}

func (f *y20SecondEffectMarshalFault) Marshal(value interface{}) ([]byte, error) {
	f.calls++
	if f.calls == 2 {
		return nil, vm.DRWALocalRecordFault("re-encode committed effect", f.cause)
	}
	return f.Marshalizer.Marshal(value)
}

func TestY20AdminEffectDriverSelectsOnlyCommittedToken(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r, chain := j.e.r.w.candidate, j.chain
	r.drivers = chain.drivers
	accounts := r.writer.state.accounts
	token, found, err := r.DRWAOpenEffectToken(accounts, []byte("ordinary argument"))
	require.NoError(t, err)
	require.False(t, found)
	require.Empty(t, token)

	missing := bytes.Repeat([]byte{0x7f}, chain.meta.hasher.Size())
	token, found, err = r.DRWAOpenEffectToken(accounts, missing)
	require.NoError(t, err)
	require.False(t, found)
	require.Empty(t, token)

	output := &vmcommon.VMOutput{}
	id, _, err := chain.effects.Open(output, chain.limited(), 1<<20)
	require.NoError(t, err)
	token, found, err = r.DRWAOpenEffectToken(accounts, id)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, j.e.token, token)

	account, err := chain.effects.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(append([]byte(openEffectPrefix), id...), []byte("malformed committed effect")))
	require.NoError(t, chain.effects.codec.state.accounts.SaveAccount(account))
	token, found, err = r.DRWAOpenEffectToken(accounts, id)
	require.Empty(t, token)
	require.False(t, found)
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestY20AdminEffectCanonicalReencodeFaultKeepsClass(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r, chain := j.e.r.w.candidate, j.chain
	r.drivers = chain.drivers
	id, _, err := chain.effects.Open(&vmcommon.VMOutput{}, chain.limited(), 1<<20)
	require.NoError(t, err)
	cause := errors.New("local canonical re-encode fault")
	fault := &y20SecondEffectMarshalFault{Marshalizer: chain.effects.codec.marshaller, cause: cause}
	chain.effects.codec.marshaller = fault
	_, _, err = r.DRWAOpenEffectToken(r.writer.state.accounts, id)
	require.GreaterOrEqual(t, fault.calls, 2)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY20AdminEffectLegDecoderFaultKeepsClass(t *testing.T) {
	for _, operation := range []string{"acknowledge", "redrive"} {
		t.Run(operation, func(t *testing.T) {
			j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
			chain := j.chain
			id, _, err := chain.effects.Open(&vmcommon.VMOutput{}, chain.limited(), 1<<20)
			require.NoError(t, err)
			cause := errors.New("local retained leg decoder fault")
			fault := &y20SecondEffectUnmarshalFault{Marshalizer: chain.effects.codec.marshaller, cause: cause}
			chain.effects.codec.marshaller = fault
			switch operation {
			case "acknowledge":
				_, err = chain.effects.Acknowledge(id, 0, []byte("evidence"), 1<<20)
			case "redrive":
				_, err = chain.effects.Redrive(&vmcommon.VMOutput{}, id, 0, 1<<20)
			}
			require.GreaterOrEqual(t, fault.calls, 2)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

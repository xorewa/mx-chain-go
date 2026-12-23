package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// These are admission reads over the real registered-token fixture. Each
// refusal must leave the native driver unselected.
func TestY05NativeAssociationAdmissionRefusals(t *testing.T) {
	t.Run("foreign accounts", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		found, err := j.e.r.w.candidate.HasDRWANativeRegistration(nil, j.e.token)
		require.False(t, found)
		require.ErrorIs(t, err, errInvalidMetaContext)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("invalid token", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		found, err := j.e.r.w.candidate.HasDRWANativeRegistration(j.e.r.w.candidate.writer.state.accounts, []byte("not-a-token"))
		require.NoError(t, err)
		require.False(t, found)
	})
	t.Run("busy candidate", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.view.parent.mut.Lock()
		found, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
		r.view.parent.mut.Unlock()
		require.False(t, found)
		require.ErrorIs(t, err, ErrExecutionBusy)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("inactive view", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.view.parent.active = nil
		found, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
		require.False(t, found)
		require.ErrorIs(t, err, errInvalidMetaContext)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("no ingress", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.ingress = nil
		found, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
		require.NoError(t, err)
		require.False(t, found)
	})
	t.Run("retained dependency fault", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		cause := errors.New("local projection material fault")
		r.view.material.owner.failure = vm.DRWALocalRecordFault("projection material", cause)
		found, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
		require.False(t, found)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}

func TestY05AdminEffectSelectionRefusals(t *testing.T) {
	t.Run("foreign accounts", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		_, found, err := r.DRWAOpenEffectToken(nil, make([]byte, j.chain.meta.hasher.Size()))
		require.False(t, found)
		require.ErrorIs(t, err, errInvalidMetaContext)
	})
	t.Run("no driver", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.drivers = nil
		token, found, err := r.DRWAOpenEffectToken(r.writer.state.accounts, make([]byte, j.chain.meta.hasher.Size()))
		require.NoError(t, err)
		require.False(t, found)
		require.Empty(t, token)
	})
	t.Run("missing codec", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.drivers = j.chain.drivers
		r.drivers.args.Effects.codec = nil
		_, found, err := r.DRWAOpenEffectToken(r.writer.state.accounts, make([]byte, j.chain.meta.hasher.Size()))
		require.False(t, found)
		require.ErrorIs(t, err, errInvalidMetaContext)
	})
	t.Run("busy candidate", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.drivers = j.chain.drivers
		r.view.parent.mut.Lock()
		token, found, err := r.DRWAOpenEffectToken(r.writer.state.accounts, make([]byte, j.chain.meta.hasher.Size()))
		r.view.parent.mut.Unlock()
		require.False(t, found)
		require.Empty(t, token)
		require.ErrorIs(t, err, ErrExecutionBusy)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("inactive view", func(t *testing.T) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		r := j.e.r.w.candidate
		r.drivers = j.chain.drivers
		r.view.parent.active = nil
		token, found, err := r.DRWAOpenEffectToken(r.writer.state.accounts, make([]byte, j.chain.meta.hasher.Size()))
		require.False(t, found)
		require.Empty(t, token)
		require.ErrorIs(t, err, errInvalidMetaContext)
	})
}

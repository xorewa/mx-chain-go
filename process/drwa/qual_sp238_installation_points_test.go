package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// SP2-38: the installation points of the metachain's classification owner
// that the factory uses for this row — the registration ingress and the
// open-effect accumulator: once, on the open candidate and on every later
// one, and the accumulator only over the owner's own store.
func TestQualSP238ClassificationOwnerInstallsIngressAndAccumulatorOnce(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	f.owner.coordinator = &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}
	world := sp238RegistrationNew(t, 1000, nil)
	ingress := world.install()

	require.ErrorIs(t, f.owner.SetRegistrationIngress(nil), ErrInvalidRegistryRegistration)
	require.Nil(t, f.owner.current.ingress)
	require.NoError(t, f.owner.SetRegistrationIngress(ingress))
	require.Same(t, ingress, f.owner.current.ingress, "the open candidate")
	require.ErrorIs(t, f.owner.SetRegistrationIngress(ingress), ErrInvalidRegistryRegistration, "once")

	foreign, err := NewOpenEffects(ArgsOpenEffects{Accounts: world.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096})
	require.NoError(t, err)
	own, err := NewOpenEffects(ArgsOpenEffects{Accounts: f.user, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096})
	require.NoError(t, err)
	require.ErrorIs(t, f.owner.SetRegistrationOpenEffects(nil), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, f.owner.SetRegistrationOpenEffects(foreign), ErrInvalidRegistryRegistration, "an accumulator over another store")
	require.Nil(t, f.owner.current.writer.open)
	require.NoError(t, f.owner.SetRegistrationOpenEffects(own))
	require.Same(t, own, f.owner.current.writer.open, "the open candidate's registrations")
	require.ErrorIs(t, f.owner.SetRegistrationOpenEffects(own), ErrInvalidRegistryRegistration, "once")

	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	require.Same(t, ingress, f.owner.current.ingress, "every later candidate")
	require.Same(t, own, f.owner.current.writer.open, "every later candidate")
	require.False(t, ingress.IsInterfaceNil())
	require.True(t, (*RegistrationIngress)(nil).IsInterfaceNil())
	require.ErrorIs(t, registrationNoMandate{}.Verify("WITHDRAW", nil, nil, nil, nil), ErrRegistrationIngress)
}

// The drivers take the authority-set installation once, after construction,
// as the factory gives it; a call for it before that is refused.
func TestQualSP238DriversTakeTheInstallationOnce(t *testing.T) {
	w := sp238InstallationNew(t)
	drivers, err := NewRegistrationDrivers(sp238DriversNew(t).drivers.args)
	require.NoError(t, err)
	proofs := qualRecordFrame(w.proof(0), w.proof(1))
	_, _, err = drivers.Drive(sp238Call(ProgrammeAuthorityInstallFunctionName, w.token, proofs), 1<<30)
	require.ErrorIs(t, err, ErrRegistrationDriver, "no installation owner yet")
	require.ErrorIs(t, drivers.SetInstallation(nil), ErrRegistrationDriver)
	require.ErrorIs(t, (*RegistrationDrivers)(nil).SetInstallation(w.owner), ErrRegistrationDriver)
	require.NoError(t, drivers.SetInstallation(w.owner))
	require.ErrorIs(t, drivers.SetInstallation(w.owner), ErrRegistrationDriver, "once")
	output, _, err := drivers.Drive(sp238Call(ProgrammeAuthorityInstallFunctionName, w.token, proofs), 1<<30)
	require.NoError(t, err)
	require.NotNil(t, output)
}

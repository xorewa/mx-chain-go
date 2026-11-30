package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Contract section 6 (Claude A's list from the CI-form coverage of round 5b,
// a93eb0a226): *processComponentsFactory.newDRWARegistrationDrivers 3/4,
// measured on Lane E's DEFECTS 67 head e80fd4ba99. The uncovered return is
// L89-91: the metachain burn-role reader the drivers read token families
// through cannot be built. The builder passes that refusal on, and builds no
// drivers; a reader that builds goes on to the drivers' own checks.
func TestQualCICovTheRegistrationDriversRefuseAReaderThatCannotBeBuilt(t *testing.T) {
	members, readiness, effects := &drwa.RegistrationEffectsOwner{}, &drwa.BurnForAllReadiness{}, &drwa.AdminEffects{}
	accounts := &state.AccountsStub{}
	pcf := func(marshaller marshal.Marshalizer) *processComponentsFactory {
		return &processComponentsFactory{coreData: &factoryMock.CoreComponentsMock{IntMarsh: marshaller}}
	}

	// Control: the reader and the drivers build.
	drivers, err := pcf(&marshal.GogoProtoMarshalizer{}).newDRWARegistrationDrivers(accounts, members, readiness, effects)
	require.NoError(t, err)
	require.NotNil(t, drivers)

	// The reader cannot be built: no store, or no marshaller.
	drivers, err = pcf(&marshal.GogoProtoMarshalizer{}).newDRWARegistrationDrivers(nil, members, readiness, effects)
	require.ErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead, "no store")
	require.Nil(t, drivers)
	drivers, err = pcf(nil).newDRWARegistrationDrivers(accounts, members, readiness, effects)
	require.ErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead, "no marshaller")
	require.Nil(t, drivers)

	// A reader that builds reaches the drivers' own refusal, a different one.
	drivers, err = pcf(&marshal.GogoProtoMarshalizer{}).newDRWARegistrationDrivers(accounts, nil, readiness, effects)
	require.ErrorIs(t, err, drwa.ErrRegistrationDriver)
	require.NotErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead)
	require.Nil(t, drivers)
}

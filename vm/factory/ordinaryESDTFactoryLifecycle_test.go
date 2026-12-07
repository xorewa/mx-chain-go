package factory

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	"github.com/stretchr/testify/require"
)

type ordinaryGenesisRegistrationFailingEnvironment struct {
	*mock.SystemEIStub
	failure error
	calls   int
}

func (e *ordinaryGenesisRegistrationFailingEnvironment) SetSystemSCContainer(container vm.SystemSCContainer) error {
	e.calls++
	if _, err := container.Get(vm.ESDTSCAddress); err != nil {
		return err
	}
	return e.failure
}

func TestOrdinaryESDTGenesisRejectsUnreadableIssuingCost(t *testing.T) {
	t.Parallel()
	args := createMockNewSystemScFactoryArgs()
	args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = "not-a-cost"
	f, err := NewSystemSCFactory(args)
	require.NoError(t, err)
	container, err := f.CreateForGenesis()
	require.ErrorIs(t, err, vm.ErrInvalidBaseIssuingCost)
	require.Nil(t, container)
}

func TestOrdinaryGenesisReportsRegistrationFailure(t *testing.T) {
	t.Parallel()
	failure := errors.New("system contract registration unavailable")
	args := createMockNewSystemScFactoryArgs()
	env := &ordinaryGenesisRegistrationFailingEnvironment{SystemEIStub: &mock.SystemEIStub{}, failure: failure}
	args.SystemEI = env
	f, err := NewSystemSCFactory(args)
	require.NoError(t, err)
	container, err := f.CreateForGenesis()
	require.ErrorIs(t, err, failure)
	require.Nil(t, container)
	require.Equal(t, 1, env.calls)
}

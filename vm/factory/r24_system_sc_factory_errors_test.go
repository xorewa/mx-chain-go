package factory

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	"github.com/stretchr/testify/require"
)

type r24SystemContainerUnavailable struct {
	*mock.SystemEIStub
	attempts int
	failAt   int
	err      error
}

func (s *r24SystemContainerUnavailable) SetSystemSCContainer(c vm.SystemSCContainer) error {
	s.attempts++
	if s.attempts == s.failAt {
		return s.err
	}
	return s.SystemEIStub.SetSystemSCContainer(c)
}

func TestR24SystemFactoryUnavailableConfig(t *testing.T) {
	args := createMockNewSystemScFactoryArgs()
	args.EnableEpochsHandler = nil
	f, err := NewSystemSCFactory(args)
	require.Nil(t, f)
	require.ErrorIs(t, err, vm.ErrNilEnableEpochsHandler)
	args = createMockNewSystemScFactoryArgs()
	args.GasSchedule = testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{})
	f, err = NewSystemSCFactory(args)
	require.Nil(t, f)
	require.Error(t, err)
	args = createMockNewSystemScFactoryArgs()
	f, err = NewSystemSCFactory(args)
	require.NoError(t, err)
	original := f.gasCost
	f.GasScheduleChange(map[string]map[string]uint64{common.BaseOperationCost: {}})
	require.Equal(t, original, f.gasCost)
	args = createMockNewSystemScFactoryArgs()
	args.SystemSCConfig.GovernanceSystemSCConfig.OwnerAddress = "not hex"
	f, err = NewSystemSCFactory(args)
	require.NoError(t, err)
	c, err := f.Create()
	require.ErrorIs(t, err, vm.ErrInvalidAddress)
	require.Nil(t, c)
}

func TestR24SystemFactoryDuplicateRegistration(t *testing.T) {
	fixture, err := NewSystemSCFactory(createMockNewSystemScFactoryArgs())
	require.NoError(t, err)
	actual, err := fixture.Create()
	require.NoError(t, err)
	for _, key := range [][]byte{vm.StakingSCAddress, vm.ValidatorSCAddress, vm.ESDTSCAddress, vm.GovernanceSCAddress, vm.DelegationManagerSCAddress, vm.FirstDelegationSCAddress} {
		t.Run(string(key), func(t *testing.T) {
			f, err := NewSystemSCFactory(createMockNewSystemScFactoryArgs())
			require.NoError(t, err)
			retained, err := actual.Get(key)
			require.NoError(t, err)
			require.NoError(t, f.systemSCsContainer.Add(key, retained))
			c, err := f.Create()
			require.ErrorIs(t, err, process.ErrContainerKeyAlreadyExists)
			require.Nil(t, c)
			got, err := f.systemSCsContainer.Get(key)
			require.NoError(t, err)
			require.Same(t, retained, got)
		})
	}
}
func TestR24SystemFactoryPublicationFailure(t *testing.T) {
	fault := errors.New("synthetic environment unavailable")
	for _, failAt := range []int{1, 2} {
		args := createMockNewSystemScFactoryArgs()
		env := &r24SystemContainerUnavailable{SystemEIStub: &mock.SystemEIStub{}, failAt: failAt, err: fault}
		args.SystemEI = env
		f, err := NewSystemSCFactory(args)
		require.NoError(t, err)
		c, err := f.Create()
		require.ErrorIs(t, err, fault)
		require.Nil(t, c)
		require.Equal(t, failAt, env.attempts)
	}
}

func TestR24SystemFactoryMissingContainerAndInvalidConstructor(t *testing.T) {
	f, err := NewSystemSCFactory(createMockNewSystemScFactoryArgs())
	require.NoError(t, err)
	reads := 0
	fault := errors.New("synthetic contract unavailable")
	f.systemSCsContainer = &mock.SystemSCContainerStub{
		KeysCalled: func() [][]byte { return [][]byte{vm.StakingSCAddress, vm.ESDTSCAddress} },
		GetCalled:  func(_ []byte) (vm.SystemSmartContract, error) { reads++; return nil, fault },
	}
	f.GasScheduleChange(createMockNewSystemScFactoryArgs().GasSchedule.LatestGasSchedule())
	require.Equal(t, 1, reads)
	for _, stage := range []string{"staking", "esdt", "delegation"} {
		args := createMockNewSystemScFactoryArgs()
		switch stage {
		case "staking":
			args.SystemSCConfig.StakingSystemSCConfig.GenesisNodePrice = "not a number"
		case "esdt":
			args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = "not a number"
		case "delegation":
			args.SystemSCConfig.DelegationSystemSCConfig.MinServiceFee = 10001
		}
		f, err := NewSystemSCFactory(args)
		require.NoError(t, err)
		c, err := f.Create()
		require.Error(t, err)
		require.Nil(t, c)
	}
}

package shard

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryVMFactoryShutdownClosesBothResources(t *testing.T) {
	t.Parallel()
	containerErr := errors.New("VM container close failure")
	hookErr := errors.New("storage hook close failure")
	for _, tc := range []struct {
		name                  string
		container, hook, want error
	}{
		{"success", nil, nil, nil},
		{"container close failure", containerErr, nil, containerErr},
		{"hook close failure", nil, hookErr, hookErr},
		{"both close failures", containerErr, hookErr, containerErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := []string{}
			args := createMockVMAccountsArguments()
			args.BlockChainHook = &testscommon.BlockChainHookStub{CloseCalled: func() error { order = append(order, "hook"); return tc.hook }}
			vmf, err := NewVMContainerFactory(args)
			require.NoError(t, err)
			vmf.container = &mock.VMContainerMock{CloseCalled: func() error { order = append(order, "container"); return tc.container }}
			require.ErrorIs(t, vmf.Close(), tc.want)
			require.Equal(t, []string{"container", "hook"}, order)
		})
	}
}

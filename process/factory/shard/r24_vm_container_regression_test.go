package shard

import (
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestR24VMContainerLatestVersion(t *testing.T) {
	if runtime.GOARCH == "arm64" {
		t.Skip("VM host unavailable on arm64")
	}
	args := createMockVMAccountsArguments()
	args.Config.WasmVMVersions = []config.WasmVMVersionByEpoch{{StartEpoch: 0, Version: "v1.5"}}
	f, err := NewVMContainerFactory(args)
	require.NoError(t, err)
	c, err := f.Create()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	instance, err := c.Get(factory.WasmVirtualMachine)
	require.NoError(t, err)
	require.Equal(t, "v1.5", instance.GetVersion())
}
func TestR24VMFactoryUnavailableContainerEntry(t *testing.T) {
	args := createMockVMAccountsArguments()
	clear := 0
	args.BlockChainHook = &testscommon.BlockChainHookStub{ClearCompiledCodesCalled: func() { clear++ }}
	f, err := NewVMContainerFactory(args)
	require.NoError(t, err)
	fault := errors.New("synthetic unavailable VM")
	calls := 0
	f.container = &mock.VMContainerMock{
		KeysCalled: func() [][]byte { return [][]byte{factory.WasmVirtualMachine} },
		GetCalled: func(key []byte) (vmcommon.VMExecutionHandler, error) {
			require.Equal(t, factory.WasmVirtualMachine, key)
			calls++
			return nil, fault
		},
	}
	f.GasScheduleChange(args.GasSchedule.LatestGasSchedule())
	require.Equal(t, 1, clear)
	f.EpochConfirmed(12, 0)
	require.Equal(t, 2, calls)
	require.Equal(t, 1, clear)
}

func TestR24VMContainerUnavailableGasSchedule(t *testing.T) {
	if runtime.GOARCH == "arm64" {
		t.Skip("VM host unavailable on arm64")
	}
	args := createMockVMAccountsArguments()
	args.GasSchedule = testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{})
	f, err := NewVMContainerFactory(args)
	require.NoError(t, err)
	c, err := f.Create()
	require.Error(t, err)
	require.Nil(t, c)
	// Failure to create the selected replacement must not call Replace.
	closed := 0
	f.container = &mock.VMContainerMock{
		GetCalled: func(_ []byte) (vmcommon.VMExecutionHandler, error) {
			return &mock.VMExecutionHandlerStub{GetVersionCalled: func() string { return "v1.2" }, CloseCalled: func() error { closed++; return nil }}, nil
		},
		ReplaceCalled: func(_ []byte, _ vmcommon.VMExecutionHandler) error {
			t.Fatal("invalid gas schedule replaced VM")
			return nil
		},
	}
	f.EpochConfirmed(12, 0)
	require.Equal(t, 1, closed)
}

func TestR24VMReplacementContainerFailure(t *testing.T) {
	if runtime.GOARCH == "arm64" {
		t.Skip("VM host unavailable on arm64")
	}
	args := createMockVMAccountsArguments()
	f, err := NewVMContainerFactory(args)
	require.NoError(t, err)
	fault := errors.New("synthetic unavailable container")
	called := 0
	f.container = &mock.VMContainerMock{
		GetCalled: func(_ []byte) (vmcommon.VMExecutionHandler, error) {
			return &mock.VMExecutionHandlerStub{GetVersionCalled: func() string { return "v1.2" }}, nil
		},
		ReplaceCalled: func(key []byte, handler vmcommon.VMExecutionHandler) error {
			require.Equal(t, factory.WasmVirtualMachine, key)
			require.Equal(t, "v1.3", handler.GetVersion())
			// The unavailable container takes no ownership of this instance.
			closer, ok := handler.(io.Closer)
			require.True(t, ok)
			require.NoError(t, closer.Close())
			called++
			return fault
		},
	}
	f.EpochConfirmed(12, 0)
	require.Equal(t, 1, called)
}

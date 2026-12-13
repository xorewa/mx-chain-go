package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

type x20VMFactoryCloser struct {
	process.VirtualMachinesContainerFactory
	close func() error
}

func (factory x20VMFactoryCloser) Close() error { return factory.close() }

func TestDRWAOriginalGenerationUnpublishedProcessorClosesOwnersInOrder(t *testing.T) {
	for _, role := range []string{"shard", "metachain"} {
		t.Run(role, func(t *testing.T) {
			debugErr := errors.New("debugger close")
			factoryErr := errors.New("VM factory close")
			containerErr := errors.New("VM container close")
			var order []string
			base := baseProcessor{
				processDebugger: &testscommon.ProcessDebuggerStub{CloseCalled: func() error {
					order = append(order, "debugger")
					return debugErr
				}},
				vmContainerFactory: x20VMFactoryCloser{close: func() error {
					order = append(order, "factory")
					return factoryErr
				}},
				vmContainer: &mock.VMContainerMock{CloseCalled: func() error {
					order = append(order, "container")
					return containerErr
				}},
			}
			if role == "shard" {
				processor := &shardProcessor{baseProcessor: &base}
				err := processor.CloseUnpublishedDRWA()
				require.ErrorIs(t, err, debugErr)
				require.ErrorIs(t, err, factoryErr)
				require.Equal(t, []string{"debugger", "factory"}, order)
				return
			}
			processor := &metaProcessor{baseProcessor: &base}
			err := processor.CloseUnpublishedDRWA()
			require.ErrorIs(t, err, debugErr)
			require.ErrorIs(t, err, containerErr)
			require.ErrorIs(t, err, factoryErr)
			require.Equal(t, []string{"debugger", "container", "factory"}, order)
		})
	}
}

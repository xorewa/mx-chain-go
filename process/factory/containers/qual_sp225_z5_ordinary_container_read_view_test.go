package containers_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Positive metadata view of an isolated ordinary container with inert display
// labels only. No VM handler is executed and no network or state is accessed.
func TestQualSP225Z5OrdinaryContainerReadView(t *testing.T) {
	t.Parallel()
	c := containers.NewVirtualMachinesContainer()
	labels := [][]byte{[]byte("report-first"), []byte("report-second"), []byte("report-third")}
	first := &mock.VMExecutionHandlerStub{}
	second := &mock.VMExecutionHandlerStub{}
	third := &mock.VMExecutionHandlerStub{}
	handlers := []vmcommon.VMExecutionHandler{first, second, third}
	require.NoError(t, c.AddMultiple(labels, handlers))
	for i := 0; i < 3; i++ {
		require.Equal(t, len(labels), c.Len())
		require.ElementsMatch(t, labels, c.Keys())
		for j, label := range labels {
			handler, err := c.Get(label)
			require.NoError(t, err)
			require.Same(t, handlers[j], handler)
		}
		require.ElementsMatch(t, labels, c.Keys())
		require.Equal(t, len(labels), c.Len())
	}
}

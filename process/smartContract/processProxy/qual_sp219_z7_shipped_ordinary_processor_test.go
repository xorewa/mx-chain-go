package processProxy

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// Native ordinary processor selection at the actual shipped epoch. The two
// real constructors and proxy run with the upstream's inert dependency
// fixture; no processor executes a transaction or contract.
func TestQualSP219Z7ShippedOrdinaryProcessorSelection(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cfg.EnableEpochs.SCProcessorV2EnableEpoch)
	notifier := forking.NewGenericEpochNotifier()
	t.Cleanup(notifier.UnRegisterAll)
	handler, err := enablers.NewEnableEpochsHandler(cfg.EnableEpochs, notifier)
	require.NoError(t, err)
	args := createMockSmartContractProcessorArguments()
	args.EnableEpochs, args.EnableEpochsHandler = cfg.EnableEpochs, handler
	proxy, err := NewSmartContractProcessorProxy(args, notifier)
	require.NoError(t, err)
	require.Len(t, proxy.processorsCache, 2)
	v1, v2 := proxy.processorsCache[procV1], proxy.processorsCache[procV2]
	require.Equal(t, "*smartContract.scProcessor", fmt.Sprintf("%T", v1))
	require.Equal(t, "*processorV2.scProcessor", fmt.Sprintf("%T", v2))
	for _, epoch := range []uint32{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			notifier.CheckEpoch(&block.Header{Epoch: epoch})
			want := v1
			if epoch >= 1 {
				want = v2
			}
			require.Same(t, want, proxy.getProcessor())
			require.Equal(t, epoch >= 1, handler.IsFlagEnabled(common.SCProcessorV2Flag))
			require.Same(t, v1, proxy.processorsCache[procV1])
			require.Same(t, v2, proxy.processorsCache[procV2])
			// Construct an ordinary proxy after the epoch is known. Its
			// current selection must agree with the original instance.
			late, err := NewSmartContractProcessorProxy(args, notifier)
			require.NoError(t, err)
			require.Equal(t, fmt.Sprintf("%T", want), fmt.Sprintf("%T", late.getProcessor()))
		})
	}
}

package processing

import (
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Use identical genesis state with an empty regulated registry. The ordinary
// read-only factory and the configured read-only factory must return exactly
// the same ordinary views; neither query path publishes a transaction.
func TestQualR17OrdinaryReadOnlyVMEquivalence(t *testing.T) {
	type observation struct {
		outputs       [][]byte
		before, after []byte
		journal       int
	}
	run := func(configured bool) observation {
		t.Helper()
		node := qualSP225MetaNode(t, configured, qualSP225GenesisStore(t))
		if configured {
			require.NoError(t, node.owner.BeginExecution())
		}
		user := qualSP225GenesisStore(t)
		peer := integrationtests.CreateInMemoryShardAccountsDB()
		classifier, tokens := node.pcf.drwaReadOnlyClassifier(user, peer)
		vmFactory, err := node.pcf.createVMFactoryMetaWithClassifier(user, peer, vmBuiltins.NewBuiltInFunctionContainer(),
			node.pcf.config.SmartContractsStorage, &testscommon.SimpleNFTStorageHandlerStub{},
			&testscommon.ESDTGlobalSettingsHandlerStub{}, &testscommon.EpochStartTriggerStub{}, nil, classifier, tokens)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, vmFactory.BlockChainHookImpl().Close()) })
		container, err := vmFactory.Create()
		require.NoError(t, err)
		system, err := container.Get(factory.SystemVirtualMachine)
		require.NoError(t, err)
		before, err := user.RootHash()
		require.NoError(t, err)
		var outputs [][]byte
		for _, tc := range []struct {
			input *vmcommon.ContractCallInput
			code  vmcommon.ReturnCode
		}{
			{qualSP225ESDTCall("getContractConfig"), vmcommon.Ok},
			{qualSP225ESDTCall("getTokenProperties", []byte(qualSP225Ordinary)), vmcommon.UserError},
		} {
			out, callErr := system.RunSmartContractCall(tc.input)
			require.NoError(t, callErr)
			require.NotNil(t, out)
			require.Equal(t, tc.code, out.ReturnCode)
			require.Empty(t, out.Logs)
			if tc.code == vmcommon.Ok {
				require.Len(t, out.ReturnData, 4)
			}
			// VMOutput is not a transaction wire message. JSON is only the
			// deterministic byte observation of the complete VM result.
			raw, marshalErr := json.Marshal(out)
			require.NoError(t, marshalErr)
			outputs = append(outputs, raw)
		}
		after, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Zero(t, user.JournalLen())
		require.Zero(t, peer.JournalLen())
		return observation{outputs: outputs, before: before, after: after, journal: user.JournalLen()}
	}
	require.Equal(t, run(false), run(true))
}

package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// The ordinary token is issued by the native transaction processor in each
// world. A new query VM gets its classifier through the managed factory
// interface, not through the execution VM. Compare successful public reads
// after each committed ordinary change, including the entire VM output.
func TestQualFresh10SP225OrdinaryCommittedQueryBinding(t *testing.T) {
	type observation struct {
		token string
		roots [][]byte
		views []*vmcommon.VMOutput
	}
	run := func(configured bool) observation {
		t.Helper()
		node := qualLanetP43MetaNode(t, configured)
		managed := &managedProcessComponents{processComponents: &processComponents{
			drwaMetaClassification:     node.owner,
			drwaConfigurationCandidate: node.pcf.drwaConfigurationCandidate,
		}}
		if configured {
			require.NotNil(t, node.owner)
			require.NoError(t, node.owner.BeginExecution())
		} else {
			require.Nil(t, node.owner)
		}
		initial, err := node.user.RootHash()
		require.NoError(t, err)
		send, out := qualLanetP43MetaTxs(t, node)
		issue := qualSP225ESDTCall("issue", []byte("OrdinaryQuery"), []byte("ORDQUERY"),
			big.NewInt(1000).Bytes(), []byte{2}, []byte("canPause"), []byte("true"))
		issue.CallValue = big.NewInt(1000)
		code, err := send(qualLanetP43TxOf(issue, 0))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		id := qualLanetP43TokenFromLogs(out.logs, "issue")
		require.NotEmpty(t, id)

		commit := func() []byte {
			t.Helper()
			root, commitErr := node.user.Commit()
			require.NoError(t, commitErr)
			_, commitErr = node.peer.Commit()
			require.NoError(t, commitErr)
			if configured {
				require.NoError(t, node.owner.Committed())
			}
			return bytes.Clone(root)
		}

		query := func(t *testing.T) *vmcommon.VMOutput {
			t.Helper()
			userRoot, err := node.user.RootHash()
			require.NoError(t, err)
			peerRoot, err := node.peer.RootHash()
			require.NoError(t, err)
			require.Zero(t, node.user.JournalLen())
			require.Zero(t, node.peer.JournalLen())
			classifier, admission, enabledAt := managed.DRWAQueryClassification(node.user, node.peer)
			var tokens drwa.TokenClassifier
			if configured {
				require.NotNil(t, classifier)
				require.NotNil(t, admission)
				require.NotNil(t, enabledAt)
				require.NoError(t, classifier.ValidateAccounts(node.user, node.peer))
				var ok bool
				tokens, ok = classifier.(drwa.TokenClassifier)
				require.True(t, ok)
				regulated, classifyErr := tokens.ClassifyToken([]byte(id))
				require.NoError(t, classifyErr)
				require.False(t, regulated, "the native-issued token is ordinary")
			} else {
				require.Nil(t, classifier)
				require.Nil(t, admission)
				require.Nil(t, enabledAt)
			}
			queryFactory, err := node.pcf.createVMFactoryMetaWithClassifier(node.user, node.peer,
				vmBuiltins.NewBuiltInFunctionContainer(), node.pcf.config.SmartContractsStorage,
				&testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{},
				&testscommon.EpochStartTriggerStub{}, nil, classifier, tokens)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, queryFactory.BlockChainHookImpl().Close()) })
			container, err := queryFactory.Create()
			require.NoError(t, err)
			system, err := container.Get(processFactory.SystemVirtualMachine)
			require.NoError(t, err)
			view, err := system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(id)))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, view.ReturnCode)
			require.NotEmpty(t, view.ReturnData)
			executionView, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(id)))
			require.NoError(t, err)
			require.Equal(t, view, executionView, "query and execution views read the same committed token")
			after, err := node.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, userRoot, after)
			afterPeer, err := node.peer.RootHash()
			require.NoError(t, err)
			require.Equal(t, peerRoot, afterPeer)
			require.Zero(t, node.user.JournalLen())
			require.Zero(t, node.peer.JournalLen())
			return view
		}

		observed := observation{token: id, roots: [][]byte{commit()}}
		require.NotEqual(t, initial, observed.roots[0])
		observed.views = append(observed.views, query(t))
		for _, action := range []string{"pause", "unPause"} {
			if configured {
				require.NoError(t, node.owner.BeginExecution())
			}
			account, err := node.user.LoadAccount(issue.CallerAddr)
			require.NoError(t, err)
			code, err = send(qualLanetP43TxOf(qualSP225ESDTCall(action, []byte(id)), account.GetNonce()))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			nextRoot := commit()
			require.NotEqual(t, observed.roots[len(observed.roots)-1], nextRoot)
			observed.roots = append(observed.roots, nextRoot)
			observed.views = append(observed.views, query(t))
		}
		require.NotEqual(t, observed.views[0].ReturnData, observed.views[1].ReturnData, "pause is visible to the public query")
		require.Equal(t, observed.views[0].ReturnData, observed.views[2].ReturnData, "unpause restores ordinary properties")
		return observed
	}
	require.Equal(t, run(false), run(true), "ordinary committed outputs and roots agree with the native factory")
}

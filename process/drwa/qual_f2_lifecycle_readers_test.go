package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This extends the classified synthetic F1 world with a native registry
// delivery. The registration's actual ordinal and member are read from its
// store. The catalogue's measured registry carrier price is reused, not a
// new route price. Activation and pre-OPEN administrative/value evidence
// retain the existing fixture boundaries; this is not a joined localnet run.
func TestQualF2LifecycleReadersThroughOpen(t *testing.T) {
	prepareRegistry := func(o *sp238SOps) {
		account, err := o.m.origin.codec.state.systemAccount()
		require.NoError(t, err)
		count, err := registrationCount(account)
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
		member, _, err := account.RetrieveValue(registryEntryKey(count - 1))
		require.NoError(t, err)
		require.Equal(t, o.i.token, member)
		price := sp238ERegistryDeltaMaximum
		gas, err := carrierLegGas(price)
		require.NoError(t, err)
		output := &vmcommon.VMOutput{}
		require.NoError(t, emitRegistryDelta(output, member, count-1, 3, gas, price.Destination))
		o.m.registryDeltas = sp232Transfers(output)
		require.Len(t, o.m.registryDeltas, 3)
	}
	absent := []byte("OTHER-abcdef")
	check := func(o *sp238SOps, shard *sp238SSetupShard, phase string) {
		n, ceb := shard.node, o.m.ceb
		root, journal := qualSP224State(t, n.store)
		registry, err := NewShardRegistry(n.store, n.shard)
		require.NoError(t, err)
		require.NoError(t, registry.BeginExecution())
		classifier := NewShardClassification(registry)
		registered, err := classifier.ClassifyToken(ceb.body.token)
		require.NoError(t, err)
		require.True(t, registered, "permanent membership also holds before OPEN")
		registered, err = classifier.ClassifyToken(absent)
		require.NoError(t, err)
		require.False(t, registered, "unregistered identifiers retain ordinary classification")

		n.boundary = &RollbackContainment{stores: []state.AccountsAdapter{n.store}, nativeOwned: true}
		n.build()
		activation := n.value(append([]byte(registrationActivationPrefix), ceb.body.token...))
		lifecycle := n.value(sp238SLifecycleKey(string(ceb.body.token)))
		require.Equal(t, sp238SLifecycle(string(ceb.body.token), ceb.body.epoch, phase), lifecycle)
		require.NoError(t, n.host.VerifyLifecycle(ceb.body.token, ceb.body.epoch, ceb.hash, activation, lifecycle, n.context))
		calls := 0
		require.NoError(t, n.read(ceb, sp238SOk(&calls, func(view lifecycleReadView) {
			require.Equal(t, phase, view.lifecycle)
			require.Equal(t, "Active", view.activation)
			require.Equal(t, ceb.hash, view.cebHash)
			require.Equal(t, ceb.body.token, view.token)
		})))
		require.Equal(t, 1, calls)

		// The actual route's regulated lifecycle guard must refuse before
		// any holder, gas, forwarding or position owner is invoked. No
		// positive route or missing native host is substituted.
		refuse := func(token []byte, expected error) {
			route := &directHolderRoute{reader: &setupLocalStateReader{current: n.reader}}
			err := n.boundary.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				input := &vmcommon.ContractCallInput{
					VMInput:  vmcommon.VMInput{CallValue: big.NewInt(0), Arguments: [][]byte{bytes.Clone(token), {1}}},
					Function: core.BuiltInFunctionESDTTransfer,
				}
				out, gas, e := route.execute(owner, n.context, &nativeTx.Transaction{}, input,
					positionTransferBinding{token: token, epoch: ceb.body.epoch, cebHash: ceb.hash}, nil)
				require.Nil(t, out)
				require.Zero(t, gas)
				return nil, e
			})
			require.ErrorIs(t, err, expected)
		}
		refuse(absent, errCurrentLocalDependency)
		if phase != "OPEN" {
			refuse(ceb.body.token, errDirectHolderRoute)
		} else {
			qualF6JoinedRegistryHolderClosed(t, o, shard, classifier, absent)
		}
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	f1SetupThroughOpenWithRegistry(t, true, []byte("preserve-and-close"), prepareRegistry,
		func(o *sp238SOps, s *sp238SSetupShard) {
			check(o, s, "SETUP_SEALED")
		}, func(o *sp238SOps, shards []*sp238SSetupShard) {
			require.NoError(t, o.m.origin.VerifyOpenControlCompletion(o.i.token, 1, o.m.ceb.hash))
			for _, s := range shards {
				check(o, s, "OPEN")
				// Fresh reader and projection over the same committed native
				// store; no process-memory classification result is reused.
				s.node.hook, _ = qualT42Hook(t, s.node.store, s.node.shard, true)
				s.node.context, _ = qualT42Install(t, s.node.hook, s.node.shard, 1)
				check(o, s, "OPEN")
			}
		})
}

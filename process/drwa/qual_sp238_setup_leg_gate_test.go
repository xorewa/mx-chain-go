package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38, the gate of Part A 4.1 ("A shard accepts a setup effect only after
// its own local setup-readiness state is canonical") shown end to end on the
// shard side: a protected admin leg under the CURRENT CEB, opened by the real
// admin-effect origin on the metachain, delivered through the real
// destination function of each shard into the lifecycle seal's gate.
//
// THIS SHOWS THE GATE, NOT A PRODUCT PATH: no product code emits a
// CURRENT_CEB admin leg today. The only product producer of an admin effect
// is the registration's readiness driver, and its legs name PREPARED_CEB of
// epoch 1 (registrationDrivers.go). The leg here is opened by the test
// through AdminEffects.Open, as a future setup operation would open it.
func TestQualSP238SetupLegIsAcceptedOnlyAfterTheShardsOwnReadiness(t *testing.T) {
	notReady := errors.New("this shard's setup readiness is not canonical")
	w := sp232New(t)
	sources := make([]*sp237Readiness, len(w.shards))
	for id, s := range w.shards {
		gate, _ := sp226Gate(t, s.store)
		seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: s.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: s.f.reader.accounts.args.Hasher, Shard: s.id, Shards: 3, RecordBytes: 4096, Dependencies: gate})
		require.NoError(t, err)
		require.NoError(t, s.builtIns.Add(LifecycleSealFunctionName, seal.Function()))
		require.NoError(t, s.function.SetSealGate(seal))
		// Shard 1 is not ready; shards 0 and 2 are.
		sources[id] = &sp237Readiness{}
		if id == 1 {
			sources[id].err = notReady
		}
		require.NoError(t, seal.SetSetupReadiness(sources[id]))
		sp237Put(t, s, sp232Token, 2, "SETUP")
	}
	_, legs := w.open(w.limited())
	require.Len(t, legs, 3)
	key := append([]byte(adminTokenKeyPrefix), sp232Token...)
	deliver := func(id int) (*vmcommon.VMOutput, error) {
		s := w.shards[id]
		return s.call(sp232Input(t, registryDeltaSystemAddress(s.id), legs[id], "leg result hash"))
	}
	// The source is asked, and only ever for exactly this token and epoch.
	onlyThis := func(id int) {
		require.NotEmpty(t, sources[id].asked, "shard %d", id)
		for _, question := range sources[id].asked {
			require.Equal(t, sp232Token+"/2", question, "shard %d", id)
		}
	}
	for id, s := range w.shards {
		calls := s.binding.calls
		if id == 1 {
			// Not ready: refused by the gate before the binding source is
			// asked, and nothing of the leg is applied.
			s.refused("a setup leg before this shard's readiness", sp232Input(t, registryDeltaSystemAddress(s.id), legs[id], "leg result hash"))
			require.Equal(t, calls, s.binding.calls)
			require.Empty(t, s.value(core.SystemAccountAddress, key))
			onlyThis(id)
			continue
		}
		output, err := deliver(id)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, "shard %d", id)
		require.Equal(t, sp232TokenItem(true), s.value(core.SystemAccountAddress, key))
		onlyThis(id)
	}
	// Once shard 1's readiness is canonical, the same leg is admitted there.
	sources[1].err = nil
	output, err := deliver(1)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp232TokenItem(true), w.shards[1].value(core.SystemAccountAddress, key))
}

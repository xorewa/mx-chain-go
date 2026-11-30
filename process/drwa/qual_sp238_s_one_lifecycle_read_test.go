package drwa

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238SCountedSource is a shard's header-time source that counts how often
// the setup call enters it. Every lifecycle read enters it once at its start
// (withCurrentAndApplyBound) and its host once in each of the read's two
// lifecycle verifications; the setup call itself enters it once.
type sp238SCountedSource struct {
	HeaderTimeSource
	entries int
}

func (c *sp238SCountedSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	c.entries++
	return c.HeaderTimeSource.EvaluatedHeaderTimeContext()
}

// DEFECTS 77, Lane S's part: one readiness call of a shard reads the token's
// lifecycle ONCE (one withBoundCurrentAndApply, bound to the binding's
// dependency hash), instead of three times (the initialization's own read,
// a bound read with an empty consumer, and the local-state read). Measured
// before the change on a93eb0a226 (run c0): the source was entered 10 times
// in the first call (the call 1, three lifecycle reads 3, their hosts 6);
// after it, 4 (the call 1, one read 1, its host 2). A repeat of an
// acknowledged phase reads nothing. The call's outcome is unchanged: Ok, the
// shard's acknowledgement of exactly this binding, and a repeat writes
// nothing. Every plan, every shard (the supply-origin shard included).
func TestQualSP238SOneLifecycleReadPerSetupCall(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		w := sp238SSetupMetaNew(t, plan)
		token := []byte(sp238SToken)
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: w.meta.store, Marshaller: m, Hasher: h, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		w.build(gate, w.meta.store)
		output := &vmcommon.VMOutput{}
		_, err = w.origin.OpenPhase(output, token, "SETUP_READY_ACK", 1<<20)
		require.NoError(t, err)
		legs := sp232Transfers(output)
		require.Len(t, legs, 3)
		for id := uint32(0); id < 3; id++ {
			w.shard(id, 9, func(s *sp238SSetupShard) {
				n := s.node
				effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: n.store, Marshaller: m, Hasher: h, RecordBytes: 4096})
				require.NoError(t, e)
				setup, e := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: m, Hasher: h, Coordinator: n.coord, RecordBytes: 4096,
					AmountBytes: 32, Dependencies: n.gate, Effects: effects})
				require.NoError(t, e)
				hook, _ := qualT42Hook(t, n.store, id, true)
				qualT42Install(t, hook, id, 1)
				counted := &sp238SCountedSource{HeaderTimeSource: hook}
				require.NoError(t, setup.SetHeaderTimeSource(counted))
				require.NoError(t, setup.SetQuiescenceSource(effects))
				call := func() *vmcommon.VMOutput {
					out, callErr := setup.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), legs[id], "setup call hash"))
					require.NoError(t, callErr, "%s shard %d", plan, id)
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					return out
				}

				call()
				t.Logf("SP2-38_S_ONE_READ %s shard %d: first call entered the source %d times", plan, id, counted.entries)
				require.Equal(t, 4, counted.entries, "%s shard %d: one lifecycle read in the first call", plan, id)
				fields := strings.Split(string(legs[id].Data), "@")
				// The binding, before the destination work limit (DEFECTS 80).
				binding, e := hex.DecodeString(fields[4])
				require.NoError(t, e)
				ackKey, ackValue, e := convergenceAckItem(sp238SCodec(t, n.store), binding, id)
				require.NoError(t, e)
				require.Equal(t, ackValue, n.value(ackKey), "%s shard %d: the shard's acknowledgement of this binding", plan, id)

				root := n.root()
				counted.entries = 0
				call()
				require.Zero(t, counted.entries, "%s shard %d: a repeat of an acknowledged phase reads no lifecycle", plan, id)
				require.Equal(t, root, n.root(), "%s shard %d: a repeat writes nothing", plan, id)
			})
		}
	}
}

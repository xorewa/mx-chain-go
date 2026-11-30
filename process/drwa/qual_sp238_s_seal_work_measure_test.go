package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The work of the seal's destination call on a shard whose seal owner has
// the REAL setup source, beside the same call with the seal row's stub source
// (owner decision entry 50, B1: provisional values come from the owning
// lane's own measured runs). The seal row's own measurement
// (TestQualSP237LifecycleSealCarrierWorkMeasured) runs on that row's world
// with a stub source, which reads nothing; the setup owner's source reads the
// token's records and the shard's two local records. The world here is the
// setup half's shard world (three shards, a CEB of the product's format), so
// the absolute figures are not the seal row's; what carries over is the
// DIFFERENCE between the two sources on one and the same shard state.
//
// Counted with the seal row's meter and priced by the seal row's rule
// (upstream gasScheduleV9 entries for the same kind of work).
func TestQualSP238SSealDestinationWorkWithTheRealSetupSource(t *testing.T) {
	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
	)
	priced := func(w sp237Work) uint64 {
		return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
			uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
	}
	measure := func(plan string, origin, real bool) sp237Work {
		_, ceb, shards := sp238SShards(t, plan)
		var n *sp238SNode
		for _, candidate := range shards {
			if (candidate.shard == ceb.body.supplyOriginShard) == origin {
				n = candidate
				break
			}
		}
		require.NotNil(t, n)
		sp238SMadeReady(t, n, ceb)
		_, err := n.store.Commit()
		require.NoError(t, err)

		meter := &sp237Meter{AccountsAdapter: n.store}
		m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: meter, Marshaller: m, Hasher: h, Shard: n.shard, Shards: 3, RecordBytes: 4096,
			Dependencies: gate})
		require.NoError(t, err)
		var source SetupReadinessSource = &sp237Readiness{}
		if real {
			effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
			require.NoError(t, e)
			setup, e := NewSetupShard(ArgsSetupShard{Accounts: meter, Marshaller: m, Hasher: h, Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32,
				Dependencies: gate, Effects: effects})
			require.NoError(t, e)
			source = setup
		}
		require.NoError(t, seal.SetSetupReadiness(source))
		call := sp237Seal(n.shard, sp238SToken, 1, "SETUP_SEALED", sp238SSealBinding(t, ceb))
		work := meter.measure(t, func() error {
			_, e := seal.Function().ProcessBuiltinFunction(nil, nil, call)
			return e
		})
		require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"), n.value(sp238SLifecycleKey(sp238SToken)))
		// The repeat a redrive can cause: the source is not asked again.
		repeat := meter.measure(t, func() error {
			_, e := seal.Function().ProcessBuiltinFunction(nil, nil, call)
			return e
		})
		require.Zero(t, repeat.Writes, "a repeated call writes nothing")
		return work
	}

	type figure = struct{ stub, real sp237Work }
	got := map[string]figure{}
	worst := uint64(0)
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		for _, origin := range []bool{true, false} {
			label := fmt.Sprintf("%s, supply-origin shard %v", plan, origin)
			f := figure{stub: measure(plan, origin, false), real: measure(plan, origin, true)}
			got[label] = f
			more := priced(f.real) - priced(f.stub)
			if more > worst {
				worst = more
			}
			t.Logf("SP2-38_SEAL_WORK %s: stub source %+v (priced %d); real source %+v (priced %d); the real source costs %d more",
				label, f.stub, priced(f.stub), f.real, priced(f.real), more)
		}
	}
	t.Logf("SP2-38_SEAL_WORK the largest difference real - stub over the four cases, by the seal row's rule: %d", worst)
	require.Equal(t, sp238SSealWorkPinned, got, "the measurement, pinned: a change of these numbers is a change of the work")
	require.Equal(t, sp238SSealWorkWorst, worst)
	// The largest of the four priced real-source calls, as a number: the
	// value the start-up package's LifecycleSealDestination entry takes at
	// its next assembly (owner decision entry 114, item 5; provisional, for
	// synthetic qualification, as entry 50 has it). It is this world's
	// figure: the bytes read depend on the size of the token's CEB.
	// DEFECTS item 77: 10,932,900 before the current-local reader read each
	// key once while its store does not change (Lane H, ea0271ba2e).
	require.Equal(t, uint64(5985100), priced(got["preserve-and-close, supply-origin shard true"].real),
		"the seal's destination call with the real setup source, priced by the seal row's rule")
}

// Measured on 30 November 2026, after DEFECTS item 77 (the current-local
// reader reads each key once while its store does not change; Lane H,
// ea0271ba2e). By the seal row's rule the stub-source call is priced
// 5,532,400 to 5,532,550 here and the real-source call 5,976,950 to
// 5,985,100: the setup owner's read costs 3 account loads, 6 reads and 851 to
// 1,011 bytes read more than a source that reads nothing, and writes 18 bytes
// less than the stub, whose item is longer. Before the correction: stub
// Loads 55, Reads 58, ReadBytes 7,920/7,947 (10,479,000 to 10,480,350); real
// Loads 58, Reads 64, ReadBytes 8,771 to 8,958 (10,923,550 to 10,932,900);
// the writes and the difference real - stub (at most 452,550) are unchanged.
//
// (The same measurement with the seal-time read made through the existing
// local-state reader, which verifies the token's registration, current CEB
// and every dependency again: 270 loads, 279 reads, 37,700 to 38,140 bytes
// read, priced 33,870,000 to 33,892,000 - runs seal_r5 and seal_r6 of the
// evidence folder.)
var sp238SSealWorkPinned = map[string]struct{ stub, real sp237Work }{
	"burn-and-retire, supply-origin shard true": {
		stub: sp237Work{Loads: 9, Saves: 2, Reads: 12, ReadBytes: 988, Writes: 4, WrittenBytes: 353},
		real: sp237Work{Loads: 12, Saves: 2, Reads: 18, ReadBytes: 1921, Writes: 4, WrittenBytes: 335}},
	"burn-and-retire, supply-origin shard false": {
		stub: sp237Work{Loads: 9, Saves: 2, Reads: 12, ReadBytes: 988, Writes: 4, WrittenBytes: 353},
		real: sp237Work{Loads: 12, Saves: 2, Reads: 18, ReadBytes: 1839, Writes: 4, WrittenBytes: 335}},
	"preserve-and-close, supply-origin shard true": {
		stub: sp237Work{Loads: 9, Saves: 2, Reads: 12, ReadBytes: 991, Writes: 4, WrittenBytes: 353},
		real: sp237Work{Loads: 12, Saves: 2, Reads: 18, ReadBytes: 2002, Writes: 4, WrittenBytes: 335}},
	"preserve-and-close, supply-origin shard false": {
		stub: sp237Work{Loads: 9, Saves: 2, Reads: 12, ReadBytes: 991, Writes: 4, WrittenBytes: 353},
		real: sp237Work{Loads: 12, Saves: 2, Reads: 18, ReadBytes: 1920, Writes: 4, WrittenBytes: 335}},
}

var sp238SSealWorkWorst = uint64(452550)

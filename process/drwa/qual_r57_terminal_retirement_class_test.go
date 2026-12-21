package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Round 57 (Y02 final review, High): the retained terminal retirement
// predicate reads this node's state through lifecycleSealRead,
// lifecycleSealCEB and liveTokenActions. A failed read is this node's, never
// the record's content: through the governed record (g.load) and a submitted
// transition (authorize/start call load before the status check) it keeps
// the node-local class and its cause at EVERY read and account load. A
// valid read with mismatched content stays the deterministic public refusal.

// qualR57RetainedRetirement commits the EXECUTED terminal retirement on a
// reopened native store (the TestQualR50SP261TerminalRetirementNativeAtomic
// premises) and returns the retained record.
func qualR57RetainedRetirement(t *testing.T, profile string) (*qualGovernedActionFixture, *terminalRetirementCommitOwner, *governedActionRecord, []byte) {
	t.Helper()
	f, o, _, id := qualR50RetirementCommitFixture(t, profile)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 106)
	cert := []byte("TEST ONLY original independent terminal authority")
	require.NoError(t, f.o.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, stageOwnedTerminalRetirement(op, o, f.x, f.p.token, id, cert)
	}))
	f.commit(t)
	f.s = qualSP224Reopen(t, f.s)
	f.h.store = f.s
	f.reopen(t, f.s)
	o.gas = f.g
	o.roots.codec = f.g.codec
	effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: f.s, Marshaller: f.g.codec.marshaller, Hasher: f.g.codec.hasher, RecordBytes: f.g.codec.maxBytes})
	require.NoError(t, e)
	o.effects = effects
	f.g.retirement = o
	r, _, _, e := f.g.load(id)
	require.NoError(t, e)
	require.Equal(t, "EXECUTED", r.status)
	require.True(t, laneI3Retained(t, o, r))
	return f, o, r, id
}

// qualR57Paths are the three consumers of the predicate: the governed
// record's class decision, the record load and a submitted transition.
func qualR57Paths(f *qualGovernedActionFixture, r *governedActionRecord, id []byte) map[string]func() error {
	return map[string]func() error{
		"executedRetirementValid": func() error {
			valid, e := f.g.executedRetirementValid(r.proposal, r)
			if valid && e == nil {
				return nil
			}
			if e == nil {
				return errGovernedActionRecord
			}
			return e
		},
		"load": func() error {
			_, _, _, e := f.g.load(id)
			return e
		},
		"authorize": func() error { return f.g.authorize(f.x, id, []byte("synthetic-full-authorize")) },
		"start":     func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) },
	}
}

func requireR57NodeLocal(t *testing.T, e error, msgAndArgs ...interface{}) {
	t.Helper()
	require.Error(t, e, msgAndArgs...)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e), msgAndArgs...)
	// The cause is kept in the internal chain; a DRWA public error boundary
	// exposes only its route text (vm.DRWAOriginalError recovers it).
	original := vm.DRWAOriginalError(e)
	require.True(t, core.IsGetNodeFromDBError(original), msgAndArgs...)
	require.ErrorContains(t, original, "TEST ONLY R57 native read unavailable", msgAndArgs...)
	require.NotErrorIs(t, e, errGovernedActionRecord, msgAndArgs...)
}

func requireR57Refusal(t *testing.T, e error, msgAndArgs ...interface{}) {
	t.Helper()
	require.ErrorIs(t, e, errGovernedActionRecord, msgAndArgs...)
	require.NotErrorIs(t, e, vm.ErrDRWAExecution, msgAndArgs...)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), msgAndArgs...)
}

func TestQualR57TerminalRetirementReadFaultKeepsNodeLocal(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			f, _, r, id := qualR57RetainedRetirement(t, profile)
			paths := qualR57Paths(f, r, id)
			// Healthy outcomes: the retained record is valid; an EXECUTED
			// record refuses a transition deterministically (status check).
			require.NoError(t, paths["executedRetirementValid"]())
			require.NoError(t, paths["load"]())
			requireR57Refusal(t, paths["authorize"]())
			requireR57Refusal(t, paths["start"]())
			missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("TEST ONLY R57 native read unavailable"), "labelled synthetic store")
			for _, name := range []string{"executedRetirementValid", "load", "authorize", "start"} {
				path := paths[name]
				fault, restore := sp238Faulted(f.s, missing)
				before := path()
				reads, loads := fault.reads, fault.loads
				require.Greater(t, reads, 0, name)
				require.Greater(t, loads, 0, name)
				positions := 0
				for n := 1; n <= reads+loads; n++ {
					fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, 0
					if n <= reads {
						fault.failRead = n
					} else {
						fault.failLoad = n - reads
					}
					requireR57NodeLocal(t, path(), "%s fault position %d of %d reads + %d loads", name, n, reads, loads)
					positions++
				}
				restore()
				require.Equal(t, reads+loads, positions, name)
				// The same call with the store healthy again keeps its outcome.
				after := path()
				require.Equal(t, before == nil, after == nil, name)
				if before != nil {
					requireR57Refusal(t, after, name)
				}
			}
		})
	}
}

// Valid reads whose content does not form a retained retirement stay the
// deterministic invalid-record refusal on every path.
func TestQualR57TerminalRetirementContentMismatchStaysDeterministic(t *testing.T) {
	type tamper struct {
		name  string
		key   func(f *qualGovernedActionFixture) []byte
		value func(t *testing.T, f *qualGovernedActionFixture, original []byte) []byte
	}
	lifecycle := func(f *qualGovernedActionFixture) []byte {
		key, e := lifecycleSealKey(f.g.codec, f.p.token)
		require.NoError(t, e)
		return key
	}
	lifecycleWith := func(phase string, epochDelta uint64) func(*testing.T, *qualGovernedActionFixture, []byte) []byte {
		return func(t *testing.T, f *qualGovernedActionFixture, original []byte) []byte {
			fields, e := f.g.codec.unframe(original, 3)
			require.NoError(t, e)
			value, e := lifecycleSealRecord(f.g.codec, f.p.token, binary.BigEndian.Uint64(fields[1])+epochDelta, phase)
			require.NoError(t, e)
			return value
		}
	}
	pointer := func(f *qualGovernedActionFixture) []byte {
		identity, e := f.g.codec.frame(f.p.token)
		require.NoError(t, e)
		return append([]byte(currentLocalPointerPrefix), identity...)
	}
	active := func(f *qualGovernedActionFixture) []byte {
		key, e := f.g.key("active", f.g.domain, f.p.token)
		require.NoError(t, e)
		return key
	}
	garbage := func(*testing.T, *qualGovernedActionFixture, []byte) []byte { return []byte("TEST ONLY not a record") }
	cases := []tamper{
		{"lifecycle phase not RETIRED", lifecycle, lifecycleWith("WIND_DOWN", 0)},
		{"lifecycle epoch differs", lifecycle, lifecycleWith("RETIRED", 1)},
		{"lifecycle record undecodable", lifecycle, garbage},
		{"CEB pointer undecodable", pointer, garbage},
		{"CEB pointer of another epoch", pointer, func(t *testing.T, f *qualGovernedActionFixture, original []byte) []byte {
			fields, e := f.g.codec.unframe(original, 2)
			require.NoError(t, e)
			value, e := f.g.codec.frame(binary.BigEndian.AppendUint64(nil, binary.BigEndian.Uint64(fields[0])+1), fields[1])
			require.NoError(t, e)
			return value
		}},
		{"CEB hash differs", pointer, func(t *testing.T, f *qualGovernedActionFixture, original []byte) []byte {
			fields, e := f.g.codec.unframe(original, 2)
			require.NoError(t, e)
			value, e := f.g.codec.frame(fields[0], f.g.codec.hasher.Compute("TEST ONLY other CEB"))
			require.NoError(t, e)
			return value
		}},
		{"active aggregate undecodable", active, garbage},
		{"registry member not set", func(f *qualGovernedActionFixture) []byte {
			return append([]byte(registryMemberKeyPrefix), f.p.token...)
		}, func(*testing.T, *qualGovernedActionFixture, []byte) []byte { return []byte{2} }},
	}
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			f, o, r, id := qualR57RetainedRetirement(t, profile)
			paths := qualR57Paths(f, r, id)
			for _, c := range cases {
				key := c.key(f)
				original, e := f.g.read(key)
				require.NoError(t, e, c.name)
				require.NotEmpty(t, original, c.name)
				qualRecordPut(t, f.s, key, c.value(t, f, original))
				retained, e := o.terminalRetirementRetained(r)
				require.False(t, retained, c.name)
				if e != nil {
					require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), c.name)
					require.NotErrorIs(t, e, vm.ErrDRWAExecution, c.name)
				}
				for name, path := range paths {
					requireR57Refusal(t, path(), "%s: %s", c.name, name)
				}
				qualRecordPut(t, f.s, key, original)
				require.True(t, laneI3Retained(t, o, r), c.name)
			}
		})
	}
}

// qualR57EveryPositionNodeLocal injects a missing trie node at every read
// and account load of call in turn: each must give the node-local class and
// the injected cause (Round 57 sweep: a helper read error is returned or
// kept with keepNodeLocalFault, never swallowed or flattened).
func qualR57EveryPositionNodeLocal(t *testing.T, store *qualNativeStore, call func() error, label string) {
	t.Helper()
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("TEST ONLY R57 native read unavailable"), "labelled synthetic store")
	fault, restore := sp238Faulted(store, missing)
	defer restore()
	healthy := call()
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads+loads, 0, label)
	for n := 1; n <= reads+loads; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, 0
		if n <= reads {
			fault.failRead = n
		} else {
			fault.failLoad = n - reads
		}
		requireR57NodeLocal(t, call(), "%s fault position %d of %d reads + %d loads", label, n, reads, loads)
	}
	fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, 0
	require.Equal(t, healthy == nil, call() == nil, label)
}

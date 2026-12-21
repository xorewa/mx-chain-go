package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Test-scoped availability interruption of the native content-addressed
// storage under the metachain INITIAL reader, as in the r41 sequential
// history fault. It records every node key read and, when armed, refuses
// one read of one named node key once. Every other read is delegated
// byte-for-byte.
type qualR31C1GenesisReadFault struct {
	common.StorageManager
	phase  func() int
	reads  []qualR31C1NodeRead
	armed  int
	target []byte
	fired  int
}

type qualR31C1NodeRead struct {
	phase int
	key   []byte
}

func (s *qualR31C1GenesisReadFault) observe(key []byte) error {
	phase := s.phase()
	s.reads = append(s.reads, qualR31C1NodeRead{phase: phase, key: bytes.Clone(key)})
	if s.armed != 0 && phase == s.armed && bytes.Equal(key, s.target) {
		s.armed = 0
		s.fired++
		return errF2PriorUnavailable
	}
	return nil
}

func (s *qualR31C1GenesisReadFault) Get(key []byte) ([]byte, error) {
	if err := s.observe(key); err != nil {
		return nil, err
	}
	return s.StorageManager.Get(key)
}

func (s *qualR31C1GenesisReadFault) GetFromCurrentEpoch(key []byte) ([]byte, error) {
	if err := s.observe(key); err != nil {
		return nil, err
	}
	return s.StorageManager.GetFromCurrentEpoch(key)
}

type qualR31C1GenesisReadFaultTrie struct {
	common.Trie
	fault *qualR31C1GenesisReadFault
}

func (t *qualR31C1GenesisReadFaultTrie) GetStorageManager() common.StorageManager {
	t.fault.StorageManager = t.Trie.GetStorageManager()
	return t.fault
}

type qualR31C1GenesisReadFaultAccounts struct {
	state.AccountsAdapter
	fault *qualR31C1GenesisReadFault
}

func (a *qualR31C1GenesisReadFaultAccounts) GetTrie(root []byte) (common.Trie, error) {
	tr, err := a.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &qualR31C1GenesisReadFaultTrie{Trie: tr, fault: a.fault}, nil
}

// C1-022 (nativeInitialActiveProfile.go:87): the INITIAL reader requires
// complete nonmembership of the network-plane head in the genesis system
// data trie it has just authenticated. A transient storage failure of the
// one native node that only that nonmembership read needs, during the
// L81-90 genesis read alone, refuses the result. The same fixture without
// the fault, and again after it, is accepted.
//
// Phases are counted by the deployment-identity and domain observations:
// identity observation 3 is the L69 bind, and the next domain observation
// is the L94 recheck, so the phase between them is the L81-90 read only.
func TestQualClaudeR31C1GenesisNonmembershipReadFault(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	const l69Bind = 3
	window := 0
	fault := &qualR31C1GenesisReadFault{phase: func() int { return window }}
	x.identityHook = func(call int) {
		if call == l69Bind {
			window = 1
		}
	}
	x.domainHook = func() { window = 0 }
	reader := x.owner.metaControlPrior
	reader.codec.state.accounts = &qualR31C1GenesisReadFaultAccounts{AccountsAdapter: reader.codec.state.accounts, fault: fault}

	// The node keys the same reader uses on the same genesis root for the
	// minimum items alone, and for the minimum items followed by the same
	// nonmembership check. These test-side reads do not pass through L87.
	probe := func(nonmembership bool) []qualR31C1NodeRead {
		fault.reads = nil
		require.NoError(t, reader.withNativeSystemTrie(x.genesisRoot, true, func(tracker state.DataTrieTracker) error {
			actual, err := readMinimumGenesisItems(tracker.RetrieveValue)
			require.NoError(t, err)
			require.Equal(t, x.initial, actual)
			if nonmembership {
				return reader.requireNativeInitialNonmembership(tracker)
			}
			return nil
		}))
		return fault.reads
	}
	minimumOnly, complete := probe(false), probe(true)
	require.NotEmpty(t, minimumOnly)
	require.Greater(t, len(complete), len(minimumOnly))
	for i, read := range minimumOnly {
		require.Equal(t, read.key, complete[i].key)
	}
	// The remaining reads are needed by the nonmembership check alone.
	nonmembershipOnly := complete[len(minimumOnly):]
	for _, read := range nonmembershipOnly {
		for _, minimum := range minimumOnly {
			require.NotEqual(t, minimum.key, read.key)
		}
	}
	fault.target = bytes.Clone(nonmembershipOnly[0].key)
	phaseKeys := func() [][]byte {
		var keys [][]byte
		for _, read := range fault.reads {
			if read.phase == 1 {
				keys = append(keys, read.key)
			}
		}
		return keys
	}

	// Accepted control: the full INITIAL read, unarmed.
	fault.reads = nil
	x.identityCalls = 0
	x.requireRead(t)
	require.Equal(t, 4, x.identityCalls)
	controlPhase := phaseKeys()

	// The same read, with one transient failure of that node in the L81-90
	// phase only, is refused. The failure is this node's own storage
	// (positive store evidence), so it is refused as node-local execution
	// (ERROR_CLASS_RULES rule P), never as the public INITIAL refusal.
	fault.reads = nil
	fault.armed = 1
	x.identityCalls = 0
	digest, err := x.read(x.ctx)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.NotErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	require.Equal(t, 1, fault.fired)
	require.Zero(t, fault.armed)
	// Every earlier read of the phase was served: the minimum items were
	// read in full, and the failing read was the nonmembership node.
	refusedPhase := phaseKeys()
	require.Len(t, refusedPhase, len(minimumOnly)+1)
	require.Equal(t, fault.target, refusedPhase[len(minimumOnly)])
	// The control's L81-90 phase performed exactly the probed reads.
	require.Len(t, controlPhase, len(complete))
	for i, read := range complete {
		require.Equal(t, read.key, controlPhase[i])
	}

	// Unarmed, the same fixture is accepted again.
	x.identityCalls = 0
	x.requireRead(t)
	require.Equal(t, 1, fault.fired)
}

package drwa

import (
	"bytes"
	"errors"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY authority and canonical finality premises at the explicitly
// independent owner seams. All five account writes and checks use the
// original native GAS/protected-state owner. No actual retirement or
// positive execution is admitted by this qualification.
type qualR50RetirementCommitSource struct {
	*qualR50TerminalSource
	envelope, digest []byte
	unavailable      bool
}

func (s *qualR50RetirementCommitSource) IsInterfaceNil() bool { return s == nil }
func (s *qualR50RetirementCommitSource) AuthorizeRetirementCommit(_ *HeaderTimeContext, envelope, digest, evidence, cert []byte) error {
	if s.unavailable || !bytes.Equal(envelope, s.envelope) || !bytes.Equal(digest, s.digest) ||
		len(evidence) == 0 || !bytes.Equal(cert, []byte("TEST ONLY original independent terminal authority")) {
		return errTerminalEvidenceReadback
	}
	return nil
}

func qualR50RetirementCommitFixture(t *testing.T, profile string) (*qualGovernedActionFixture, *terminalRetirementCommitOwner, *qualR50RetirementCommitSource, []byte) {
	t.Helper()
	f := qualGovernedActionNew(t)
	f.p.class = []byte("RETIRE_PROGRAM")
	f.p.token = []byte(qualSP278Token)
	f.initialize(t)
	id := f.propose(t)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 105)
	require.NoError(t, f.g.authorize(f.x, id, []byte("synthetic-full-authorize")))
	require.NoError(t, f.g.start(f.x, id, []byte("synthetic-current-start")))
	f.commit(t)
	_, s := qualR50TerminalFixture(t, core.Fungible, profile)
	head := s.head
	c := f.g.codec
	head.binding.Action = bytes.Clone(id)
	// Explicit existing CEB replica fixture, with actual native decoding and
	// identity on this metachain store. It is not a selected runtime digest.
	ceb := sp238NewCEB(t, string(f.p.token), head.binding.CEBEpoch, profile, func(b *cebBody) {
		b.supplyOrigin = head.origin
		b.supplyOriginShard = head.binding.OriginShard
		b.tokenType = uint32(head.family)
		b.terminalSemanticsHash = head.semanticsHash
	})
	ceb.install(t, sp238Gate(t, f.s), -1)
	head.binding.CEBHash = ceb.hash
	s.head = head
	for shard, a := range s.shards {
		a.binding = head.binding
		a.semanticsHash = head.semanticsHash
		s.shards[shard] = a
	}
	qualRecordPut(t, f.s, append([]byte(registryMemberKeyPrefix), f.p.token...), []byte{1})
	key, e := lifecycleSealKey(c, f.p.token)
	require.NoError(t, e)
	value, e := lifecycleSealRecord(c, f.p.token, head.binding.CEBEpoch, head.lifecycle)
	require.NoError(t, e)
	qualRecordPut(t, f.s, key, value)
	act, e := c.frame(f.p.token, c.hasher.Compute("TEST ONLY registered intent"), []byte(head.activation), c.hasher.Compute("TEST ONLY wind down commitment"))
	require.NoError(t, e)
	qualRecordPut(t, f.s, append([]byte(registrationActivationPrefix), f.p.token...), act)
	effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: f.s, Marshaller: c.marshaller, Hasher: c.hasher, RecordBytes: c.maxBytes})
	require.NoError(t, e)
	require.NoError(t, effects.Initialize(f.p.token))
	_, e = f.s.Commit()
	require.NoError(t, e)
	f.reopen(t, f.s)
	c = f.g.codec
	roots, e := newRootLeafRecords(c, 32)
	require.NoError(t, e)
	r, e := f.g.readRetirementSingleton(f.p.token, id)
	require.NoError(t, e)
	source := &qualR50RetirementCommitSource{qualR50TerminalSource: s, envelope: bytes.Clone(r.envelope), digest: bytes.Clone(r.digest)}
	recovery := &qualR50TerminalRecovery{available: true, receipt: s.shards[core.MetachainShardId].recovery}
	owner := &terminalRetirementCommitOwner{gas: f.g, roots: roots, effects: effects, recovery: recovery, source: source, executionShards: head.executionShards}
	f.g.retirement = owner
	return f, owner, source, id
}

func TestQualR50SP261TerminalRetirementNativeAtomic(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			f, o, source, id := qualR50RetirementCommitFixture(t, profile)
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 106)
			cert := []byte("TEST ONLY original independent terminal authority")
			before, j := qualSP224State(t, f.s)
			r, e := f.g.readRetirementSingleton(f.p.token, id)
			require.NoError(t, e)
			require.False(t, laneI3Retained(t, o, r))
			run := func(abort bool) error {
				return f.o.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					e := stageOwnedTerminalRetirement(op, o, f.x, f.p.token, id, cert)
					if e == nil && abort {
						e = errors.New("TEST ONLY outer native operation aborted")
					}
					return nil, e
				})
			}
			source.unavailable = true
			require.Error(t, run(false))
			source.unavailable = false
			require.Error(t, run(true))
			after, j2 := qualSP224State(t, f.s)
			require.Equal(t, before, after)
			require.Equal(t, j, j2)
			_, e = f.g.readRetirementSingleton(f.p.token, id)
			require.NoError(t, e)
			raw, e := f.g.read(terminalRetirementEvidenceKey(f.p.token))
			require.NoError(t, e)
			require.Empty(t, raw)
			require.NoError(t, run(false))
			root := f.commit(t)
			require.NotEqual(t, before, root)
			// New native owner over the committed store, with no independent
			// authority call needed to read the already-retained terminal GAS.
			f.s = qualSP224Reopen(t, f.s)
			f.h.store = f.s
			f.reopen(t, f.s)
			o.gas = f.g
			o.roots.codec = f.g.codec
			o.effects, e = NewOpenEffects(ArgsOpenEffects{Accounts: f.s, Marshaller: f.g.codec.marshaller, Hasher: f.g.codec.hasher, RecordBytes: f.g.codec.maxBytes})
			require.NoError(t, e)
			f.g.retirement = o
			r, _, _, e = f.g.load(id)
			require.NoError(t, e)
			require.Equal(t, "EXECUTED", r.status)
			require.True(t, laneI3Retained(t, o, r))
			// Read-only retained evidence must remain unavailable when its
			// own native storage service fails. No partial terminal view.
			fault, restore := sp238Faulted(f.s, errors.New("TEST ONLY native read unavailable"))
			require.True(t, laneI3Retained(t, o, r))
			reads, loads := fault.reads, fault.loads
			returned := 0
			for n := 1; n <= reads; n++ {
				fault.reads, fault.loads, fault.failRead = 0, 0, n
				returned += laneI3RetainedUnderFault(t, o, r)
			}
			fault.failRead = 0
			for n := 1; n <= loads; n++ {
				fault.reads, fault.loads, fault.failLoad = 0, 0, n
				returned += laneI3RetainedUnderFault(t, o, r)
			}
			// The predicate's own state reads return their fault, at every
			// read and every account load (Round 57, Y02 High).
			require.Equal(t, reads+loads, returned)
			restore()
			// A missing trie node at a predicate read keeps its node-local
			// class through the governed record (lane I item 3); no read
			// fault becomes a retained record.
			missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("TEST ONLY native read unavailable"), "labelled synthetic store")
			fault, restore = sp238Faulted(f.s, missing)
			valid, e := f.g.executedRetirementValid(r.proposal, r)
			require.NoError(t, e)
			require.True(t, valid)
			reads, loads = fault.reads, fault.loads
			local := 0
			for n := 1; n <= reads+loads; n++ {
				fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, 0
				if n <= reads {
					fault.failRead = n
				} else {
					fault.failLoad = n - reads
				}
				valid, e = f.g.executedRetirementValid(r.proposal, r)
				require.False(t, valid)
				require.Error(t, e, "fault position %d", n)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e), "fault position %d", n)
				require.True(t, core.IsGetNodeFromDBError(e), "fault position %d", n)
				require.ErrorContains(t, e, "TEST ONLY native read unavailable", "fault position %d", n)
				local++
			}
			require.Equal(t, reads+loads, local)
			restore()
			occupancy, e := f.g.liveTokenActions(f.p.token)
			require.NoError(t, e)
			require.Zero(t, occupancy.total)
			member, e := f.g.read(append([]byte(registryMemberKeyPrefix), f.p.token...))
			require.NoError(t, e)
			require.Equal(t, []byte{1}, member)
			raw, e = f.g.read(terminalRetirementEvidenceKey(f.p.token))
			require.NoError(t, e)
			require.NotEmpty(t, raw)
			require.Error(t, run(false))
			after, j2 = qualSP224State(t, f.s)
			require.Equal(t, root, after)
			require.Zero(t, j2)
		})
	}
}

func TestQualR50SP261TerminalRetirementPreparationUnavailable(t *testing.T) {
	f, o, source, id := qualR50RetirementCommitFixture(t, syntheticPreserveAndClose)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 106)
	cert := []byte("TEST ONLY original independent terminal authority")
	root, j := qualSP224State(t, f.s)
	require.Error(t, stageOwnedTerminalRetirement(nil, o, f.x, f.p.token, id, cert))
	require.Error(t, f.o.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, stageOwnedTerminalRetirement(op, o, f.x, f.p.token, id, nil)
	}))
	wrong := qualGovernedContext(t, f.c, 1, 106)
	require.Error(t, f.o.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, stageOwnedTerminalRetirement(op, o, wrong, f.p.token, id, cert)
	}))
	// Normal unavailable current-head and canonical-result suppliers.
	h := source.head
	source.head.sealedConverged = false
	_, e := o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
	require.Error(t, e)
	source.head = h
	a := source.shards[0]
	delete(source.shards, 0)
	_, e = o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
	require.Error(t, e)
	source.shards[0] = a
	fault, restore := sp238Faulted(f.s, errors.New("TEST ONLY native account service unavailable"))
	writes, e := o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
	require.NoError(t, e)
	require.Len(t, writes, 5)
	reads, loads := fault.reads, fault.loads
	for n := 1; n <= reads; n++ {
		fault.reads, fault.loads, fault.failRead = 0, 0, n
		writes, e = o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
		require.Error(t, e, "native read %d", n)
		require.Empty(t, writes)
	}
	fault.failRead = 0
	for n := 1; n <= loads; n++ {
		fault.reads, fault.loads, fault.failLoad = 0, 0, n
		writes, e = o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
		require.Error(t, e, "native load %d", n)
		require.Empty(t, writes)
	}
	restore()
	// Round 57: a missing trie node keeps its node-local class.
	qualR57EveryPositionNodeLocal(t, f.s, func() error {
		_, e := o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
		return e
	}, "terminal retirement preparation")
	c := o.gas.codec
	original := c.marshaller
	calls, fail := 0, 0
	c.marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled: func(v interface{}) ([]byte, error) {
			calls++
			if calls == fail {
				return nil, errors.New("TEST ONLY codec unavailable")
			}
			return original.Marshal(v)
		}, UnmarshalCalled: original.Unmarshal,
	}
	writes, e = o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
	require.NoError(t, e)
	require.Len(t, writes, 5)
	count := calls
	for n := 1; n <= count; n++ {
		calls, fail = 0, n
		writes, e = o.prepareTerminalRetirement(f.x, f.p.token, id, cert)
		require.Error(t, e, "marshal %d", n)
		require.Empty(t, writes)
	}
	c.marshaller = original
	after, j2 := qualSP224State(t, f.s)
	require.Equal(t, root, after)
	require.Equal(t, j, j2)
}

func TestQualR50SP261TerminalRetirementEvidenceEncodingAvailability(t *testing.T) {
	roots, source := qualR50TerminalFixture(t, core.Fungible, syntheticPreserveAndClose)
	h := source.head
	h.binding.Action = roots.codec.hasher.Compute("TEST ONLY terminal action")
	source.head = h
	for shard, a := range source.shards {
		a.binding = h.binding
		source.shards[shard] = a
	}
	e, err := readTerminalEvidence(roots, source, h.binding.Token)
	require.NoError(t, err)
	c := roots.codec
	raw, err := encodeTerminalRetirementEvidence(c, h, e)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	// Quantity mismatch is a normal accounting reconciliation error.
	other := e
	other.frozenQuantity = new(big.Int).Add(e.frozenQuantity, big.NewInt(1))
	_, err = encodeTerminalRetirementEvidence(c, h, other)
	require.Error(t, err)
	// The configured expected source set must contain valid references.
	other = e
	other.attestations = append([]terminalAttestationReference(nil), e.attestations...)
	other.attestations[0].blockHash = nil
	_, err = encodeTerminalRetirementEvidence(c, h, other)
	require.Error(t, err)
	// No unstated maximum: deliberately restrictive TEST ONLY codec sizes
	// demonstrate both nested item and complete list capacity refusal.
	for _, n := range []int{64, 256} {
		bounded := *c
		bounded.maxBytes = n
		_, err = encodeTerminalRetirementEvidence(&bounded, h, e)
		require.Error(t, err)
	}
}

// laneI3Retained is the retained predicate with no store fault.
func laneI3Retained(t *testing.T, o *terminalRetirementCommitOwner, r *governedActionRecord) bool {
	t.Helper()
	retained, err := o.terminalRetirementRetained(r)
	require.NoError(t, err)
	return retained
}

// laneI3RetainedUnderFault: under a native read fault the evidence is never
// retained; a store read the predicate returns carries that fault, for its
// caller to keep the class (lane I item 3).
func laneI3RetainedUnderFault(t *testing.T, o *terminalRetirementCommitOwner, r *governedActionRecord) int {
	t.Helper()
	retained, err := o.terminalRetirementRetained(r)
	require.False(t, retained)
	require.Error(t, err)
	require.ErrorContains(t, err, "TEST ONLY native read unavailable")
	return 1
}

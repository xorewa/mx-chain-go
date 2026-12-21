package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY current original class authority and result canonicality. The
// actual native journal, local record read, stored item and root are real.
// This fixture cannot grant any runtime admission or actual appointment.
type qualR50TerminalAttestationOwner struct {
	head                      terminalReadbackHead
	expectedKey, expectedBody []byte
	deny                      bool
	next                      *terminalReadbackHead
	reads                     int
}

func (s *qualR50TerminalAttestationOwner) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalAttestationOwner) ReadCurrentTerminalHead([]byte) (terminalReadbackHead, error) {
	s.reads++
	if s.reads == 2 && s.next != nil {
		return *s.next, nil
	}
	return s.head, nil
}
func (s *qualR50TerminalAttestationOwner) AuthorizeTerminalAttestation(_ *HeaderTimeContext, b SupplyEvidenceBinding, _ uint32, key, body, cert []byte) error {
	if s.deny || !terminalBindingEqual(b, s.head.binding) || !bytes.Equal(key, s.expectedKey) || !bytes.Equal(body, s.expectedBody) ||
		!bytes.Equal(cert, []byte("TEST ONLY original attestation authority")) {
		return errTerminalEvidenceReadback
	}
	return nil
}

type qualR50TerminalAttestationItemSource struct {
	roots                        *rootLeafRecords
	expectedKey, blockHash, root []byte
	shard                        uint32
	unavailable                  bool
}

func (s *qualR50TerminalAttestationItemSource) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalAttestationItemSource) ReadVerifiedTerminalAttestationItem(shard uint32, key, w []byte) (terminalCanonicalAttestation, error) {
	if s.unavailable || shard != s.shard || !bytes.Equal(key, s.expectedKey) || !bytes.Equal(w, []byte("TEST ONLY canonical result premise")) {
		return terminalCanonicalAttestation{}, errTerminalEvidenceReadback
	}
	account, e := s.roots.codec.state.systemAccount()
	if e != nil {
		return terminalCanonicalAttestation{}, e
	}
	body, _, e := account.RetrieveValue(key)
	return terminalCanonicalAttestation{body: body, blockHash: s.blockHash, stateRoot: s.root}, e
}

func TestQualR50SP261TerminalAttestationNativeWriter(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			store, roots, effects, recovery, h := qualR50LocalTerminalFixture(t, profile, shard, "")
			c := roots.codec
			h.binding.Action = c.hasher.Compute("TEST ONLY exact retirement GAS")
			local, e := readLocalTerminalRecords(roots, effects, recovery, h, shard)
			require.NoError(t, e)
			m, e := encodeTerminalAttestationMaterial(c, h, shard, local)
			require.NoError(t, e)
			key, e := terminalAttestationItemKey(c, h.binding, shard)
			require.NoError(t, e)
			source := &qualR50TerminalAttestationOwner{head: h, expectedKey: key, expectedBody: m.body}
			clock := qualHeaderTimeOwner(t)
			clockSource := qualClockSource(clock, store)
			ctx := qualGovernedContext(t, clock, shard, 105)
			owner, e := NewRollbackContainment(store)
			require.NoError(t, e)
			cert := []byte("TEST ONLY original attestation authority")
			run := func(abort bool) error {
				return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					e := stageOwnedTerminalAttestation(op, roots, effects, recovery, clockSource, ctx, source, h.binding.Token, cert)
					if e == nil && abort {
						e = errors.New("TEST ONLY outer journal abort")
					}
					return nil, e
				})
			}
			root, j := qualSP224State(t, store)
			source.deny = true
			require.Error(t, run(false))
			source.deny = false
			require.Error(t, run(true))
			after, j2 := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, j, j2)
			require.NoError(t, run(false))
			rootsCommitted, _, e := owner.Commit()
			require.NoError(t, e)
			require.Len(t, rootsCommitted, 1)
			require.NotEqual(t, root, rootsCommitted[0])
			store = qualSP224Reopen(t, store)
			c2, e := newRegistrationRecords(store, c.marshaller, c.hasher, c.maxBytes)
			require.NoError(t, e)
			rr, e := newRootLeafRecords(c2, roots.maxAmountBytes)
			require.NoError(t, e)
			r := &qualR50TerminalAttestationItemSource{roots: rr, expectedKey: key, shard: shard, root: rootsCommitted[0],
				blockHash: c2.hasher.Compute("TEST ONLY scoped executed origin" + string(key))}
			result, e := readVerifiedTerminalAttestation(rr, r, h, shard, []byte("TEST ONLY canonical result premise"), local)
			require.NoError(t, e)
			require.Equal(t, rootsCommitted[0], result.stateRoot)
			require.Equal(t, r.blockHash, result.blockHash)
			require.Equal(t, m.hash, result.attestationHash)
			require.True(t, terminalShardMatches(h, result, shard))
			r.unavailable = true
			_, e = readVerifiedTerminalAttestation(rr, r, h, shard, []byte("TEST ONLY canonical result premise"), local)
			require.Error(t, e)
			r.unavailable = false
			// Same committed body is a no-op at the original authorized owner.
			roots = rr
			effects, e = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: c2.marshaller, Hasher: c2.hasher, RecordBytes: c2.maxBytes})
			require.NoError(t, e)
			clockSource = qualClockSource(clock, store)
			owner, e = NewRollbackContainment(store)
			require.NoError(t, e)
			require.NoError(t, run(false))
			after, j2 = qualSP224State(t, store)
			require.Equal(t, rootsCommitted[0], after)
			require.Zero(t, j2)
			// New epoch changes the scoped item key. No prior-generation item is
			// accepted as an attestation for the new required CEB.
			newer := h.binding
			newer.CEBEpoch++
			nextKey, e := terminalAttestationItemKey(c2, newer, shard)
			require.NoError(t, e)
			require.NotEqual(t, key, nextKey)
		}
	}
}

func TestQualR50SP261TerminalAttestationWriterUnavailable(t *testing.T) {
	store, roots, effects, recovery, h := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, 1, "")
	c := roots.codec
	h.binding.Action = c.hasher.Compute("TEST ONLY exact retirement GAS")
	m, e := nativeTerminalAttestationMaterial(roots, effects, recovery, h, 1)
	require.NoError(t, e)
	key, e := terminalAttestationItemKey(c, h.binding, 1)
	require.NoError(t, e)
	source := &qualR50TerminalAttestationOwner{head: h, expectedKey: key, expectedBody: m.body}
	clock := qualHeaderTimeOwner(t)
	cs := qualClockSource(clock, store)
	ctx := qualGovernedContext(t, clock, 1, 105)
	cert := []byte("TEST ONLY original attestation authority")
	build := func() *RollbackContainment {
		o, e := NewRollbackContainment(store)
		require.NoError(t, e)
		return o
	}
	run := func() error {
		return build().executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, stageOwnedTerminalAttestation(op, roots, effects, recovery, cs, ctx, source, h.binding.Token, cert)
		})
	}
	before, j := qualSP224State(t, store)
	require.Error(t, stageOwnedTerminalAttestation(nil, roots, effects, recovery, cs, ctx, source, h.binding.Token, cert))
	source.head.adminComplete = false
	require.Error(t, run())
	source.head = h
	recovery.available = false
	require.Error(t, run())
	recovery.available = true
	next := h
	next.binding.CEBEpoch++
	source.next = &next
	source.reads = 0
	require.Error(t, run())
	source.next = nil
	// Actual local native read and write errors. The canonical authority
	// remains a labelled supplier; no attempt is accepted during an outage.
	fault, restore := sp238Faulted(store, errors.New("TEST ONLY native account unavailable"))
	owner := build()
	require.NoError(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, stageOwnedTerminalAttestation(op, roots, effects, recovery, cs, ctx, source, h.binding.Token, cert)
	}))
	reads, loads := fault.reads, fault.loads
	require.NoError(t, store.RevertToSnapshot(j))
	restore()
	for n := 1; n <= reads; n++ {
		f, reset := sp238Faulted(store, errors.New("TEST ONLY local read unavailable"))
		f.failRead = n
		require.Error(t, run(), "read %d", n)
		reset()
	}
	for n := 1; n <= loads; n++ {
		f, reset := sp238Faulted(store, errors.New("TEST ONLY account load unavailable"))
		f.failLoad = n
		require.Error(t, run(), "load %d", n)
		reset()
	}
	// Round 57: a missing trie node at every read and load keeps the
	// node-local class and cause.
	for n := 1; n <= reads+loads; n++ {
		f, reset := sp238Faulted(store, r57Missing())
		if n <= reads {
			f.failRead = n
		} else {
			f.failLoad = n - reads
		}
		requireR57NodeLocal(t, run(), "terminal attestation fault %d of %d reads + %d loads", n, reads, loads)
		reset()
	}
	f, reset := sp238Faulted(store, errors.New("TEST ONLY local write unavailable"))
	f.failWrite = 1
	require.Error(t, run())
	reset()
	after, j2 := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, j, j2)
	// Existing native record-width bound, no invented runtime limit.
	noClosure := h.binding
	noClosure.Closure = 0
	_, e = terminalAttestationItemKey(c, noClosure, 1)
	require.Error(t, e)
	binding, e := h.binding.encode(c)
	require.NoError(t, e)
	limited := *c
	limited.maxBytes = len(binding) + 1
	_, e = terminalAttestationItemKey(&limited, h.binding, 1)
	require.Error(t, e)
	_, e = readVerifiedTerminalAttestation(roots, nil, h, 1, []byte("TEST ONLY witness"), terminalLocalRecords{})
	require.Error(t, e)
	rr := *roots
	rr.codec = &limited
	receiver := &qualR50TerminalAttestationItemSource{roots: roots}
	_, e = readVerifiedTerminalAttestation(&rr, receiver, h, 1, []byte("TEST ONLY witness"), terminalLocalRecords{})
	require.Error(t, e)
}

// TEST ONLY lawful current CEB successor and P11 recovery-state supplier.
// The actual replica, native LRC and attestation journal are used. No
// recovery operation or authority is granted by this test.
func TestQualR50SP261TerminalAttestationSuccessorNative(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		store, roots, effects, recovery, head := qualR50LocalTerminalFixture(t, profile, 1, "")
		c := roots.codec
		head.binding.Action = c.hasher.Compute("TEST ONLY exact retirement GAS")
		clock := qualHeaderTimeOwner(t)
		cs := qualClockSource(clock, store)
		ctx := qualGovernedContext(t, clock, 1, 105)
		owner, e := NewRollbackContainment(store)
		require.NoError(t, e)
		local, e := nativeTerminalAttestationMaterial(roots, effects, recovery, head, 1)
		require.NoError(t, e)
		oldKey, e := terminalAttestationItemKey(c, head.binding, 1)
		require.NoError(t, e)
		source := &qualR50TerminalAttestationOwner{head: head, expectedKey: oldKey, expectedBody: local.body}
		run := func() error {
			return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, stageOwnedTerminalAttestation(op, roots, effects, recovery, cs, ctx, source, head.binding.Token, []byte("TEST ONLY original attestation authority"))
			})
		}
		require.NoError(t, run())
		_, _, e = owner.Commit()
		require.NoError(t, e)
		// The successor's canonical recovery/authority and LRC facts are
		// labelled owner inputs. Its exact CEB replica is installed by the
		// existing product writer, retaining the immutable closure semantics.
		next := head
		next.binding.CEBEpoch++
		ceb := sp238NewCEB(t, string(head.binding.Token), next.binding.CEBEpoch, head.profile, func(b *cebBody) {
			b.supplyOrigin = head.origin
			b.supplyOriginShard = head.binding.OriginShard
			b.tokenType = uint32(head.family)
			b.terminalSemanticsHash = head.semanticsHash
			b.authorities[0].version++
		})
		ceb.install(t, sp238Gate(t, store), -1)
		next.binding.CEBHash = ceb.hash
		k, e := lifecycleSealKey(c, head.binding.Token)
		require.NoError(t, e)
		v, e := lifecycleSealRecord(c, head.binding.Token, next.binding.CEBEpoch, next.lifecycle)
		require.NoError(t, e)
		qualRecordPut(t, store, k, v)
		_, e = store.Commit()
		require.NoError(t, e)
		owner, e = NewRollbackContainment(store)
		require.NoError(t, e)
		require.Error(t, run(), "prior CEB no longer current")
		nextKey, e := terminalAttestationItemKey(c, next.binding, 1)
		require.NoError(t, e)
		require.NotEqual(t, oldKey, nextKey)
		source.head = next
		source.head.noRecoveryFence = false
		require.Error(t, run(), "recovery not completed")
		source.head = next
		recovery.receipt = c.hasher.Compute("TEST ONLY new current P11 evidence")
		fresh, e := nativeTerminalAttestationMaterial(roots, effects, recovery, next, 1)
		require.NoError(t, e)
		require.NotEqual(t, local.body, fresh.body)
		source.expectedKey, source.expectedBody = nextKey, fresh.body
		require.NoError(t, run())
		_, _, e = owner.Commit()
		require.NoError(t, e)
		store = qualSP224Reopen(t, store)
		c, e = newRegistrationRecords(store, c.marshaller, c.hasher, c.maxBytes)
		require.NoError(t, e)
		account, e := c.state.systemAccount()
		require.NoError(t, e)
		old, _, e := account.RetrieveValue(oldKey)
		require.NoError(t, e)
		require.Equal(t, local.body, old, "retained historical evidence")
		current, _, e := account.RetrieveValue(nextKey)
		require.NoError(t, e)
		require.Equal(t, fresh.body, current, "fresh successor evidence")
	}
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Exercise the real detached projection reader over a persisted dependency
// fixture, both before and after recreating its local AccountsDB. These are
// inert policy bytes; the fixture installs no current native authority,
// selected profile, holder enrollment, or native operation.
func TestQualF1OrdinaryHolderProjectionReopen(t *testing.T) {
	codec := sp238CEBCodec(t)
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(body *cebBody) {
		body.tokenType = uint32(core.Fungible)
		body.transferMode, body.capabilityMatrix, body.eligibilityPolicy = fields.transferMode, fields.capabilityMatrix, fields.eligibilityPolicy
	})
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)

	// Independent literal expectations for the holder-facing fields of the
	// approved representation, not the production selectedC01PolicyData helper.
	read := func(store *qualNativeStore) c01PolicyData {
		gate := sp238Gate(t, store)
		admission, e := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
			Accounts: store, Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096,
			Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher, Dependencies: gate, Setup: &SetupShard{},
		})
		require.NoError(t, e)
		current, dependency, e := gate.verifiedCurrentEpoch(ceb.body.token, ceb.body.epoch)
		require.NoError(t, e)
		binding := HolderAppliedPlaneBinding{Token: current.token, CEBEpoch: current.epoch, CEBHash: current.hash, DependencyHash: dependency}
		root, journal := qualSP224State(t, store)
		first, e := admission.boundC01PolicyData(binding, current)
		require.NoError(t, e)
		require.Equal(t, "gated-direct", first.transferMode)
		require.False(t, first.sourceMustRemainEligible)
		require.Equal(t, uint64(100), first.maxBeneficialUnits)
		require.Equal(t, uint64(20), first.percentageNumerator)
		require.Equal(t, uint64(100), first.percentageDenominator)
		require.Equal(t, uint64(60000), first.resaleDelayMilliseconds)
		require.Equal(t, "EVIDENCED_UNSOLD_ORIGIN_ONLY", first.originAttribution)
		require.Nil(t, admission.NativeHolderPolicy())

		// The projection is detached DATA. Editing a returned value must not
		// change a subsequent read or the persistent state.
		want := *first
		first.maxBeneficialUnits = 1
		first.newValue[0] = c01ValueSelection{}
		second, e := admission.boundC01PolicyData(binding, current)
		require.NoError(t, e)
		require.Equal(t, want, *second)
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		return *second
	}

	before := read(store)
	store = qualSP224Reopen(t, store)
	require.Equal(t, before, read(store))
}

// The generic pending/final storage component uses a test-only host and an
// opaque ordinary fixture record. Exercise its idempotent CAS and refusal of
// a competing document update after native trie recreation. No final import,
// certificate, holder writer, value movement, or canonical outcome is exercised.
func TestQualF1OrdinaryPendingRecordCASReopen(t *testing.T) {
	f := qualPendingFinalNew(t)
	f.c = pendingFinalCandidate{
		key: []byte("fixture/ordinary/document"), version: 0,
		body: []byte("ordinary record body"), origin: []byte("ordinary fixture origin"),
	}
	f.encoded = qualRecordFrame(f.c.key, binary.BigEndian.AppendUint64(nil, f.c.version), nil, f.c.body, f.c.origin)
	f.digest = blake2b.NewBlake2b().Compute(string(f.encoded))
	f.pendingKey = append([]byte(pendingFinalPrefix+"pending@"), qualRecordFrame(f.c.key)...)
	f.finalKey = append([]byte(pendingFinalPrefix+"final@"), qualRecordFrame(f.c.key)...)
	f.itemKey = append([]byte(pendingFinalPrefix+"item@"), qualRecordFrame(f.c.origin, f.c.key)...)
	f.h.expected = f.encoded

	require.NoError(t, f.r.stage(f.c))
	f.staged(t)
	require.Equal(t, 1, f.h.initializations)
	f.s = qualSP224Reopen(t, f.s)
	f.h.s = f.s
	f.reopen(t)
	f.staged(t)

	// An independently received update to the same ordinary document is a
	// conflict while its original pending record is retained. The test-only
	// host accepts the ordinary frame; the persisted CAS must refuse it.
	competing := f.c
	competing.body = []byte("another ordinary document body")
	frame := qualRecordFrame(competing.key, binary.BigEndian.AppendUint64(nil, competing.version), nil, competing.body, competing.origin)
	encoded, err := f.r.encode(competing)
	require.NoError(t, err)
	require.Equal(t, frame, encoded)
	f.h.expected = frame
	root, at := qualSP224State(t, f.s)
	root = bytes.Clone(root)
	require.ErrorIs(t, f.r.stage(competing), errPendingFinal)
	readback, readJournal := qualSP224State(t, f.s)
	require.Equal(t, root, readback)
	require.Equal(t, at, readJournal)
	f.staged(t)
	order, err := f.r.originItems(f.c.origin)
	require.NoError(t, err)
	require.Equal(t, [][]byte{f.digest}, order)
	require.Equal(t, 1, f.h.initializations)
	require.Zero(t, f.h.observations)

	// The original retry remains idempotent after that refusal.
	f.h.expected = f.encoded
	before, journal := qualSP224State(t, f.s)
	before = bytes.Clone(before)
	require.NoError(t, f.r.stage(f.c))
	f.staged(t)
	after, afterJournal := qualSP224State(t, f.s)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, 1, f.h.initializations)
	require.Zero(t, f.h.observations)
}

package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Every record, pin, release and role in these tests is synthetic. Native
// framing and store use establish mechanics only, without authentic custody.
type syntheticDRWAProvenanceFixture struct {
	expected drwaOriginalGenerationExpectation
	identity *drwa.DeploymentIdentity
	m        *marshal.GogoProtoMarshalizer
	h        hashing.Hasher
	fields   [][]byte
	db       *syntheticDRWAProvenanceDB
	unit     *drwaIdentityUnit
}

type syntheticDRWAProvenanceDB struct {
	values map[string][]byte
	faults map[string]error
}

func (db *syntheticDRWAProvenanceDB) readBounded(key string, _ int) ([]byte, error) {
	if err := db.faults[key]; err != nil {
		// Some failed readers can return bytes with errors. Those bytes must
		// never send a failing read through the positive branch.
		return db.values[key], err
	}
	if value, exists := db.values[key]; exists {
		return value, nil
	}
	return nil, os.ErrNotExist
}

func (db *syntheticDRWAProvenanceDB) openCapture() (drwaProvenanceCapture, error) { return db, nil }
func (*syntheticDRWAProvenanceDB) verifyBinding() error                           { return nil }
func (*syntheticDRWAProvenanceDB) close() error                                   { return nil }

func (*syntheticDRWAProvenanceDB) Get([]byte) ([]byte, error) {
	panic("provenance reader used unbounded Get")
}
func (*syntheticDRWAProvenanceDB) Put([]byte, []byte) error { panic("provenance reader wrote") }
func (*syntheticDRWAProvenanceDB) Close() error             { panic("provenance reader closed the store") }

func newSyntheticDRWAProvenance(t *testing.T, path string, role uint32) *syntheticDRWAProvenanceFixture {
	t.Helper()
	const chain, epoch, nonce, round = "SYNTHETIC-X06", 17, 31, 76
	m := &marshal.GogoProtoMarshalizer{}
	h := blake2b.NewBlake2b()
	meta, err := m.Marshal(&block.MetaBlock{ChainID: []byte(chain), Epoch: epoch, Nonce: nonce, Round: round,
		RootHash: h.Compute("synthetic meta root")})
	require.NoError(t, err)
	metaHash := h.Compute(string(meta))
	domain, err := common.ComputeDRWANetworkDomain([]byte(chain), metaHash, h)
	require.NoError(t, err)
	identityRaw, err := m.Marshal(&batch.Batch{Data: [][]byte{
		[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), []byte(chain), binary.BigEndian.AppendUint32(nil, epoch), meta, metaHash, domain,
	}})
	require.NoError(t, err)
	identityPin := sha256.Sum256(identityRaw)
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, identityPin[:], []byte(chain), epoch,
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, m, h)
	require.NoError(t, err)
	originalConfig := &config.DRWAStartupConfiguration{
		RecordDigest: sha256.Sum256([]byte("synthetic startup")), MainConfigDigest: sha256.Sum256([]byte("synthetic main")),
		RestartConfigDigest: sha256.Sum256([]byte("synthetic restart")),
		ReleaseBinary:       config.DRWAStartupReleaseBinary{Bytes: 19, Digest: sha256.Sum256([]byte("synthetic image"))},
	}
	commitment := startupCommitment(originalConfig, identityRaw, path)
	require.NotEmpty(t, commitment)
	const count = 2
	fields := [][]byte{
		[]byte("DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"), identityRaw, commitment, binary.BigEndian.AppendUint32(nil, count),
		binary.BigEndian.AppendUint32(nil, role), bytes.Clone(originalConfig.ReleaseBinary.Digest[:]),
		binary.BigEndian.AppendUint64(nil, uint64(originalConfig.ReleaseBinary.Bytes)),
	}
	for shard := uint32(0); shard < count; shard++ {
		header, marshalErr := m.Marshal(&block.Header{ShardID: shard, ChainID: []byte(chain), Epoch: epoch, Nonce: nonce, Round: round,
			RootHash: h.Compute(string(binary.BigEndian.AppendUint32([]byte("synthetic shard root"), shard)))})
		require.NoError(t, marshalErr)
		fields = append(fields, header)
	}
	fields = append(fields, meta)
	record, err := m.Marshal(&batch.Batch{Data: fields})
	require.NoError(t, err)
	db := &syntheticDRWAProvenanceDB{
		values: map[string][]byte{drwa.DeploymentIdentityRecord: identityRaw, drwaStartupCommitmentKey: commitment,
			drwaOriginalGenerationProvenanceKey: record},
		faults: make(map[string]error),
	}
	owner := &drwaIdentityLifecycle{}
	unit := &drwaIdentityUnit{owner: owner, identity: identity, db: db, provenance: db, admittedStartupCommitment: bytes.Clone(commitment)}
	owner.unit = unit
	return &syntheticDRWAProvenanceFixture{
		expected: drwaOriginalGenerationExpectation{recordSHA256: sha256.Sum256(record), originalConfig: originalConfig,
			originalDatabasePath: path, chainID: chain, shardID: role, shardCount: count, originalRole: role, originalRoleBound: true,
			genesisNonce: nonce, genesisRound: round},
		identity: identity, m: m, h: h, fields: fields, db: db, unit: unit,
	}
}

func TestDRWAOriginalGenerationProvenanceReadRefusals(t *testing.T) {
	const record = drwaOriginalGenerationProvenanceKey
	const identity = drwa.DeploymentIdentityRecord
	const commitment = drwaStartupCommitmentKey
	for _, tc := range []struct {
		name   string
		mutate func(*syntheticDRWAProvenanceFixture)
		want   error
		cause  error
	}{
		{"missing record", func(f *syntheticDRWAProvenanceFixture) { delete(f.db.values, record) }, errDRWAProvenanceMissing, nil},
		{"missing pin", func(f *syntheticDRWAProvenanceFixture) { f.expected.recordSHA256 = [32]byte{} }, errDRWAProvenanceMissing, nil},
		{"absent owner", func(f *syntheticDRWAProvenanceFixture) { f.unit.owner = nil }, errDRWAProvenanceMissing, nil},
		{"closed unit", func(f *syntheticDRWAProvenanceFixture) { f.unit.closed = true }, errDRWAProvenanceMissing, nil},
		{"failed owner", func(f *syntheticDRWAProvenanceFixture) { f.unit.owner.failure = io.ErrClosedPipe }, errDRWAProvenanceMissing, io.ErrClosedPipe},
		{"missing identity companion", func(f *syntheticDRWAProvenanceFixture) { delete(f.db.values, identity) }, errDRWAProvenanceTorn, nil},
		{"missing commitment companion", func(f *syntheticDRWAProvenanceFixture) { delete(f.db.values, commitment) }, errDRWAProvenanceTorn, nil},
		{"short identity companion", func(f *syntheticDRWAProvenanceFixture) { f.db.values[identity] = f.db.values[identity][:7] }, errDRWAProvenanceTorn, nil},
		{"short commitment companion", func(f *syntheticDRWAProvenanceFixture) { f.db.values[commitment] = f.db.values[commitment][:7] }, errDRWAProvenanceTorn, nil},
		{"empty record", func(f *syntheticDRWAProvenanceFixture) { f.db.values[record] = nil }, errDRWAProvenanceTorn, nil},
		{"truncated record", func(f *syntheticDRWAProvenanceFixture) {
			f.db.values[record] = f.db.values[record][:len(f.db.values[record])-1]
		}, errDRWAProvenanceTorn, nil},
		{"oversize record", func(f *syntheticDRWAProvenanceFixture) {
			f.db.values[record] = make([]byte, drwaOriginalGenerationMaxBytes()+1)
		}, errDRWAProvenanceOversize, nil},
		{"at record size limit still checked", func(f *syntheticDRWAProvenanceFixture) {
			f.db.values[record] = make([]byte, drwaOriginalGenerationMaxBytes())
		}, errDRWAProvenanceTorn, nil},
		{"oversize commitment", func(f *syntheticDRWAProvenanceFixture) { f.db.values[commitment] = append(f.db.values[commitment], 0) }, errDRWAProvenanceOversize, nil},
		{"identity read fault", func(f *syntheticDRWAProvenanceFixture) { f.db.faults[identity] = io.ErrUnexpectedEOF }, errDRWAProvenanceReadFailed, io.ErrUnexpectedEOF},
		{"commitment read fault", func(f *syntheticDRWAProvenanceFixture) { f.db.faults[commitment] = io.ErrUnexpectedEOF }, errDRWAProvenanceReadFailed, io.ErrUnexpectedEOF},
		{"record read fault", func(f *syntheticDRWAProvenanceFixture) { f.db.faults[record] = io.ErrUnexpectedEOF }, errDRWAProvenanceReadFailed, io.ErrUnexpectedEOF},
		{"identity mismatch", func(f *syntheticDRWAProvenanceFixture) { f.db.values[identity] = []byte("foreign synthetic identity") }, errDRWAProvenanceMismatch, nil},
		{"commitment mismatch", func(f *syntheticDRWAProvenanceFixture) {
			f.db.values[commitment] = bytes.Repeat([]byte{1}, len(f.db.values[commitment]))
		}, errDRWAProvenanceMismatch, nil},
		{"live unit commitment mismatch", func(f *syntheticDRWAProvenanceFixture) { f.unit.admittedStartupCommitment[0] ^= 1 }, errDRWAProvenanceMismatch, nil},
		{"pin mismatch", func(f *syntheticDRWAProvenanceFixture) { f.expected.recordSHA256[0] ^= 1 }, errDRWAProvenanceMismatch, nil},
		{"original path mismatch", func(f *syntheticDRWAProvenanceFixture) { f.expected.originalDatabasePath += "-foreign" }, errDRWAProvenanceMismatch, nil},
		{"invalid original path", func(f *syntheticDRWAProvenanceFixture) { f.expected.originalDatabasePath = "relative" }, errDRWAProvenanceMismatch, nil},
		{"invalid topology", func(f *syntheticDRWAProvenanceFixture) { f.expected.shardCount = core.MetachainShardId }, errDRWAProvenanceMismatch, nil},
		{"invalid role", func(f *syntheticDRWAProvenanceFixture) { f.expected.shardID = f.expected.shardCount }, errDRWAProvenanceMismatch, nil},
		{"missing original role binding", func(f *syntheticDRWAProvenanceFixture) { f.expected.originalRoleBound = false }, errDRWAProvenanceMismatch, nil},
		{"wrong original role", func(f *syntheticDRWAProvenanceFixture) { f.expected.originalRole = 0 }, errDRWAProvenanceMismatch, nil},
		{"missing original configuration", func(f *syntheticDRWAProvenanceFixture) { f.expected.originalConfig = nil }, errDRWAProvenanceMismatch, nil},
		{"missing original image", func(f *syntheticDRWAProvenanceFixture) {
			f.expected.originalConfig.ReleaseBinary = config.DRWAStartupReleaseBinary{}
		}, errDRWAProvenanceMismatch, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "identity"), 1)
			tc.mutate(f)
			observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, tc.want)
			if tc.name == "missing identity companion" || tc.name == "missing commitment companion" || tc.name == "missing record" {
				require.ErrorIs(t, err, os.ErrNotExist, "local provenance read must retain the missing record cause")
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause)
			}
			require.Same(t, f.db, f.unit.db)
			if f.unit.owner != nil {
				require.Same(t, f.unit, f.unit.owner.unit)
			}
		})
	}
}

func TestDRWAOriginalGenerationProvenanceShuffleRoles(t *testing.T) {
	for _, tc := range []struct {
		name, expectedRoot string
		original, current  uint32
	}{
		{"metachain to shard", "synthetic shard root", core.MetachainShardId, 0},
		{"shard to shard", "synthetic shard root", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "identity"), tc.original)
			f.expected.shardID = tc.current
			observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			require.NoError(t, err)
			require.Equal(t, f.h.Compute(string(binary.BigEndian.AppendUint32([]byte(tc.expectedRoot), tc.current))), observation.root)
			// The current shard selects the deterministic recorded header; it does
			// not replace the separately bound original executing role.
			f.expected.originalRole = tc.current
			_, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			require.ErrorIs(t, err, errDRWAProvenanceMismatch)
			f.expected.originalRole = tc.original
			f.db.values[drwaOriginalGenerationProvenanceKey][0] ^= 1
			_, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		})
	}
}

func requireDRWAProvenanceRefusal(t *testing.T, observation *drwaOriginalGenesisObservation, err, want error) {
	t.Helper()
	require.Nil(t, observation)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	for _, class := range []error{errDRWAProvenanceMissing, errDRWAProvenanceTorn, errDRWAProvenanceMismatch,
		errDRWAProvenanceOversize, errDRWAProvenanceReadFailed} {
		require.Equal(t, class == want, errors.Is(err, class), "class %v for %v", class, err)
	}
}

func TestDRWAOriginalGenerationProvenanceFramingRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"foreign wire tag", func(raw []byte) []byte { raw[0] = 0x12; return raw }},
		{"nonminimal length", func(raw []byte) []byte { return append([]byte{raw[0], raw[1] | 0x80, 0}, raw[2:]...) }},
		{"unterminated length", func([]byte) []byte { return []byte{0x0a, 0x80, 0x80} }},
		{"overflowing length", func([]byte) []byte { return append([]byte{0x0a}, bytes.Repeat([]byte{0xff}, 11)...) }},
		{"empty field", func(raw []byte) []byte { return append([]byte{0x0a, 0}, raw...) }},
		{"trailing field", func(raw []byte) []byte { return append(raw, 0x0a, 1, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "identity"), 1)
			key := drwaOriginalGenerationProvenanceKey
			f.db.values[key] = tc.mutate(f.db.values[key])
			f.expected.recordSHA256 = sha256.Sum256(f.db.values[key])
			observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
		})
	}
}

func TestDRWAOriginalGenerationProvenanceRecordRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		field  int
		mutate func([]byte) []byte
		want   error
	}{
		{"wrong record version", 0, func([]byte) []byte { return []byte("foreign format") }, errDRWAProvenanceMismatch},
		{"wrong record identity", 1, func(in []byte) []byte { in[0] ^= 1; return in }, errDRWAProvenanceMismatch},
		{"wrong record config", 2, func(in []byte) []byte { in[0] ^= 1; return in }, errDRWAProvenanceMismatch},
		{"wrong topology", 3, func([]byte) []byte { return binary.BigEndian.AppendUint32(nil, 3) }, errDRWAProvenanceMismatch},
		{"wrong executing role", 4, func([]byte) []byte { return binary.BigEndian.AppendUint32(nil, 0) }, errDRWAProvenanceMismatch},
		{"short role field", 4, func(in []byte) []byte { return in[:1] }, errDRWAProvenanceTorn},
		{"wrong release image", 5, func(in []byte) []byte { in[0] ^= 1; return in }, errDRWAProvenanceMismatch},
		{"wrong release size", 6, func([]byte) []byte { return binary.BigEndian.AppendUint64(nil, 1) }, errDRWAProvenanceMismatch},
		{"torn genesis header", 8, func([]byte) []byte { return []byte{0x0a} }, errDRWAProvenanceTorn},
		{"noncanonical genesis header", 8, func(in []byte) []byte { return append(in, 0x08, 31) }, errDRWAProvenanceTorn},
		{"wrong shard slot", 8, func([]byte) []byte { return nil }, errDRWAProvenanceMismatch},
		{"wrong metachain genesis", 9, func(in []byte) []byte {
			in[bytes.Index(in, blake2b.NewBlake2b().Compute("synthetic meta root"))] ^= 1
			return in
		}, errDRWAProvenanceMismatch},
		{"different genesis nonce", 8, func(in []byte) []byte { return bytes.Replace(in, []byte{0x08, 31}, []byte{0x08, 32}, 1) }, errDRWAProvenanceMismatch},
		{"different chain", 7, func(in []byte) []byte { return bytes.Replace(in, []byte("SYNTHETIC-X06"), []byte("SYNTHETIC-X99"), 1) }, errDRWAProvenanceMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "identity"), 1)
			updated := tc.mutate(bytes.Clone(f.fields[tc.field]))
			if updated == nil {
				updated = f.fields[7]
			}
			require.NotEqual(t, f.fields[tc.field], updated)
			f.fields[tc.field] = updated
			raw, err := f.m.Marshal(&batch.Batch{Data: f.fields})
			require.NoError(t, err)
			f.db.values[drwaOriginalGenerationProvenanceKey] = raw
			// Re-pin adversarial fixtures to exercise semantic checks past the
			// byte comparison. This is not a production pin issuance route.
			f.expected.recordSHA256 = sha256.Sum256(raw)
			observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, tc.want)
		})
	}
}

func TestDRWAOriginalGenerationProvenanceSyntheticNativeReopen(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native original-generation captures run on Linux")
	}
	for _, tc := range []struct {
		name string
		role uint32
		slot int
		root []byte
	}{
		{"synthetic shard 1", 1, 8, blake2b.NewBlake2b().Compute("synthetic shard root\x00\x00\x00\x01")},
		{"synthetic metachain", core.MetachainShardId, 9, blake2b.NewBlake2b().Compute("synthetic meta root")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, tc.role)
			params := qualA77IdentityParameters()
			commitment := f.db.values[drwaStartupCommitmentKey]
			fresh := qualA77IdentityFresh(f.identity)
			fresh.startupCommitment = commitment
			seed := &drwaIdentityLifecycle{}
			initial, err := seed.open(path, params, f.identity, fresh)
			require.NoError(t, err)
			key := []byte(drwaOriginalGenerationProvenanceKey)
			pinnedBytes := f.db.values[string(key)]
			require.NoError(t, initial.db.Put(key, pinnedBytes))
			require.NoError(t, initial.Close())

			owner := &drwaIdentityLifecycle{}
			reopened, err := owner.open(path, params, f.identity, drwaIdentityMode{startEpoch: 18, genesisEpoch: 17, startupCommitment: commitment})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reopened.Close()) })
			observation, err := reopened.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceMissing)
			writeSyntheticDRWAProvenanceFile(t, f, path)
			observation, err = reopened.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			require.NoError(t, err)
			require.Equal(t, f.fields[tc.slot], observation.raw)
			require.Equal(t, f.h.Compute(string(f.fields[tc.slot])), observation.hash)
			require.Equal(t, tc.root, observation.root)
			observation.raw[0] ^= 1
			observation.hash[0] ^= 1
			observation.root[0] ^= 1
			stored, err := reopened.db.Get(key)
			require.NoError(t, err)
			require.Equal(t, pinnedBytes, stored)

			var reads sync.WaitGroup
			for range 8 {
				reads.Go(func() {
					value, readErr := reopened.readOriginalGenerationProvenance(f.expected, f.m, f.h)
					if readErr != nil && !errors.Is(readErr, errDRWAProvenanceMissing) {
						t.Errorf("read during close: %v", readErr)
					}
					if readErr == nil && (value == nil || !bytes.Equal(value.root, tc.root)) {
						t.Error("read during close returned a different genesis root")
					}
				})
			}
			closeErr := reopened.Close()
			reads.Wait()
			require.NoError(t, closeErr)
			observation, err = reopened.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceMissing)
		})
	}
}

func openSyntheticDRWAProvenanceUnit(t *testing.T, path string, fixture *syntheticDRWAProvenanceFixture) *drwaIdentityUnit {
	t.Helper()
	mode := qualA77IdentityFresh(fixture.identity)
	mode.startupCommitment = fixture.db.values[drwaStartupCommitmentKey]
	owner := &drwaIdentityLifecycle{}
	unit, err := owner.open(path, qualA77IdentityParameters(), fixture.identity, mode)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unit.Close()) })
	return unit
}

func writeSyntheticDRWAProvenanceFile(t *testing.T, fixture *syntheticDRWAProvenanceFixture, path string) string {
	t.Helper()
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	capture := filepath.Join(identityPath, drwaOriginalGenerationProvenanceKey)
	require.NoError(t, os.MkdirAll(identityPath, 0700))
	require.NoError(t, os.WriteFile(capture, fixture.db.values[drwaOriginalGenerationProvenanceKey], 0600))
	return capture
}

func TestDRWAOriginalGenerationProvenanceStoredOversizeAllocation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native original-generation captures run on Linux")
	}
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	f.unit = openSyntheticDRWAProvenanceUnit(t, path, f)
	large := writeSyntheticDRWAProvenanceFile(t, f, path)
	const storedSize = 32 << 20
	// Create a real oversized stored value without making a test buffer.
	require.NoError(t, os.Truncate(large, storedSize))
	info, err := os.Stat(large)
	require.NoError(t, err)
	require.EqualValues(t, storedSize, info.Size())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("stored bytes=%d, verifier heap bytes allocated=%d", storedSize, allocated)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceOversize)
	require.Less(t, allocated, uint64(64<<10))
}

func TestDRWAOriginalGenerationProvenanceFileKinds(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native original-generation captures run on Linux")
	}
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	f.unit = openSyntheticDRWAProvenanceUnit(t, path, f)
	capture := writeSyntheticDRWAProvenanceFile(t, f, path)
	target := capture + ".outside"
	require.NoError(t, os.Rename(capture, target))
	require.NoError(t, os.Symlink(target, capture))
	observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
	require.NoError(t, os.Remove(capture))
	require.NoError(t, os.WriteFile(capture, nil, 0600))
	observation, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
	require.NoError(t, os.Remove(capture))
	require.NoError(t, os.Mkdir(capture, 0700))
	observation, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
}

type syntheticDRWAProvenanceFileInfo struct {
	os.FileInfo
	size int64
}

func (i syntheticDRWAProvenanceFileInfo) Size() int64 { return i.size }

type syntheticDRWAProvenanceFile struct {
	stat func() (os.FileInfo, error)
	read func([]byte, int64) (int, error)
}

func (f syntheticDRWAProvenanceFile) Stat() (os.FileInfo, error) { return f.stat() }
func (f syntheticDRWAProvenanceFile) ReadAt(p []byte, offset int64) (int, error) {
	return f.read(p, offset)
}

func TestDRWAOriginalGenerationProvenanceDescriptorReadRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic")
	require.NoError(t, os.WriteFile(path, []byte("synthetic"), 0600))
	entry, err := os.Stat(path)
	require.NoError(t, err)
	foreign := path + "-foreign"
	require.NoError(t, os.WriteFile(foreign, []byte("synthetic"), 0600))
	foreignInfo, err := os.Stat(foreign)
	require.NoError(t, err)
	const capBytes = 16
	for _, tc := range []struct {
		name     string
		initial  os.FileInfo
		firstErr error
		readErr  error
		last     os.FileInfo
		lastErr  error
		want     error
		read     bool
	}{
		{name: "descriptor stat fault", firstErr: io.ErrClosedPipe, want: io.ErrClosedPipe},
		{name: "different descriptor", initial: foreignInfo, want: errDRWAProvenanceTorn},
		{name: "descriptor truncated during read", initial: entry, readErr: io.EOF, want: errDRWAProvenanceTorn, read: true},
		{name: "descriptor I/O fault", initial: entry, readErr: io.ErrClosedPipe, want: io.ErrClosedPipe, read: true},
		{name: "descriptor final stat fault", initial: entry, lastErr: io.ErrClosedPipe, want: io.ErrClosedPipe, read: true},
		{name: "descriptor grew past cap", initial: entry, last: syntheticDRWAProvenanceFileInfo{entry, capBytes + 1}, want: errDRWAProvenanceOversize, read: true},
		{name: "descriptor resized within cap", initial: entry, last: syntheticDRWAProvenanceFileInfo{entry, 10}, want: errDRWAProvenanceTorn, read: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats, read := 0, false
			file := syntheticDRWAProvenanceFile{
				stat: func() (os.FileInfo, error) {
					stats++
					if stats == 1 {
						return tc.initial, tc.firstErr
					}
					return tc.last, tc.lastErr
				},
				read: func(dst []byte, offset int64) (int, error) {
					read = true
					require.Len(t, dst, int(entry.Size()))
					require.Zero(t, offset)
					return copy(dst, "synthetic"), tc.readErr
				},
			}
			value, readErr := readDRWAProvenanceFile(file, entry, capBytes)
			require.Nil(t, value)
			require.ErrorIs(t, readErr, tc.want)
			if tc.name == "descriptor truncated during read" {
				require.ErrorIs(t, readErr, io.EOF, "a torn descriptor must retain the read cause")
			}
			require.Equal(t, tc.read, read)
		})
	}
}

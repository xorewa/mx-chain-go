package drwa

import (
	"bytes"
	"encoding/binary"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// SP2-26 test support. The CEB bodies, their dependency lists, the commitment
// and the decoder below are SYNTHETIC: no CEB format is adopted (decision
// entry 17, point 26-02). The gate, its reads and its replica writer are the
// product's.

// sp226Body is a synthetic CEB body of one epoch: a tag, the epoch and the
// list of the references it depends on.
func sp226Body(epoch uint64, references ...LocalDependencyReference) []byte {
	if len(references) == 0 {
		references = sp226References()
	}
	encoded := make([][]byte, len(references))
	for i, r := range references {
		encoded[i] = qualRecordFrame(r.Kind, r.ID, r.Version, r.Hash)
	}
	return qualRecordFrame([]byte("synthetic CEB body"), binary.BigEndian.AppendUint64(nil, epoch), qualRecordFrame(encoded...))
}

func sp226Material(kind string) []byte { return []byte("synthetic dependency material " + kind) }

// sp226References are the two dependencies of the synthetic bodies.
func sp226References() []LocalDependencyReference {
	var out []LocalDependencyReference
	for _, kind := range []string{"authority", "gas-schedule"} {
		out = append(out, LocalDependencyReference{[]byte(kind), []byte("fixture"), []byte{1}, blake2b.NewBlake2b().Compute(string(sp226Material(kind)))})
	}
	return out
}

// sp226Commitment is the dependency hash written here from its definition
// (owner decision entry 52, point 26-A), not taken from the product: the hash
// of the frame of the tag and of every reference's frame (kind, identifier,
// version, hash), the references in ascending order of the frame (kind,
// identifier, version).
func sp226Commitment(references []LocalDependencyReference) []byte {
	sorted := append([]LocalDependencyReference(nil), references...)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(qualRecordFrame(sorted[i].Kind, sorted[i].ID, sorted[i].Version), qualRecordFrame(sorted[j].Kind, sorted[j].ID, sorted[j].Version)) < 0
	})
	fields := [][]byte{[]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1")}
	for _, r := range sorted {
		fields = append(fields, qualRecordFrame(r.Kind, r.ID, r.Version, r.Hash))
	}
	return blake2b.NewBlake2b().Compute(string(qualRecordFrame(fields...)))
}

// sp226Decoder is the synthetic CEB decoder. It reads the references out of a
// synthetic body, or takes them from known for a body of another fixture.
type sp226Decoder struct {
	known                     map[string][]LocalDependencyReference
	currentErr, dependencyErr error
	dependenciesErr           error
	currents, verified        int
	subset                    bool
}

func (d *sp226Decoder) IsInterfaceNil() bool { return d == nil }
func (d *sp226Decoder) VerifyCurrent(_, _, _ []byte) error {
	d.currents++
	return d.currentErr
}
func (d *sp226Decoder) Dependencies(body []byte) ([]LocalDependencyReference, error) {
	if d.dependenciesErr != nil {
		return nil, d.dependenciesErr
	}
	if references, known := d.known[string(body)]; known {
		return references, nil
	}
	fields := sp226Split(body)
	if len(fields) != 3 || string(fields[0]) != "synthetic CEB body" {
		// The genesis CEB of the activation fixture (qualLifecycleNew).
		references := sp226LifecycleReferences()
		if d.subset {
			references = references[:1]
		}
		return references, nil
	}
	var out []LocalDependencyReference
	for _, encoded := range sp226Split(fields[2]) {
		r := sp226Split(encoded)
		if len(r) != 4 {
			return nil, errCurrentLocalDependency
		}
		out = append(out, LocalDependencyReference{r[0], r[1], r[2], r[3]})
	}
	if d.subset {
		out = out[:1]
	}
	return out, nil
}
func (d *sp226Decoder) VerifyDependency(LocalDependencyReference, []byte) error {
	d.verified++
	return d.dependencyErr
}

// sp226Gate is a node's gate with the synthetic decoder installed.
func sp226Gate(t *testing.T, accounts state.AccountsAdapter) (*LocalDependencyGate, *sp226Decoder) {
	t.Helper()
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	decoder := &sp226Decoder{known: map[string][]LocalDependencyReference{}}
	require.NoError(t, gate.SetDecoder(decoder))
	return gate, decoder
}

// sp226Put writes, as test prestate and not through the product writer, the
// replicas of one CEB on a store: every dependency's material, the body, and
// the current pointer.
func sp226Put(t *testing.T, store *qualNativeStore, token string, epoch uint64, body []byte, materials map[string][]byte, references []LocalDependencyReference) {
	t.Helper()
	for _, r := range references {
		qualRecordPut(t, store, append([]byte(currentLocalDependencyPrefix), qualRecordFrame(r.Kind, r.ID, r.Version)...), materials[string(r.Kind)])
	}
	e := binary.BigEndian.AppendUint64(nil, epoch)
	qualRecordPut(t, store, append([]byte(currentLocalBodyPrefix), qualRecordFrame([]byte(token), e)...), body)
	qualRecordPut(t, store, append([]byte(currentLocalPointerPrefix), qualRecordFrame([]byte(token))...),
		qualRecordFrame(e, blake2b.NewBlake2b().Compute(string(body))))
}

// sp226LifecycleReferences are the five dependencies qualLifecycleNew gives
// the activation fixture's genesis CEB, with their materials.
func sp226LifecycleReferences() []LocalDependencyReference {
	var out []LocalDependencyReference
	for kind, material := range sp226LifecycleMaterials() {
		out = append(out, LocalDependencyReference{[]byte(kind), []byte("fixture"), []byte{1}, blake2b.NewBlake2b().Compute(string(material))})
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Kind, out[j].Kind) < 0 })
	return out
}

func sp226LifecycleMaterials() map[string][]byte {
	out := make(map[string][]byte)
	for _, kind := range []string{"authority", "public-schema", "gas-schedule", "profile-parser", "token-admin"} {
		out[kind] = []byte("synthetic current lifecycle dependency " + kind)
	}
	return out
}

func sp226Materials() map[string][]byte {
	return map[string][]byte{"authority": sp226Material("authority"), "gas-schedule": sp226Material("gas-schedule")}
}

func sp226Hash(value []byte) []byte { return blake2b.NewBlake2b().Compute(string(value)) }

// sp226Split unframes without failing the test: bytes that are no frame give
// no fields.
func sp226Split(raw []byte) [][]byte {
	value := &batch.Batch{}
	if len(raw) == 0 || (&marshal.GogoProtoMarshalizer{}).Unmarshal(value, raw) != nil {
		return nil
	}
	return value.Data
}

// sp226DecoderOf returns the synthetic decoder installed in a gate.
func sp226DecoderOf(gate *LocalDependencyGate) *sp226Decoder {
	return gate.current.host.(*localDependencyDecoderHost).decoder.(*sp226Decoder)
}

func sp226MaterialKey(r LocalDependencyReference) []byte {
	return append([]byte(currentLocalDependencyPrefix), qualRecordFrame(r.Kind, r.ID, r.Version)...)
}

func sp226BodyKey(token string, epoch uint64) []byte {
	return append([]byte(currentLocalBodyPrefix), qualRecordFrame([]byte(token), binary.BigEndian.AppendUint64(nil, epoch))...)
}

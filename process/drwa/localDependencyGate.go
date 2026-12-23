package drwa

import (
	"bytes"
	"encoding/binary"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// LocalDependencyReference names one dependency of a CEB: its kind, its
// identifier, its version and the hash of its exact material.
type LocalDependencyReference struct {
	Kind, ID, Version, Hash []byte
}

// LocalDependencyCommitmentTag is the domain tag of the dependency hash.
// EXPERIMENTAL, as the framing of this row is, until Part B fixes the formats.
const LocalDependencyCommitmentTag = "DRWA/DEPENDENCY_COMMITMENT/experimental1"

// LocalDependencyCommitment is the one definition of the dependency hash of a
// CEB (the dependency_hash of DRWAStateAck, Part A L5419-5430; owner decision
// entry 52, point 26-A): the hash of the framed list
//
//	tag, entry 1, ..., entry n
//
// where each entry is the frame (kind, identifier, version, hash) of one
// reference and the entries are in ascending order of the frame (kind,
// identifier, version). A frame is the native Batch encoding of its fields.
// The order the references are given in does not matter. No reference, a
// reference with an empty kind, identifier or version or a hash of another
// width, and two references of one kind, identifier and version have no hash.
// Every producer of a phase binding and every node that checks one uses this
// function; no decoder computes its own.
//
// Kind, identifier and version are opaque bytes here: the same dependency
// written in two ways has two hashes. The references therefore come from one
// place only (see LocalDependencyDecoder): the one admitted decoder of the
// CEB's format, used by every producer and by every checking node.
func LocalDependencyCommitment(hasher hashing.Hasher, references []LocalDependencyReference) ([]byte, error) {
	if check.IfNil(hasher) || len(references) == 0 {
		return nil, errCurrentLocalDependency
	}
	// The native Batch encoding of byte fields; one error for all frames.
	var failure error
	frame := func(fields ...[]byte) []byte {
		encoded, err := batch.New(fields...).Marshal()
		if err != nil {
			failure = err
		}
		return encoded
	}
	type entry struct{ key, frame []byte }
	entries := make([]entry, len(references))
	for i, r := range references {
		if len(r.Kind) == 0 || len(r.ID) == 0 || len(r.Version) == 0 || len(r.Hash) != hasher.Size() {
			return nil, errCurrentLocalDependency
		}
		entries[i] = entry{frame(r.Kind, r.ID, r.Version), frame(r.Kind, r.ID, r.Version, r.Hash)}
	}
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].key, entries[j].key) < 0 })
	fields := make([][]byte, 0, len(entries)+1)
	fields = append(fields, []byte(LocalDependencyCommitmentTag))
	for i, e := range entries {
		if i > 0 && bytes.Equal(entries[i-1].key, e.key) {
			return nil, errCurrentLocalDependency
		}
		fields = append(fields, e.frame)
	}
	body := frame(fields...)
	if failure != nil {
		return nil, failure
	}
	return hasher.Compute(string(body)), nil
}

// LocalDependencyDecoder is the admitted interpretation of a complete CEB
// body, supplied by the row that produces CEBs. There is no default: without
// one the gate refuses every request.
//
// Dependencies enumerates ALL material the CEB needs for local execution
// (authority, profile, schema, gas; Part A L5441, INV-15), never a subset.
// VerifyCurrent and VerifyDependency state that the local bytes are the
// canonically applied ones, not merely present. The dependency hash is not
// the decoder's: it is LocalDependencyCommitment over those references.
//
// RULE: one decoder per CEB format, used by every producer of a dependency
// hash and by every node that checks one. It alone fixes how a dependency's
// kind, identifier and version are written. A producer that computes the hash
// from references obtained in any other way, and a node with another decoder,
// would not agree; a gate therefore takes exactly one decoder, once
// (SetDecoder), and a second one is refused.
type LocalDependencyDecoder interface {
	VerifyCurrent(token, pointer, body []byte) error
	Dependencies(body []byte) ([]LocalDependencyReference, error)
	VerifyDependency(reference LocalDependencyReference, material []byte) error
	IsInterfaceNil() bool
}

// ArgsLocalDependencyGate holds the native dependencies of one node's gate.
type ArgsLocalDependencyGate struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
}

// LocalDependencyGate is the local, hash-bound availability check of P11
// (Part A L6317-6322, INV-15) on one node, shard or metachain. A consumer
// that acknowledges or uses a token's current CEB asks it first: the CEB of
// the exact epoch and hash must be the node's current one, its body and every
// dependency the body names must be in the node's own state with their exact
// hashes, and their commitment must equal the dependency hash the consumer's
// authenticated context carries. Anything missing, older, newer or different
// refuses. The gate reads the node's own state and nothing else: no other
// shard, no history, no clock. It writes nothing when it checks.
//
// The gate is also the one writer of the local replicas it reads (install*
// below), for the native owner that delivers them inside its own journal.
type LocalDependencyGate struct {
	codec    *registrationRecords
	current  *currentLocalDependencies
	registry *ShardRegistry
}

// NewLocalDependencyGate creates the gate without a decoder. It reads no state.
func NewLocalDependencyGate(args ArgsLocalDependencyGate) (*LocalDependencyGate, error) {
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	return &LocalDependencyGate{codec: codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (g *LocalDependencyGate) IsInterfaceNil() bool { return g == nil }

// BindRegistryHistory gives the installed shard lifecycle routes the same
// history prerequisite as registry settlement. Only the local registry for
// these accounts can be bound, before the native built-ins are published.
func (g *LocalDependencyGate) BindRegistryHistory(registry *ShardRegistry) error {
	if g == nil || registry == nil || g.registry != nil || g.codec.state.accounts != registry.accounts {
		return ErrInvalidRegistryDelta
	}
	g.registry = registry
	return nil
}

func (g *LocalDependencyGate) requireRegistryHistory() error {
	if g.registry == nil {
		return nil
	}
	return g.registry.requireRegistryHistory()
}

type localDependencyDecoderHost struct {
	decoder LocalDependencyDecoder
	hasher  hashing.Hasher
}

func (h *localDependencyDecoderHost) IsInterfaceNil() bool { return h == nil }

func (h *localDependencyDecoderHost) VerifyCurrent(token, pointer, body []byte) error {
	return h.decoder.VerifyCurrent(token, pointer, body)
}

func (h *localDependencyDecoderHost) Dependencies(body []byte) ([]currentLocalReference, error) {
	references, err := h.decoder.Dependencies(body)
	if err != nil {
		return nil, err
	}
	out := make([]currentLocalReference, len(references))
	for i, r := range references {
		out[i] = currentLocalReference{r.Kind, r.ID, r.Version, r.Hash}
	}
	return out, nil
}

func (h *localDependencyDecoderHost) VerifyDependency(r currentLocalReference, material []byte) error {
	return h.decoder.VerifyDependency(LocalDependencyReference{r.kind, r.id, r.version, r.hash}, material)
}

// DependencyCommitment is the one definition, whatever the body's format.
func (h *localDependencyDecoderHost) DependencyCommitment(_ []byte, references []currentLocalReference) ([]byte, error) {
	out := make([]LocalDependencyReference, len(references))
	for i, r := range references {
		out[i] = LocalDependencyReference{r.kind, r.id, r.version, r.hash}
	}
	return LocalDependencyCommitment(h.hasher, out)
}

// SetDecoder installs the admitted CEB decoder, once. A second decoder, the
// same or another, is refused: no two interpretations exist beside each other
// on one node.
func (g *LocalDependencyGate) SetDecoder(decoder LocalDependencyDecoder) error {
	if check.IfNil(decoder) || g.current != nil {
		return errCurrentLocalDependency
	}
	// At most one reference per two bytes of a record: the reader's own bound.
	current, err := newCurrentLocalDependencies(g.codec.state.accounts, g.codec.marshaller, g.codec.hasher,
		g.codec.maxBytes, g.codec.maxBytes/2, &localDependencyDecoderHost{decoder, g.codec.hasher})
	if err != nil {
		return err
	}
	g.current = current
	return nil
}

// VerifyCurrent is the check. It must run inside the journal of the native
// call that depends on it, before that call's first write.
func (g *LocalDependencyGate) VerifyCurrent(token []byte, epoch uint64, cebHash, dependencyHash []byte) error {
	if g.current == nil {
		return errCurrentLocalDependency
	}
	view, err := g.current.resolve(token, epoch, cebHash)
	if err != nil {
		return err
	}
	return g.current.verifyDependencyCommitment(view, dependencyHash)
}

// VerifyCurrentEpoch is the check for a consumer whose authenticated context
// names the token's CEB epoch and no hash (a protected admin leg, Part A
// L3238-3239 predicate 5): the node's current CEB must be of exactly that
// epoch, with its body and its complete dependency set in the node's own
// state under their exact hashes. It returns the CEB hash and the dependency
// hash the node holds, for the consumer's own binding rule. Whether that CEB
// allows the consumer's effect is not decided here.
func (g *LocalDependencyGate) VerifyCurrentEpoch(token []byte, epoch uint64) (cebHash, dependencyHash []byte, err error) {
	view, commitment, err := g.verifiedCurrentEpoch(token, epoch)
	if err != nil {
		return nil, nil, err
	}
	return bytes.Clone(view.hash), commitment, nil
}

// CurrentC01DigestFields returns only the D1/D2 commitments carried by the
// exact current native CEB. It uses the gate's installed decoder and complete
// dependency check in the same read. These fields are data for the first-
// supply origin; they do not establish consent, terminal interpretation,
// all-shard effectivity or permission to supply. The owning caller must
// verify those independent sources before its first write.
func (g *LocalDependencyGate) CurrentC01DigestFields(token []byte, epoch uint64, expectedCEBHash []byte) (d1, d2 []byte, err error) {
	if g == nil || g.codec == nil || check.IfNil(g.codec.hasher) || len(expectedCEBHash) != g.codec.hasher.Size() {
		return nil, nil, errCurrentLocalDependency
	}
	view, _, err := g.verifiedCurrentEpoch(token, epoch)
	if err != nil || !bytes.Equal(view.hash, expectedCEBHash) {
		return nil, nil, keepNodeLocalFault(err, errCurrentLocalDependency)
	}
	body, err := decodeCEB(g.codec, view.body)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch {
		return nil, nil, keepNodeLocalFault(err, errCurrentLocalDependency)
	}
	return bytes.Clone(body.expectedTokenAdminStateHash), bytes.Clone(body.terminalSemanticsHash), nil
}

// verifiedCurrentEpoch retains the already verified view for an owner that must
// bind its local record to the exact current CEB in this same read. It does not
// make this view independent authority or a reusable proof.
func (g *LocalDependencyGate) verifiedCurrentEpoch(token []byte, epoch uint64) (*currentLocalView, []byte, error) {
	if g.current == nil || !vmcommon.ValidateToken(token) || len(token) > g.codec.maxBytes {
		return nil, nil, errCurrentLocalDependency
	}
	tokenKey, err := g.codec.frame(token)
	if err != nil {
		return nil, nil, err
	}
	_, pointer, err := g.replica(append([]byte(currentLocalPointerPrefix), tokenKey...))
	if err != nil {
		return nil, nil, err
	}
	f, err := g.codec.unframe(pointer, 2)
	if err != nil {
		return nil, nil, keepNodeLocalFault(err, errCurrentLocalDependency)
	}
	view, err := g.current.resolve(token, epoch, f[1])
	if err != nil {
		return nil, nil, err
	}
	host := g.current.host.(currentLocalCommitmentHost)
	references := make([]currentLocalReference, len(view.references))
	for i, reference := range view.references {
		references[i] = cloneCurrentLocalReference(reference)
	}
	commitment, err := host.DependencyCommitment(bytes.Clone(view.body), references)
	if err != nil {
		return nil, nil, err
	}
	if err = g.current.verifyDependencyCommitment(view, commitment); err != nil {
		return nil, nil, err
	}
	return view, commitment, nil
}

func (g *LocalDependencyGate) replica(key []byte) (state.UserAccountHandler, []byte, error) {
	account, err := g.codec.state.systemAccount()
	if err != nil {
		return nil, nil, err
	}
	value, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, nil, vm.DRWALocalRecordFault("local dependency replica account item", err)
	}
	return account, value, nil
}

// install writes one replica once. The same bytes again change nothing; other
// bytes under the same identity are refused (Part A L5452: "Equal-version
// conflicting bytes or dependency hashes reject"; "An exact duplicate is
// idempotent only for that object's proved canonical state and phase").
func (g *LocalDependencyGate) install(key, value []byte) error {
	if len(value) == 0 || len(value) > g.codec.maxBytes {
		return errCurrentLocalDependency
	}
	account, old, err := g.replica(key)
	if err != nil {
		return err
	}
	if len(old) != 0 {
		if !bytes.Equal(old, value) {
			return errCurrentLocalDependency
		}
		return nil
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return err
	}
	return g.codec.state.accounts.SaveAccount(account)
}

// installDependency stores the material of one dependency under its kind,
// identifier and version. The material must hash to the reference.
func (g *LocalDependencyGate) installDependency(reference LocalDependencyReference, material []byte) error {
	if len(reference.Kind) == 0 || len(reference.ID) == 0 || len(reference.Version) == 0 ||
		!bytes.Equal(g.codec.hasher.Compute(string(material)), reference.Hash) {
		return errCurrentLocalDependency
	}
	identity, err := g.codec.frame(reference.Kind, reference.ID, reference.Version)
	if err != nil {
		return err
	}
	return g.install(append([]byte(currentLocalDependencyPrefix), identity...), material)
}

// verifyReplicaIdentity uses the same admitted decoder as the reader. A
// matching hash alone does not prove that the body belongs to the requested
// token and epoch. Check even on an exact duplicate, before any write.
func (g *LocalDependencyGate) verifyReplicaIdentity(token, pointer, body []byte) error {
	if g.current == nil {
		return errCurrentLocalDependency
	}
	if err := g.current.host.VerifyCurrent(bytes.Clone(token), bytes.Clone(pointer), bytes.Clone(body)); err != nil {
		return keepNodeLocalFault(err, errCurrentLocalDependency)
	}
	return nil
}

// installBody stores the immutable canonical CEB body of one epoch of a token
// and returns its hash.
func (g *LocalDependencyGate) installBody(token []byte, epoch uint64, body []byte) ([]byte, error) {
	if epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > g.codec.maxBytes {
		return nil, errCurrentLocalDependency
	}
	epochBytes := binary.BigEndian.AppendUint64(nil, epoch)
	identity, err := g.codec.frame(token, epochBytes)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > g.codec.maxBytes {
		return nil, errCurrentLocalDependency
	}
	hash := g.codec.hasher.Compute(string(body))
	pointer, err := g.codec.frame(epochBytes, hash)
	if err != nil {
		return nil, err
	}
	if err = g.verifyReplicaIdentity(token, pointer, body); err != nil {
		return nil, err
	}
	if err = g.install(append([]byte(currentLocalBodyPrefix), identity...), body); err != nil {
		return nil, err
	}
	return hash, nil
}

// installCurrent makes the stored body of epoch the token's current CEB. The
// body must be stored, canonical for the token and epoch, and have this
// hash. The first pointer of a token may be of any epoch; after that only the next epoch is installed. The same epoch
// and hash again change nothing; the same epoch with another hash, an earlier
// epoch and a later epoch that is not the next are refused: a replica cannot
// regress the current CEB (Part A L5452), and catching up over a gap needs
// its own rule before it is admitted (Part A L5452).
func (g *LocalDependencyGate) installCurrent(token []byte, epoch uint64, cebHash []byte) error {
	if epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > g.codec.maxBytes || len(cebHash) != g.codec.hasher.Size() {
		return errCurrentLocalDependency
	}
	epochBytes := binary.BigEndian.AppendUint64(nil, epoch)
	identity, err := g.codec.frame(token, epochBytes)
	if err != nil {
		return err
	}
	_, body, err := g.replica(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return err
	}
	if len(body) == 0 || !bytes.Equal(g.codec.hasher.Compute(string(body)), cebHash) {
		return errCurrentLocalDependency
	}
	tokenKey, err := g.codec.frame(token)
	if err != nil {
		return err
	}
	pointerKey := append([]byte(currentLocalPointerPrefix), tokenKey...)
	account, old, err := g.replica(pointerKey)
	if err != nil {
		return err
	}
	pointer, err := g.codec.frame(epochBytes, cebHash)
	if err != nil {
		return err
	}
	if err = g.verifyReplicaIdentity(token, pointer, body); err != nil {
		return err
	}
	if len(old) != 0 {
		if bytes.Equal(old, pointer) {
			return nil
		}
		f, e := g.codec.unframe(old, 2)
		if e != nil || len(f[0]) != 8 || binary.BigEndian.Uint64(f[0]) == ^uint64(0) || binary.BigEndian.Uint64(f[0])+1 != epoch {
			return keepNodeLocalFault(e, errCurrentLocalDependency)
		}
	}
	if err = account.SaveKeyValue(pointerKey, pointer); err != nil {
		return err
	}
	return g.codec.state.accounts.SaveAccount(account)
}

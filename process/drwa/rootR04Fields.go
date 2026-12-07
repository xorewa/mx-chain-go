package drwa

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
)

// Owner 250 R04-F1 and R04-ROSTER/A: detached synthetic method only.
// P1/229 defines the native Batch development fields. These helpers do not
// register a parser, key, native reader, genesis writer or transition. In
// particular the proposed fence/ACK/terminal/initial tags are NOT allocations.
// All actual identifiers, rule catalogues, bounds and evidence remain HOLD.
type r04FieldMapping struct {
	codec *registrationRecords
}

func newR04FieldMapping(codec *registrationRecords) (*r04FieldMapping, error) {
	if codec == nil || check.IfNil(codec.marshaller) || check.IfNil(codec.hasher) ||
		codec.hasher.Size() != common.HashSize || codec.maxBytes <= 0 || uint64(codec.maxBytes) > core.MaxLeafSize {
		return nil, ErrRootEffectivity
	}
	return &r04FieldMapping{codec: codec}, nil
}

// Exact detached M8/223 geometry adopted by owner 250, §7.1 R04-ROSTER,
// not the programme floor. Member classes are P1/229 development values.
func r04Geometry(lineage RootLineage) (members int, threshold uint64, designation byte, err error) {
	switch lineage {
	case RootDrwaAuthAdmin:
		return 4, 3, 1, nil
	case RootRecoveryAuthority:
		return 6, 5, 2, nil
	case RootNetworkGovernance:
		return 6, 4, 1, nil
	default:
		return 0, 0, 0, ErrRootEffectivity
	}
}

type r04Member struct {
	identity    []byte
	designation byte
}

type r04Reference struct {
	lineage RootLineage
	setID   []byte
	version RootAuthorityVersion
}

func (r r04Reference) valid() bool {
	return r.lineage.valid() && len(r.setID) != 0 && r.version.Version != 0 && len(r.version.Hash) == common.HashSize
}

func (r r04Reference) equal(other r04Reference) bool {
	return r.lineage == other.lineage && bytes.Equal(r.setID, other.setID) && r.version.equal(other.version)
}

func (r r04Reference) successorOf(old r04Reference) bool {
	return r.valid() && old.valid() && r.lineage == old.lineage && bytes.Equal(r.setID, old.setID) &&
		old.version.Version != math.MaxUint64 && r.version.Version == old.version.Version+1 &&
		!bytes.Equal(r.version.Hash, old.version.Hash)
}

func r04U64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func (m *r04FieldMapping) reference(r r04Reference) ([]byte, error) {
	if !r.valid() {
		return nil, ErrRootEffectivity
	}
	return m.codec.frameBatch(true, []byte{byte(r.lineage)}, r.setID, r04U64(r.version.Version), r.version.Hash)
}

type r04VersionDraft struct {
	lineage            RootLineage
	setID              []byte
	version, threshold uint64
	members            []r04Member
	purposes           [][]byte
	predecessor        *r04Reference
	policyRef          []byte
}

type r04VersionFields struct {
	ref                                                     r04Reference
	body, versionKey, identityKey, currentKey, currentValue []byte
}

func (m *r04FieldMapping) orderedList(list [][]byte) ([]byte, error) {
	if len(list) == 0 || len(list) > m.codec.maxBytes/2 {
		return nil, ErrRootEffectivity
	}
	for i, v := range list {
		if len(v) == 0 || i > 0 && bytes.Compare(list[i-1], v) >= 0 {
			return nil, ErrRootEffectivity
		}
	}
	return m.codec.frameBatch(true, list...)
}

func (m *r04FieldMapping) roster(v r04VersionDraft) ([]byte, error) {
	n, t, cls, err := r04Geometry(v.lineage)
	if err != nil || len(v.members) != n || v.threshold != t {
		return nil, ErrRootEffectivity
	}
	fields := make([][]byte, n)
	for i, member := range v.members {
		if len(member.identity) != 32 || member.designation != cls ||
			i > 0 && bytes.Compare(v.members[i-1].identity, member.identity) >= 0 {
			return nil, ErrRootEffectivity
		}
		fields[i], err = m.codec.frameBatch(true, member.identity, []byte{member.designation})
		if err != nil {
			return nil, err
		}
	}
	return m.codec.frameBatch(true, fields...)
}

// version maps the P1 immutable body, exact identity and current pointer.
// The caller's codec must be the selected native H and exact Batch codec;
// 250 does not select an actual release/hash binding or permit writes.
// No initial key, missing record or opaque label supplies provenance.
func (m *r04FieldMapping) version(v r04VersionDraft) (r04VersionFields, error) {
	if len(v.setID) == 0 || v.version == 0 || len(v.policyRef) != common.HashSize {
		return r04VersionFields{}, ErrRootEffectivity
	}
	var prevVersion, prevHash []byte
	if v.predecessor != nil {
		p := *v.predecessor
		if !p.valid() || p.lineage != v.lineage || !bytes.Equal(p.setID, v.setID) ||
			p.version.Version == math.MaxUint64 || v.version != p.version.Version+1 {
			return r04VersionFields{}, ErrRootEffectivity
		}
		prevVersion, prevHash = r04U64(p.version.Version), p.version.Hash
	} else if v.version != 1 {
		return r04VersionFields{}, ErrRootEffectivity
	}
	roster, err := m.roster(v)
	if err != nil {
		return r04VersionFields{}, err
	}
	purposes, err := m.orderedList(v.purposes)
	if err != nil {
		return r04VersionFields{}, err
	}
	lineage := []byte{byte(v.lineage)}
	body, err := m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), lineage, v.setID, r04U64(v.version),
		[]byte("ED25519_M_OF_N"), r04U64(v.threshold), roster, purposes, prevVersion, prevHash, v.policyRef)
	if err != nil {
		return r04VersionFields{}, err
	}
	hashInput, err := m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_VERSION_HASH/v1"), body)
	if err != nil {
		return r04VersionFields{}, err
	}
	ref := r04Reference{v.lineage, bytes.Clone(v.setID), RootAuthorityVersion{v.version, m.codec.hasher.Compute(string(hashInput))}}
	refBytes, err := m.reference(ref)
	if err != nil {
		return r04VersionFields{}, err
	}
	identity, err := m.codec.frameBatch(true, lineage, v.setID, r04U64(v.version))
	if err != nil {
		return r04VersionFields{}, err
	}
	current, err := m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_CURRENT/v1"), lineage, v.setID, r04U64(v.version), ref.version.Hash)
	if err != nil {
		return r04VersionFields{}, err
	}
	// P1 development key grammar, only a detached representation.
	return r04VersionFields{ref, body,
		append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@rootVersion@"), refBytes...),
		append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@rootVersionIdentity@"), identity...),
		append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@currentRootAuthority@"), lineage...), current}, nil
}

type r04PolicyDraft struct {
	id                                             []byte
	version                                        uint64
	lineage                                        RootLineage
	purposes, independence, ceremonies             [][]byte
	eligibility, threshold, cold, consent, adopter []byte
}

func (m *r04FieldMapping) policy(p r04PolicyDraft) (body, ref []byte, err error) {
	if !p.lineage.valid() || p.version == 0 || len(p.id) == 0 || len(p.eligibility) == 0 ||
		len(p.threshold) == 0 || len(p.cold) == 0 || len(p.consent) == 0 || len(p.adopter) == 0 {
		return nil, nil, ErrRootEffectivity
	}
	purposes, err := m.orderedList(p.purposes)
	if err != nil {
		return nil, nil, err
	}
	independence, err := m.orderedList(p.independence)
	if err != nil {
		return nil, nil, err
	}
	ceremonies, err := m.orderedList(p.ceremonies)
	if err != nil {
		return nil, nil, err
	}
	body, err = m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_POLICY/v1"), p.id, r04U64(p.version), []byte{byte(p.lineage)},
		purposes, p.eligibility, p.threshold, p.cold, independence, ceremonies, p.consent, p.adopter)
	if err != nil {
		return nil, nil, err
	}
	hashInput, err := m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_POLICY_HASH/v1"), body)
	if err != nil {
		return nil, nil, err
	}
	return body, m.codec.hasher.Compute(string(hashInput)), nil
}

type r04TransitionFields struct {
	transition  []byte
	old, target r04Reference
}

func (m *r04FieldMapping) transition(t r04TransitionFields) (old, target []byte, err error) {
	if len(t.transition) != common.HashSize || !t.target.successorOf(t.old) {
		return nil, nil, ErrRootEffectivity
	}
	old, err = m.reference(t.old)
	if err != nil {
		return nil, nil, err
	}
	target, err = m.reference(t.target)
	return
}

func (m *r04FieldMapping) initial(current r04Reference) ([]byte, error) {
	if current.version.Version != 1 {
		return nil, ErrRootEffectivity
	}
	ref, err := m.reference(current)
	if err != nil {
		return nil, err
	}
	// Detached explicit clear, never interpreted as initialized/possessed.
	return m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_INITIAL/v1"), []byte{byte(current.lineage)}, ref, []byte{0})
}

func (m *r04FieldMapping) fence(t r04TransitionFields, active bool) ([]byte, error) {
	old, target, err := m.transition(t)
	if err != nil {
		return nil, err
	}
	flag := byte(0)
	if active {
		flag = 1
	}
	return m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_FENCE/v1"), []byte{byte(t.old.lineage)}, t.transition, old, target, []byte{flag})
}

type r04AckFields struct {
	phase                                      string
	action, shardSet, prior, dependency, local []byte
	shard                                      uint32
}

// Only the four A1412–1419 names in the proposal map to this detached shape.
// The actual shard set/cardinality must come from the admitted owner; the
// three-shard fixture is the owner250 synthetic geometry, not a runtime default.
func (m *r04FieldMapping) ack(t r04TransitionFields, a r04AckFields) ([]byte, error) {
	switch a.phase {
	case "ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK":
	default:
		return nil, ErrRootEffectivity
	}
	if a.shard >= 3 || !r04Digests(a.action, a.shardSet, a.prior, a.dependency, a.local) {
		return nil, ErrRootEffectivity
	}
	old, target, err := m.transition(t)
	if err != nil {
		return nil, err
	}
	return m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_ACK/v1"), []byte{byte(t.old.lineage)}, t.transition,
		[]byte(a.phase), a.action, old, target, a.shardSet, a.prior, a.dependency, binary.BigEndian.AppendUint32(nil, a.shard), a.local)
}

func r04Digests(values ...[]byte) bool {
	for _, v := range values {
		if len(v) != common.HashSize {
			return false
		}
	}
	return true
}

func (m *r04FieldMapping) terminal(t r04TransitionFields, fence, targetReady, current, clear []byte) ([]byte, error) {
	if !r04Digests(fence, targetReady, current, clear) {
		return nil, ErrRootEffectivity
	}
	old, target, err := m.transition(t)
	if err != nil {
		return nil, err
	}
	// Commitment shape only: this does not verify all-shard finality or
	// terminalize a root. ObserveRootSuccessionCeremony and canonical G3
	// owners remain distinct mandatory proofs.
	return m.codec.frameBatch(true, []byte("DRWA/TECHNICAL_ROOT_TERMINAL/v1"), []byte{byte(t.old.lineage)}, t.transition,
		old, target, fence, targetReady, current, clear)
}

// Exact canonical comparison against a native Batch shape derived from the
// typed owner fields. No raw record establishes source, policy or effectivity.
func (m *r04FieldMapping) checkRecord(raw, expected []byte, fields int) error {
	_, err := m.codec.unframeBatch(true, raw, fields)
	if err != nil || !bytes.Equal(raw, expected) {
		return ErrRootEffectivity
	}
	return nil
}

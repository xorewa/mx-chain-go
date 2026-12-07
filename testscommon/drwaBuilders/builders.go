// Package drwaBuilders is TEST SUPPORT. It builds, from plain data, the bytes
// a party outside a node prepares for a DRWA registration and activation: the
// authority set bodies, the bootstrap intent, the certificates, the
// installation record, the scoped-admission head, version and decision
// records, and a genesis CEB body.
//
// It is an independent grammar: field-1 length-delimited frames, a hash given
// by the caller, Go's ed25519. It imports nothing of process/drwa and uses no
// product encoder, so that tests of two packages can build the same inputs;
// one test inside process/drwa asserts, byte for byte, that these builders
// equal that package's own fixtures. No product code may import this package
// (a test here asserts that none does).
package drwaBuilders

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"sort"
)

// Hash is the node's hasher, given by the caller.
type Hash func(raw []byte) []byte

// Frame is the native Batch wire form of byte fields: each field as protobuf
// field 1, length-delimited.
func Frame(fields ...[]byte) []byte {
	var out []byte
	for _, field := range fields {
		out = append(out, 0x0a)
		var length [10]byte
		n := binary.PutUvarint(length[:], uint64(len(field)))
		out = append(out, length[:n]...)
		out = append(out, field...)
	}
	return out
}

// U64 and U32 are the big-endian fixed-width integers of the records.
func U64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// U32 is the big-endian four-byte integer of the records.
func U32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// Keys returns five deterministic ed25519 members of one roster.
func Keys(kind byte) ([][]byte, []ed25519.PrivateKey) {
	var public [][]byte
	var private []ed25519.PrivateKey
	for i := byte(0); i < 5; i++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{kind*16 + i + 1}, ed25519.SeedSize))
		private = append(private, key)
		public = append(public, bytes.Clone(key.Public().(ed25519.PublicKey)))
	}
	return public, private
}

// Set is one authority set version as plain data.
type Set struct {
	Role, Scope, ID, Version, Body, BodyHash []byte
	Keys                                     []ed25519.PrivateKey
}

// SetBody is an initial authority set version body (no predecessor).
func SetBody(id []byte, version, threshold uint64, members [][]byte, role, owner, programme []byte) []byte {
	return Frame([]byte("DRWA/AUTHORITY_SET_VERSION/candidate1"), id, U64(version), []byte("ED25519_M_OF_N"), U64(threshold), Frame(members...),
		Frame(role, owner, programme), nil, nil)
}

// SetHash is the hash of an authority set version body.
func SetHash(hash Hash, body []byte) []byte {
	return hash(Frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
}

// Intent is a bootstrap intent body as its sixteen fields.
type Intent struct {
	Network, Issuer, Programme, Nonce, Family, CreationProfile         []byte
	NameCommitment, TickerCommitment, PropertyCommitment, PublicSchema []byte
	Decision                                                           []byte
	SetBodies, SetHashes                                               [][]byte
	ClosurePlan, NetworkProfile                                        []byte
	Expiry                                                             uint64
}

// Body is the intent's canonical body.
func (i Intent) Body() []byte {
	return Frame(i.Network, i.Issuer, i.Programme, i.Nonce, i.Family, i.CreationProfile, i.NameCommitment, i.TickerCommitment,
		i.PropertyCommitment, i.PublicSchema, i.Decision, Frame(i.SetBodies...), Frame(i.SetHashes...), i.ClosurePlan, i.NetworkProfile,
		U64(i.Expiry))
}

// IntentDigest is the digest of an intent body.
func IntentDigest(hash Hash, body []byte) []byte {
	return hash(Frame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
}

// IntentID is the identifier of an intent.
func IntentID(hash Hash, network, issuer, programme, nonce, digest []byte) []byte {
	return hash(Frame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), network, issuer, programme, nonce, digest))
}

// Signed is what an activation certificate binds.
type Signed struct {
	Domain, Scope, Token, IntentID, Commitment, GenesisHash []byte
	NotBefore, Until                                        uint64
}

// ActivationCertificate is the certificate of one slot of an activation
// (0 admission, 1 Program Administration, 2 the independent set), signed by
// the members at the given positions of the set's roster. predecessorVersion
// and predecessor are the admission slot's lineage fields (zero and nil for a
// first version).
func ActivationCertificate(hash Hash, slot int, set Set, s Signed, predecessorVersion uint64, predecessor []byte, signers ...int) []byte {
	if len(signers) == 0 {
		signers = []int{0, 2, 4}
	}
	role := []string{"programme-scoped Issuer/Program Admission Authority", "Program Administration Authority", "Program Recovery Authority"}[slot]
	kindName := []string{"admission", "approval", "approval"}[slot]
	source := []uint32{0, 2, 0}[slot]
	meta := U32(0xFFFFFFFF)
	if slot != 0 {
		predecessorVersion, predecessor = 0, nil
	}
	payload := hash(Frame(s.Domain, s.Token, s.IntentID, s.Commitment, s.GenesisHash))
	kind := Frame(U32(3), U32(1), []byte(kindName), U32(source), nil, meta, meta, s.IntentID, s.IntentID)
	body := Frame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), s.Domain, []byte("DRWA/SCOPED_AUTHORITY/experimental1"), U64(1),
		[]byte(role), s.Scope, Frame(s.Token), kind, payload, set.ID, set.Version, set.BodyHash, U64(predecessorVersion), predecessor,
		U64(s.NotBefore), U64(s.Until), nil)
	digest := hash(body)
	indices, signatures := make([][]byte, len(signers)), make([][]byte, len(signers))
	for i, member := range signers {
		indices[i], signatures[i] = U64(uint64(member)), ed25519.Sign(set.Keys[member], digest)
	}
	return Frame(set.ID, set.BodyHash, set.Version, U64(s.NotBefore), U64(s.Until), Frame(indices...), Frame(signatures...))
}

// Reference is one dependency reference: kind, identifier, version, hash.
type Reference struct{ Kind, ID, Version, Hash []byte }

// DependencyCommitment is the commitment over a set of references, in the
// order of their framed identities.
func DependencyCommitment(hash Hash, references ...Reference) []byte {
	type entry struct{ key, frame []byte }
	entries := make([]entry, len(references))
	for i, r := range references {
		entries[i] = entry{Frame(r.Kind, r.ID, r.Version), Frame(r.Kind, r.ID, r.Version, r.Hash)}
	}
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].key, entries[j].key) < 0 })
	fields := [][]byte{[]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1")}
	for _, e := range entries {
		fields = append(fields, e.frame)
	}
	return hash(Frame(fields...))
}

// Installation is the record of a token's installed programme authority sets.
func Installation(hash Hash, sets ...Set) []byte {
	references := make([]Reference, len(sets))
	hashes := make([][]byte, len(sets))
	for i, set := range sets {
		references[i] = Reference{append([]byte("authority:"), set.Role...), set.ID, set.Version, set.BodyHash}
		hashes[i] = set.BodyHash
	}
	return Frame(DependencyCommitment(hash, references...), Frame(hashes...))
}

// ScopedHash is a scoped-admission digest of one kind under a network domain.
func ScopedHash(hash Hash, domain []byte, kind string, fields ...[]byte) []byte {
	return hash(Frame(append([][]byte{[]byte("DRWA/SCOPED_ADMISSION/" + kind + "/candidate1"), domain}, fields...)...))
}

// Scope is a programme scope: network, scope owner, programme.
func Scope(network, owner, programme []byte) []byte { return Frame(network, owner, programme) }

// PurposeHead is the pair of records that make a set version the current
// head of one purpose in a scope: the head record and the version record,
// with their identities (to be put under the node's scoped-admission prefix
// as "current@"+head and "version@"+version).
func PurposeHead(hash Hash, domain, scope []byte, purpose string, predecessor, body []byte) (head, headRecord, version, versionRecord []byte) {
	head = ScopedHash(hash, domain, "SCOPE", scope, []byte(purpose))
	version = ScopedHash(hash, domain, "VERSION", scope, predecessor, body)
	return head, Frame(scope, version), version, Frame(scope, predecessor, body)
}

// Decision is an issuer admission decision body and its identity (to be put
// as "decision@"+identity). authority is the version identity of the
// admission head that issued it.
func Decision(hash Hash, domain, scope, issuer, version, commitment, authority []byte, validUntil uint64) (identity, body []byte) {
	return ScopedHash(hash, domain, "DECISION", scope, issuer, version), Frame(scope, issuer, version, commitment, authority, U64(validUntil))
}

// CEB is a genesis CEB body as plain data, for a token without any carried
// optional section.
type CEB struct {
	Epoch                       uint64
	Programme, Token            []byte
	TokenType                   uint32
	SupplyOrigin                []byte
	SupplyOriginShard           uint32
	SupplyAuthoritySetID        []byte
	TerminalBurn                bool
	TokenAdminRoleBindings      []byte
	ExpectedTokenAdminStateHash []byte
	ClosurePlan                 []byte
	TerminalSemanticsHash       []byte
	Manifest                    Reference // Kind is not framed
	Authorities, Dependencies   []Reference
}

// Body is the CEB body, framed by hand from the written format
// (CEB_FORMAT.md): 27 fields; the authority sets and the other dependencies
// each in the order of their framed identities.
func (c CEB) Body(hash Hash) []byte {
	ordered := func(references []Reference) ([]Reference, []byte) {
		out := append([]Reference(nil), references...)
		sort.Slice(out, func(i, j int) bool {
			return bytes.Compare(Frame(out[i].Kind, out[i].ID, out[i].Version), Frame(out[j].Kind, out[j].ID, out[j].Version)) < 0
		})
		if len(out) == 0 {
			return out, nil
		}
		frames := make([][]byte, len(out))
		for i, r := range out {
			frames[i] = Frame(r.Kind, r.ID, r.Version, r.Hash)
		}
		return out, Frame(frames...)
	}
	authorities, authorityList := ordered(c.Authorities)
	_, dependencyList := ordered(c.Dependencies)
	bundleReferences := make([]Reference, len(authorities))
	for i, a := range authorities {
		bundleReferences[i] = Reference{append([]byte("authority:"), a.Kind...), a.ID, a.Version, a.Hash}
	}
	terminal := byte(0)
	if c.TerminalBurn {
		terminal = 1
	}
	supply := Frame([]byte("SINGLE_ORIGIN_LOCAL_ROLE_ONLY"), c.SupplyOrigin, U32(c.SupplyOriginShard), nil, nil, []byte("PROGRAM_CONTROLLED_ONLY"),
		[]byte{terminal}, c.SupplyAuthoritySetID)
	return Frame([]byte("DRWA/CEB/experimental1"), U64(c.Epoch), c.Programme, c.Token, U32(c.TokenType), []byte("TOKEN_ID_WIDE"), nil, nil, supply,
		nil, nil, nil, nil, nil, authorityList, DependencyCommitment(hash, bundleReferences...), c.TokenAdminRoleBindings, []byte("TERMINAL_SAFE_V1"),
		c.ExpectedTokenAdminStateHash, nil, c.ClosurePlan, nil, c.TerminalSemanticsHash, nil,
		Frame(c.Manifest.ID, c.Manifest.Version, c.Manifest.Hash), dependencyList, nil)
}

// Envelope is a signed message: the message, the positions of the signing
// members in the set's roster, and their signatures over the message's hash.
func Envelope(hash Hash, message []byte, keys []ed25519.PrivateKey, signers ...int) []byte {
	digest := hash(message)
	positions, signatures := make([][]byte, len(signers)), make([][]byte, len(signers))
	for i, member := range signers {
		positions[i], signatures[i] = U64(uint64(member)), ed25519.Sign(keys[member], digest)
	}
	return Frame(message, Frame(positions...), Frame(signatures...))
}

// InstallationMessage is the message a programme authority set signs for its
// installation for a registered token, valid in [notBefore, notAfter].
func InstallationMessage(domain, token, intentID, intentDigest []byte, set Set, notBefore, notAfter uint64) []byte {
	return Frame([]byte("DRWA/PROGRAM_AUTHORITY_INSTALL/candidate1"), domain, token, intentID, intentDigest, set.Role, set.ID, set.Version,
		set.BodyHash, U64(notBefore), U64(notAfter))
}

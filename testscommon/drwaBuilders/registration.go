package drwaBuilders

// What a party outside a node prepares for a REGISTRATION: the creation
// body and its profile, the three certificates of the registering call (the
// admission set's certificate, the Program Administration set's possession
// proof, the independent set's approval) and the role map they bind. Same
// rules as builders.go: plain data, the independent grammar, a hash given by
// the caller, nothing of the product imported. A test inside process/drwa
// asserts, byte for byte, that each equals that package's own fixture.

// CreationProfile is a creation profile: the network's domain, the manager,
// the family's native type name and the ten property flags, one byte each, as
// the caller gives them. It chooses no flag.
func CreationProfile(domain, manager, family []byte, flags [10]byte) []byte {
	fields := [][]byte{[]byte("DRWA/CREATION_PROFILE/v2"), domain, manager, family}
	for _, flag := range flags {
		fields = append(fields, []byte{flag})
	}
	return Frame(fields...)
}

// CreationBody is the creation body of a registering call: the family, the
// hash of the creation profile, the token's name and ticker, its decimals.
func CreationBody(family, profileHash, name, ticker []byte, decimals uint32) []byte {
	return Frame([]byte("DRWA/TOKEN_CREATION_BODY/v1"), family, profileHash, name, ticker, U32(decimals))
}

// CreationProperties is the property commitment an intent carries for a
// creation: the profile's hash and the decimals.
func CreationProperties(hash Hash, profileHash []byte, decimals uint32) []byte {
	return hash(Frame([]byte("DRWA/CREATION_PROPERTIES/v1"), profileHash, U32(decimals)))
}

// Registration is what the certificates of one registering call bind.
type Registration struct {
	Network, ScopeOwner, Programme, Issuer []byte
	IntentID, IntentDigest, CreationDigest []byte
	Admission, PA, Independent             Set
}

func (r Registration) scope() []byte { return Frame(r.Network, r.ScopeOwner, r.Programme) }

// RoleMapDigest is the digest of the role map of a registration: which set
// version holds the admission purpose and which the independent purpose.
func (r Registration) RoleMapDigest(hash Hash) []byte {
	row := func(purpose string, set Set) []byte {
		return Frame([]byte(purpose), set.Role, set.ID, set.Version, set.BodyHash)
	}
	return hash(Frame([]byte("DRWA/REGISTER_TOKEN_ROLE_MAP/candidate1"), r.Network, r.ScopeOwner, r.Programme,
		row("REGISTER_TOKEN_ADMISSION", r.Admission), row("REGISTER_TOKEN", r.Independent)))
}

// AuthorityCertificate is the message of one of the two authority
// certificates of a registration, valid in [notBefore, notAfter]: for the
// purpose "REGISTER_TOKEN_ADMISSION" the admission set's, bound to the role
// map; for "PROGRAM_ADMINISTRATION" the Program Administration set's
// possession proof, bound to the intent's digest.
func (r Registration) AuthorityCertificate(hash Hash, purpose string, notBefore, notAfter uint64) []byte {
	authority, binding := r.Admission, r.RoleMapDigest(hash)
	if purpose == "PROGRAM_ADMINISTRATION" {
		authority, binding = r.PA, r.IntentDigest
	}
	dependency := Frame(authority.Role, r.scope(), authority.ID, authority.Version, authority.BodyHash, binding)
	return Frame([]byte("DRWA/REGISTER_TOKEN_AUTHORITY_CERTIFICATE/candidate1"), r.Network, []byte(purpose), r.ScopeOwner, r.Programme,
		r.Issuer, r.IntentID, r.IntentDigest, r.CreationDigest, dependency, U64(notBefore), U64(notAfter))
}

// Approval is the message of the independent set's approval of a
// registration, valid in [notBefore, notAfter]: it names all three sets, the
// admission and the independent one bound to the role map, the Program
// Administration set to the intent's digest.
func (r Registration) Approval(hash Hash, notBefore, notAfter uint64) []byte {
	roleMap := r.RoleMapDigest(hash)
	dependency := func(set Set, binding []byte) []byte {
		return Frame(set.Role, set.Scope, set.ID, set.Version, set.BodyHash, binding)
	}
	return Frame([]byte("DRWA/REGISTER_TOKEN_APPROVAL/candidate2"), r.Network, []byte("REGISTER_TOKEN"), r.ScopeOwner, r.Programme, r.Issuer,
		r.IntentID, r.IntentDigest, r.CreationDigest, dependency(r.Admission, roleMap), dependency(r.PA, r.IntentDigest),
		dependency(r.Independent, roleMap), U64(notBefore), U64(notAfter))
}

// CertificateFrame is the third argument of a registering call: the three
// signed certificates in the order admission, possession, independent.
func CertificateFrame(admission, possession, independent []byte) []byte {
	return Frame(admission, possession, independent)
}

// IntentProofs is what the three proofs of a bootstrap intent's own
// transaction bind: the intent, and the commitment to its admission decision
// and its proposed set hashes.
type IntentProofs struct {
	Network, ScopeOwner, Programme, Issuer []byte
	IntentID, IntentDigest                 []byte
	Decision                               []byte
	SetHashes                              [][]byte
}

// Commitment is the commitment the three proofs carry: the intent's
// admission decision and the list of its proposed set hashes.
func (p IntentProofs) Commitment(hash Hash) []byte {
	return hash(Frame(p.Decision, Frame(p.SetHashes...)))
}

func (p IntentProofs) message(hash Hash, tag, purpose string, set Set, binding []byte, notBefore, notAfter uint64) []byte {
	dependency := Frame(set.Role, Frame(p.Network, p.ScopeOwner, p.Programme), set.ID, set.Version, set.BodyHash, binding)
	return Frame([]byte(tag), p.Network, []byte(purpose), p.ScopeOwner, p.Programme, p.Issuer, p.IntentID, p.IntentDigest, p.Commitment(hash),
		dependency, U64(notBefore), U64(notAfter))
}

// AdmissionCertificate is the message of the admission set's certificate of
// the intent, bound to the admission role map (the set version that holds
// the admission purpose of the scope).
func (p IntentProofs) AdmissionCertificate(hash Hash, admission Set, notBefore, notAfter uint64) []byte {
	row := Frame([]byte("REGISTER_TOKEN_ADMISSION"), admission.Role, admission.ID, admission.Version, admission.BodyHash)
	roleMap := hash(Frame([]byte("DRWA/BOOTSTRAP_INTENT_ADMISSION_ROLE_MAP/candidate1"), p.Network, p.ScopeOwner, p.Programme, row))
	return p.message(hash, "DRWA/BOOTSTRAP_INTENT_ADMISSION_CERTIFICATE/candidate1", "BOOTSTRAP_INTENT_ADMISSION", admission, roleMap, notBefore, notAfter)
}

// Possession is the message of the Program Administration set's possession
// proof of the intent, bound to the intent's digest.
func (p IntentProofs) Possession(hash Hash, pa Set, notBefore, notAfter uint64) []byte {
	return p.message(hash, "DRWA/BOOTSTRAP_INTENT_PA_POSSESSION/candidate1", "BOOTSTRAP_INTENT_PA_POSSESSION", pa, p.IntentDigest, notBefore, notAfter)
}

// AuthorityCertificate is the message of the independent set's certificate
// of the intent, bound to the intent role map (the set version that holds
// the bootstrap-intent purpose of the scope).
func (p IntentProofs) AuthorityCertificate(hash Hash, independent Set, notBefore, notAfter uint64) []byte {
	row := Frame([]byte("BOOTSTRAP_INTENT"), independent.Role, independent.ID, independent.Version, independent.BodyHash)
	roleMap := hash(Frame([]byte("DRWA/BOOTSTRAP_INTENT_ROLE_MAP/candidate1"), p.Network, p.ScopeOwner, p.Programme, row))
	return p.message(hash, "DRWA/BOOTSTRAP_INTENT_AUTHORITY_CERTIFICATE/candidate1", "BOOTSTRAP_INTENT", independent, roleMap, notBefore, notAfter)
}

// Standing is the record of an issuer's standing in a programme scope (owner
// decisions 102 answer 4, 114 item 8, 115): the IDENTITY part of its key and
// its value while the issuer is in force. Like Decision's identity, the key's
// prefix is the caller's: the record is stored under
// core.ProtectedKeyPrefix + "DRWA@scopedAdmission@standing@" + identity. The
// value is eight zero bytes in force (0x0000000000000001 after the issuer's
// first withdrawal in the scope).
func Standing(hash Hash, domain, scope, issuer []byte) (identity, value []byte) {
	return ScopedHash(hash, domain, "STANDING", scope, issuer), make([]byte, 8)
}

// ExemptKey is the key, without core.ProtectedKeyPrefix, of the chain-global
// count of withdrawal writes (owner decisions 106, 114 item 7, 117): the
// record genesis writes beside the budget record at count zero.
const ExemptKey = "DRWA@scopedAdmission@exempt"

// ExemptRecord is that record's value: the epoch and the count of withdrawal
// writes in it, eight bytes each, big-endian. Genesis writes ExemptRecord(0, 0).
func ExemptRecord(epoch, count uint64) []byte {
	return append(U64(epoch), U64(count)...)
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// CEBFormatTag names the one CEB body format this code reads. EXPERIMENTAL:
// Part B leaves the physical schema of the CEB open (its appendix C, source
// line 2548: CONCEPTUAL_SEMANTICS_PHYSICAL_SCHEMA_OPEN). The fields are those
// of the architecture's sketch (Part A L2545-2585), in its order, each framed.
// Revision 2 of the experimental format (after the review by Z1): the
// manifest/profile version of A2584 is its own mandatory field.
const CEBFormatTag = "DRWA/CEB/experimental1"

// Literal values the sketch fixes for v1.
const (
	cebPolicyScope    = "TOKEN_ID_WIDE"                 // A2551
	cebSupplyPath     = "SINGLE_ORIGIN_LOCAL_ROLE_ONLY" // A2555
	cebBurnPolicy     = "PROGRAM_CONTROLLED_ONLY"       // A2560
	cebManagerProfile = "TERMINAL_SAFE_V1"              // A2577
	cebAuthorityKind  = "authority:"
	// cebManifestKind is the dependency kind of the CEB's own DRWA
	// manifest/profile version (A2584): a required reference of every CEB.
	cebManifestKind = "manifest-profile"
	cebBodyFields   = 27
	cebSupplyFields = 8
)

var errCEBBody = errors.New("invalid DRWA CEB body")

// cebAuthority is one programme authority set the CEB pins, by purpose
// (A2573: "program_authority_set_id+version+hash by purpose").
type cebAuthority struct {
	purpose, setID []byte
	version        uint64
	hash           []byte
}

// cebBody is a decoded CEB. The fields this code reads are typed. The
// others are carried as they are, bound by the body's hash, for the rows that
// own their meaning; nothing here interprets them.
type cebBody struct {
	epoch                          uint64
	programID, token               []byte
	tokenType                      uint32
	transferMode, capabilityMatrix []byte
	// supply_policy
	supplyOrigin                           []byte
	supplyOriginShard                      uint32
	maxCumulativeIssued, perNonceCapPolicy []byte
	terminalBurnWithoutOriginSignature     bool
	supplyAuthoritySetID                   []byte

	holderFactorProfile, metadataSchemaIDs              []byte
	eligibilityPolicy, financialCrimePolicy, travelRule []byte
	authorities                                         []cebAuthority
	authorityBundleHash                                 []byte
	tokenAdminRoleBindings, expectedTokenAdminStateHash []byte
	administrativeTransferTable                         []byte
	closurePlan, windDownMatrix, terminalSemanticsHash  []byte
	// manifest is the DRWA manifest/profile version the CEB is bound to
	// (A2584): its identifier, version and content hash. Mandatory. Its kind
	// is cebManifestKind; it is one of the CEB's dependencies.
	manifest LocalDependencyReference
	// The other profile, schema and gas material the CEB depends on, beside
	// its authority sets and its manifest/profile (A5426).
	dependencies []LocalDependencyReference
	// gasProfile is the "gas/profile version" field (A2583), carried as it is.
	gasProfile, commitments []byte
}

// references is the complete dependency list of the CEB: every authority set
// it pins, its manifest/profile, then every other dependency. It is the list the dependency hash of
// an acknowledgement is computed over (LocalDependencyCommitment).
func (b *cebBody) references() []LocalDependencyReference {
	out := make([]LocalDependencyReference, 0, len(b.authorities)+1+len(b.dependencies))
	for _, a := range b.authorities {
		out = append(out, a.reference())
	}
	out = append(out, b.manifest)
	return append(out, b.dependencies...)
}

func (a cebAuthority) reference() LocalDependencyReference {
	return LocalDependencyReference{Kind: append([]byte(cebAuthorityKind), a.purpose...), ID: bytes.Clone(a.setID),
		Version: binary.BigEndian.AppendUint64(nil, a.version), Hash: bytes.Clone(a.hash)}
}

func cebList(codec *registrationRecords, raw []byte, width int) ([][][]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	entries, err := registrationBoundedFields(codec, raw, 1, codec.maxBytes/2, codec.maxBytes)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	out := make([][][]byte, len(entries))
	for i, entry := range entries {
		if out[i], err = codec.unframe(entry, width); err != nil {
			return nil, cebBodyCause(err)
		}
	}
	return out, nil
}

func cebBodyCause(cause error) error {
	return errors.Join(errCEBBody, vm.DRWAKeepClass(cause, cause))
}

// decodeCEB reads one CEB body of the format. It refuses another tag,
// another number of fields, a literal the sketch fixes with another value, a
// terminal-burn flag that is not exactly "closure plan is burn-and-retire"
// (A2562), an authority bundle hash that is not the commitment of the
// authority sets listed (A1399-1400), lists that are not in ascending order
// without repeats, and every body that is not the canonical encoding of what
// it decodes to.
func decodeCEB(codec *registrationRecords, raw []byte) (*cebBody, error) {
	if codec == nil || len(raw) == 0 || len(raw) > codec.maxBytes {
		return nil, errCEBBody
	}
	f, err := codec.unframe(raw, cebBodyFields)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	size := codec.hasher.Size()
	if string(f[0]) != CEBFormatTag || len(f[1]) != 8 || len(f[2]) == 0 || !vmcommon.ValidateToken(f[3]) ||
		len(f[4]) != 4 || string(f[5]) != cebPolicyScope || len(f[15]) != size || string(f[17]) != cebManagerProfile ||
		len(f[18]) != size || len(f[22]) != size {
		return nil, errCEBBody
	}
	s, err := codec.unframe(f[8], cebSupplyFields)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	if string(s[0]) != cebSupplyPath || len(s[1]) != 32 || len(s[2]) != 4 ||
		string(s[5]) != cebBurnPolicy || len(s[6]) != 1 || s[6][0] > 1 || len(s[7]) == 0 {
		return nil, errCEBBody
	}
	b := &cebBody{epoch: binary.BigEndian.Uint64(f[1]), programID: f[2], token: f[3], tokenType: binary.BigEndian.Uint32(f[4]),
		transferMode: f[6], capabilityMatrix: f[7],
		supplyOrigin: s[1], supplyOriginShard: binary.BigEndian.Uint32(s[2]), maxCumulativeIssued: s[3], perNonceCapPolicy: s[4],
		terminalBurnWithoutOriginSignature: s[6][0] == 1, supplyAuthoritySetID: s[7],
		holderFactorProfile: f[9], metadataSchemaIDs: f[10], eligibilityPolicy: f[11], financialCrimePolicy: f[12], travelRule: f[13],
		authorityBundleHash: f[15], tokenAdminRoleBindings: f[16], expectedTokenAdminStateHash: f[18],
		administrativeTransferTable: f[19], closurePlan: f[20], windDownMatrix: f[21], terminalSemanticsHash: f[22], gasProfile: f[23], commitments: f[26]}
	m, err := codec.unframe(f[24], 3)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	if len(m[0]) == 0 || len(m[1]) == 0 || len(m[2]) != size {
		return nil, errCEBBody
	}
	b.manifest = LocalDependencyReference{Kind: []byte(cebManifestKind), ID: m[0], Version: m[1], Hash: m[2]}
	burn := bytes.Equal(b.closurePlan, []byte("burn-and-retire"))
	if b.epoch == 0 || !burn && !bytes.Equal(b.closurePlan, []byte("preserve-and-close")) || b.terminalBurnWithoutOriginSignature != burn {
		return nil, errCEBBody
	}
	authorities, err := cebList(codec, f[14], 4)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	if len(authorities) == 0 {
		return nil, errCEBBody
	}
	for _, a := range authorities {
		if len(a[0]) == 0 || len(a[1]) == 0 || len(a[2]) != 8 || len(a[3]) != size {
			return nil, errCEBBody
		}
		b.authorities = append(b.authorities, cebAuthority{a[0], a[1], binary.BigEndian.Uint64(a[2]), a[3]})
	}
	dependencies, err := cebList(codec, f[25], 4)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	for _, d := range dependencies {
		if bytes.HasPrefix(d[0], []byte(cebAuthorityKind)) || string(d[0]) == cebManifestKind {
			return nil, errCEBBody
		}
		b.dependencies = append(b.dependencies, LocalDependencyReference{d[0], d[1], d[2], d[3]})
	}
	// One encoding per body: what was decoded encodes to exactly these bytes.
	// That also fixes the order of both lists and refuses repeats.
	canonical, err := encodeCEB(codec, b)
	if err != nil {
		return nil, errors.Join(errCEBBody, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(canonical, raw) {
		return nil, errCEBBody
	}
	return b, nil
}

// encodeCEB writes the canonical body of b. The authority sets and the other
// dependencies must be in ascending order of their identity, and the
// authority bundle hash is computed, not taken from b.
func encodeCEB(codec *registrationRecords, b *cebBody) ([]byte, error) {
	if codec == nil || b == nil || len(b.authorities) == 0 {
		return nil, errCEBBody
	}
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	authorityReferences := make([]LocalDependencyReference, len(b.authorities))
	authorityFrames := make([][]byte, len(b.authorities))
	var previous []byte
	var err error
	for i, a := range b.authorities {
		authorityReferences[i] = a.reference()
		key, e := codec.frame(a.purpose, a.setID, u64(a.version))
		if e != nil {
			return nil, cebBodyCause(e)
		}
		if previous != nil && bytes.Compare(previous, key) >= 0 {
			return nil, errCEBBody
		}
		previous = key
		if authorityFrames[i], err = codec.frame(a.purpose, a.setID, u64(a.version), a.hash); err != nil {
			return nil, cebBodyCause(err)
		}
	}
	bundle, err := LocalDependencyCommitment(codec.hasher, authorityReferences)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	authorities, err := codec.frame(authorityFrames...)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	var dependencies []byte
	if len(b.dependencies) != 0 {
		frames := make([][]byte, len(b.dependencies))
		previous = nil
		for i, d := range b.dependencies {
			key, e := codec.frame(d.Kind, d.ID, d.Version)
			if e != nil {
				return nil, cebBodyCause(e)
			}
			if previous != nil && bytes.Compare(previous, key) >= 0 {
				return nil, errCEBBody
			}
			previous = key
			if frames[i], err = codec.frame(d.Kind, d.ID, d.Version, d.Hash); err != nil {
				return nil, cebBodyCause(err)
			}
		}
		if dependencies, err = codec.frame(frames...); err != nil {
			return nil, cebBodyCause(err)
		}
	}
	manifest, err := codec.frame(b.manifest.ID, b.manifest.Version, b.manifest.Hash)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	if string(b.manifest.Kind) != cebManifestKind {
		return nil, errCEBBody
	}
	terminal := byte(0)
	if b.terminalBurnWithoutOriginSignature {
		terminal = 1
	}
	supply, err := codec.frame([]byte(cebSupplyPath), b.supplyOrigin, u32(b.supplyOriginShard), b.maxCumulativeIssued,
		b.perNonceCapPolicy, []byte(cebBurnPolicy), []byte{terminal}, b.supplyAuthoritySetID)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	raw, err := codec.frame([]byte(CEBFormatTag), u64(b.epoch), b.programID, b.token, u32(b.tokenType), []byte(cebPolicyScope),
		b.transferMode, b.capabilityMatrix, supply, b.holderFactorProfile, b.metadataSchemaIDs, b.eligibilityPolicy,
		b.financialCrimePolicy, b.travelRule, authorities, bundle, b.tokenAdminRoleBindings, []byte(cebManagerProfile),
		b.expectedTokenAdminStateHash, b.administrativeTransferTable, b.closurePlan, b.windDownMatrix, b.terminalSemanticsHash,
		b.gasProfile, manifest, dependencies, b.commitments)
	if err != nil {
		return nil, cebBodyCause(err)
	}
	return raw, nil
}

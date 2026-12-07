package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// These private Go coordinates select the owner-adopted SP2-27 synthetic
// P01-P17 policy. They are NOT native operation IDs, wire enums or codecs.
// No endpoint/factory installs this construction. Actual canonical readers,
// signing formats, claims, cold members, funding and effect owners retain their
// separate admission gates (A1191-1213, A1617-1645; adopted policy P01-P17).
type scopedAuthorityUse int
type scopedAuthorityPhase int

const (
	scopedIntent scopedAuthorityUse = iota + 1
	scopedRegistration
	scopedActivation
	scopedUnusedIntentCancellation
	scopedAdmissionWithdrawal
	scopedRegisteredCancellation
	scopedCEBChange
	scopedCapIncrease
	scopedRoleRotation
	scopedCEBCancellation
	scopedAdministrativeTransfer
	scopedATCancellation
	scopedRetirement
	scopedRetirementSeal
	scopedRetirementCommit
	scopedTerminalBurn
	scopedEmergencyAdd
	scopedEmergencyRelease
	scopedProviderBinding
	// Unselected cells never inherit an adjacent adopted purpose.
	scopedInitialSuccession
	scopedDecisionWriter
	scopedTechnicalRepair
	scopedScopeAppointment
	// SP2-28 (owner decision entry 43, D1 and D2): the recovery rows of the
	// owner's approval of 8 October 2026, synthetic qualification only. Added
	// last so that no earlier coordinate changes its certificate bytes.
	scopedProtectedAdmission
	scopedProgrammeRecovery
	// SP2-38 (Part A L1749-1750: "Routine `SETUP -> SETUP_SEALED` and
	// qualified open/resume under an unchanged current CEB remain Program
	// Administration control operations"). Added last, as above.
	scopedSetupSeal
	scopedSetupOpen
	// SP2-38, owner decision 114 item 4: "A new experimental row: the
	// programme's current admission set alone certifies the decision."
	// EXPERIMENTAL, initial synthetic qualification only. Added last, as above.
	scopedAdmissionDecisionRecord
)

const (
	scopedDirect scopedAuthorityPhase = iota + 1
	scopedPropose
	scopedAuthorize
	scopedStart
	scopedArm
	scopedDrive
	scopedCancel
)

const (
	scopedPA   = "Program Administration Authority"
	scopedPR   = "Program Recovery Authority"
	scopedSA   = "Supply Authority"
	scopedATA  = "Administrative-Transfer Authority"
	scopedEA   = "Emergency Authority"
	scopedIPAA = "programme-scoped Issuer/Program Admission Authority"
	scopedCDA  = "Compliance Decision Authority"
	scopedFCA  = "Financial-Crime Authority"
	scopedIRA  = "Independent Reconciliation Authority"
)

// Sources are private reference selectors, not global version/status flags.
const (
	scopedCurrent = iota
	scopedBound
	scopedProposed
	scopedFrozenProposed
)

type scopedAuthorityRequest struct {
	use                                           scopedAuthorityUse
	phase                                         scopedAuthorityPhase
	purpose                                       string
	locus                                         uint32
	targetShard                                   uint32
	domain, scope, subject, action, owner, digest []byte
	// nonce is the authoritative nonce of the operation the certificates
	// authorize, taken by the consumer from the state that owns the operation
	// (Part A L1234: certificates bind "validity and nonce"). The owner's view
	// must state the same value, and every certificate of the request carries
	// it in the nonce field of its body. Empty for a class whose owning state
	// has no approved nonce; scopedNonceSources lists the classes that have one.
	nonce []byte
}

func (r scopedAuthorityRequest) clone() scopedAuthorityRequest {
	r.domain, r.scope, r.subject = bytes.Clone(r.domain), bytes.Clone(r.scope), bytes.Clone(r.subject)
	r.action, r.owner, r.digest = bytes.Clone(r.action), bytes.Clone(r.owner), bytes.Clone(r.digest)
	r.nonce = bytes.Clone(r.nonce)
	return r
}

// scopedNonceSources names, per class, the authoritative nonce its
// certificates must carry (Part A L1234; owner entry 50 on entry 18 D-3; the
// review evidence/sp2_78_nonce_conformance_z3_20261129). A class is entered
// here only with an approved source; until then its consumer supplies no
// nonce and the class is not to be given a production reader. The table of
// all classes with their candidate sources is in the SP2-78 notes.
// Owner181 holder formats #16b (H12): only the experimental CDA/FCA
// holder decision writer has an approved native committed predecessor nonce.
// The optional IRA writer and all other classes retain their previous rules.
const scopedHolderPredecessorNonce = "native committed holder predecessor version"

var scopedNonceSources = map[scopedAuthorityUse]string{
	scopedDecisionWriter: scopedHolderPredecessorNonce,
}

type scopedAuthoritySet struct {
	id, hash, predecessor                  []byte
	version, predecessorVersion, threshold uint64
	members                                [][]byte
}

type scopedAuthorityRequirement struct {
	role, kind string
	source     int
}

type scopedAuthorityProof struct {
	requirement      scopedAuthorityRequirement
	id, hash         []byte
	version          uint64
	notBefore, until HeaderMilliseconds
	indices          []uint64
	signatures       [][]byte
}

// The reader is a mandatory, read-only owner dependency. It must resolve an
// authenticated immutable view at the exact evaluated native context. Neither
// requester keys nor a default/root/off-chain lookup can supply that view.
// The signed bytes are not the reader's: scopedAuthorityCertificate builds the
// one canonical certificate body (SP2-78) from the complete request, the exact
// role/kind/reference, the resolved set and the certificate window. The real
// native owner must guard callbacks with its existing T04/read boundary and
// serialize authority checks with the actual effect.
type scopedAuthorityReader interface {
	ReadScopedAuthority(scopedAuthorityRequest) (scopedAuthorityView, error)
	IsInterfaceNil() bool
}

// EXPERIMENTAL certificate form of the scoped authority check: operation
// domain and certificate version of the SP2-78 contract. Not a released format.
const (
	scopedAuthorityCertificateOperation = "DRWA/SCOPED_AUTHORITY/experimental1"
	scopedAuthorityCertificateVersion   = 1
)

// scopedAuthorityCertificate returns the canonical body one authority set
// signs for one requirement of one request. Purpose is the signing role; the
// operation kind carries use, phase, certificate kind, reference source,
// request purpose, locus, target shard, action and owner; the subject is the
// request subject; the payload is the request's body commitment; the nonce is
// the request's nonce, the value the operation's owning state gives (empty
// for a class without an approved nonce, see scopedNonceSources).
func scopedAuthorityCertificate(codec *registrationRecords, r scopedAuthorityRequest, p scopedAuthorityProof, set scopedAuthoritySet) ([]byte, error) {
	if codec == nil {
		return nil, errInvalidAuthoritySignatures
	}
	number := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	kind, err := codec.frameBatch(true, number(uint32(r.use)), number(uint32(r.phase)), []byte(p.requirement.kind),
		number(uint32(p.requirement.source)), []byte(r.purpose), number(r.locus), number(r.targetShard), r.action, r.owner)
	if err != nil {
		return nil, errInvalidAuthoritySignatures
	}
	raw, err := encodeCertificateBody(codec, certificateBody{network: r.domain, operation: []byte(scopedAuthorityCertificateOperation),
		version: scopedAuthorityCertificateVersion, purpose: []byte(p.requirement.role), scope: r.scope, subjects: [][]byte{r.subject},
		kind: kind, payload: r.digest, setID: set.id, setHash: set.hash, setVersion: set.version,
		predecessor: set.predecessor, predecessorVersion: set.predecessorVersion, notBefore: p.notBefore, until: p.until,
		nonce: r.nonce})
	if err != nil {
		return nil, errInvalidAuthoritySignatures
	}
	return raw, nil
}

type scopedAuthorityView struct {
	request                                  scopedAuthorityRequest
	time                                     *HeaderTimeContext
	current, bound, proposed, frozenProposed map[string]scopedAuthoritySet
	plane, status, activation, intent, lrc   string
	highImpact, preToken                     bool
	targetRole, providerRole, claim          string
	lostRoles                                []string
	activeOwner, authorization, frozenPolicy []byte
	irreversibleAdmin, targetCurrent         []byte
	noTargetMutation                         []byte
	permissions                              [][]byte
	nativeAuthentication, nativeIssuerKey    []byte
	window                                   *governedActionWindow
	// R01/R03/R08/R10 are decoded, authenticated reader premises, not native
	// wire forms or defaults. Their real readers remain separately unadmitted.
	scopeAppointment            *scopedAppointmentContext
	nativeActor, issuerIdentity []byte
	memberRule                  scopedProgrammeMemberRule
	reconciliationEnabled       bool
	bootstrapIndependent        *scopedBootstrapIndependentBinding
	writer                      *scopedWriterContext
	arm                         *scopedArmContext
	// SYNTHETIC, qualification only (owner answer A-1, 27 November 2026).
	syntheticClaim *scopedSyntheticClaimEvidence
	// adoptedPossession is the scope-appointment row's ADOPTED evidence, and
	// that row's only (owner decision 114 item 3 part 2: "The proofs the
	// writer already verifies are adopted as the evidence for this row,
	// experimental and for initial synthetic qualification only."): for one
	// proposed role, it verifies that role's install-form possession proof -
	// the proof the enrolment's writer verifies (verifyInitialPossession) -
	// for the set the view presents. A view that carries it is given no
	// certificate of this table's grammar; a view of any other use that
	// carries it is refused. Without it the row takes its own certificates,
	// as SP2-27 adopted it.
	adoptedPossession func(role string, set scopedAuthoritySet) error
}

// scopedSyntheticClaimEvidence is a SYNTHETIC qualification premise. It lets
// the adopted P09 alternatives be exercised on the bound synthetic rosters and
// is not a rule for real loss or compromise claims: which evidence is
// admissible, who produces it, how it is verified natively and how it is
// challenged stay OPEN (policy row R09, A1384, A1629-1631). The premise is a
// decoded reader statement bound to the exact claim, lost roles, request and
// frozen cancellation policy. No native reader produces it.
type scopedSyntheticClaimEvidence struct {
	claim                                         string
	lostRoles                                     []string
	domain, scope, subject, action, owner, digest []byte
	frozenPolicy                                  []byte
}

// Only the exact bound synthetic SP2-03 programme rosters may select this
// R10 choice. A real/stronger/cold profile must supply its own authenticated
// representation and rejection oracle; zero and every other choice deny.
type scopedProgrammeMemberRule int

const scopedSyntheticThresholdOnly scopedProgrammeMemberRule = 1

type scopedAppointmentContext struct {
	owner, scope, domain []byte
	unappointed          bool
}
type scopedWriterContext struct {
	subject, digest, ceb, currentCEB []byte
}
type scopedArmContext struct {
	use                   scopedAuthorityUse
	action, owner, digest []byte
	targetShard           uint32
}

func scopedAppointmentAllowed(r scopedAuthorityRequest, v scopedAuthorityView) bool {
	c := v.scopeAppointment
	if c == nil || len(c.owner) == 0 || !bytes.Equal(c.scope, r.scope) || !bytes.Equal(c.domain, r.domain) ||
		(len(v.issuerIdentity) != 0 && bytes.Equal(c.owner, v.issuerIdentity)) {
		return false
	}
	if r.use == scopedScopeAppointment {
		return v.preToken && c.unappointed && len(v.nativeAuthentication) != 0 && bytes.Equal(v.nativeActor, c.owner)
	}
	if c.unappointed || len(v.issuerIdentity) == 0 {
		return false
	}
	return r.use == scopedActivation || bytes.Equal(v.nativeActor, v.issuerIdentity)
}

// scopedOwnerActs is true only when the natively authenticated actor is the
// owner of the request's exact, already appointed scope (adopted R01 and P17).
func scopedOwnerActs(r scopedAuthorityRequest, v scopedAuthorityView) bool {
	c := v.scopeAppointment
	return c != nil && !c.unappointed && len(c.owner) != 0 && bytes.Equal(c.scope, r.scope) &&
		bytes.Equal(c.domain, r.domain) && bytes.Equal(v.nativeActor, c.owner)
}

// scopedSyntheticClaimAdmitted admits a claim only for the adopted P09
// pre-cutoff cancellation, only under the synthetic roster rule, and only with
// a synthetic premise that names exactly this claim, these lost roles, this
// request and the action's frozen cancellation policy. Every other operation
// with a claim or a lost role stays refused.
func scopedSyntheticClaimAdmitted(r scopedAuthorityRequest, v scopedAuthorityView) bool {
	e := v.syntheticClaim
	if e == nil || r.use != scopedCEBCancellation || v.memberRule != scopedSyntheticThresholdOnly ||
		(v.claim != "UNAVAILABLE" && v.claim != "COMPROMISED") || e.claim != v.claim ||
		len(v.lostRoles) == 0 || len(e.lostRoles) != len(v.lostRoles) || len(v.frozenPolicy) == 0 {
		return false
	}
	for i, role := range v.lostRoles {
		if e.lostRoles[i] != role {
			return false
		}
	}
	return bytes.Equal(e.domain, r.domain) && bytes.Equal(e.scope, r.scope) && bytes.Equal(e.subject, r.subject) &&
		bytes.Equal(e.action, r.action) && bytes.Equal(e.owner, r.owner) && bytes.Equal(e.digest, r.digest) &&
		bytes.Equal(e.frozenPolicy, v.frozenPolicy)
}

// scopedSyntheticRecoveryClaimAdmitted admits the claim of a programme
// recovery or of its protected admission only under the synthetic roster rule
// and only with a synthetic premise naming exactly this claim, these lost
// roles and this request. It is the same qualification-only premise as above
// (answer A-1). Which claim a recovery may carry is the plan's rule: only
// UNAVAILABLE (owner decision entry 43, D3).
func scopedSyntheticRecoveryClaimAdmitted(r scopedAuthorityRequest, v scopedAuthorityView) bool {
	e := v.syntheticClaim
	if e == nil || (r.use != scopedProtectedAdmission && r.use != scopedProgrammeRecovery) ||
		v.memberRule != scopedSyntheticThresholdOnly || e.claim != v.claim ||
		len(v.lostRoles) == 0 || len(e.lostRoles) != len(v.lostRoles) {
		return false
	}
	for i, role := range v.lostRoles {
		if e.lostRoles[i] != role {
			return false
		}
	}
	return bytes.Equal(e.domain, r.domain) && bytes.Equal(e.scope, r.scope) && bytes.Equal(e.subject, r.subject) &&
		bytes.Equal(e.action, r.action) && bytes.Equal(e.owner, r.owner) && bytes.Equal(e.digest, r.digest)
}

// scopedRecoveryRow is one row of the protected-recovery matrix: who proposes,
// which pre-established role gives the independent admission, and the
// execution floor. Rows M19-M22 of the owner's approval of 8 October 2026
// (archived ledger line 40), adopted for SP2-28 by decision entry 43, D1.
// Floors: A1367-1370. The same fixed mapping for every request; no pool.
type scopedRecoveryRow struct {
	proposer, admission string
	execution           []string
}

func scopedRecoveryRowFor(lostRoles []string, highImpact bool) (scopedRecoveryRow, error) {
	missing := make(map[string]bool, len(lostRoles))
	for _, role := range lostRoles {
		if missing[role] {
			return scopedRecoveryRow{}, errInvalidAuthoritySignatures
		}
		missing[role] = true
	}
	switch {
	case len(missing) == 1 && missing[scopedPA]:
		return scopedRecoveryRow{scopedPR, scopedSA, []string{scopedPR, scopedSA, scopedATA}}, nil
	case len(missing) == 1 && missing[scopedPR]:
		return scopedRecoveryRow{scopedPA, scopedSA, []string{scopedPA, scopedSA, scopedATA}}, nil
	case len(missing) == 2 && missing[scopedPA] && missing[scopedPR]:
		return scopedRecoveryRow{scopedSA, scopedATA, []string{scopedSA, scopedATA, scopedEA}}, nil
	case len(missing) != 1:
		return scopedRecoveryRow{}, errInvalidAuthoritySignatures
	}
	// One role other than PA and PR. The admission lineage authority and
	// roles this code does not know are not subjects (entry 43, D4).
	row := scopedRecoveryRow{proposer: scopedPR, admission: scopedPA}
	switch target := lostRoles[0]; target {
	case scopedSA:
		row.execution = []string{scopedPR, scopedPA, scopedATA}
		if highImpact {
			row.execution = append(row.execution, scopedEA)
		}
	case scopedATA:
		row.execution = []string{scopedPR, scopedPA, scopedSA}
		if highImpact {
			row.execution = append(row.execution, scopedEA)
		}
	case scopedEA, scopedCDA, scopedFCA, scopedIRA:
		row.execution = []string{scopedPR, scopedPA, scopedSA}
		if highImpact {
			row.execution = append(row.execution, scopedATA)
		}
	default:
		return scopedRecoveryRow{}, errInvalidAuthoritySignatures
	}
	return row, nil
}

// scopedIndependentPairs lists the role pairs that sign together in at least
// one adopted row (P01-P17, the P09 alternatives, R03). The list is derived
// from those rows, not quoted from an approved document; the owner confirmed
// enforcing it at installation and rotation (answer D-03, 27 November 2026).
// A1180-1182 requires distinct set identifiers and disjoint keys for each such
// pair "at enrollment, first reference, installation, rotation and use".
var scopedIndependentPairs = [][2]string{
	{scopedIPAA, scopedPR}, {scopedIPAA, scopedPA}, {scopedIPAA, scopedATA},
	{scopedPA, scopedPR}, {scopedPA, scopedATA}, {scopedPR, scopedATA},
	{scopedPA, scopedSA}, {scopedPR, scopedSA}, {scopedATA, scopedSA},
	{scopedSA, scopedEA}, {scopedATA, scopedEA},
	{scopedCDA, scopedFCA}, {scopedCDA, scopedIRA}, {scopedFCA, scopedIRA},
	// The high-impact recovery of the Supply or Administrative-Transfer
	// authority makes the Emergency authority sign with PA and PR
	// (owner decision entry 43, D5).
	{scopedPA, scopedEA}, {scopedPR, scopedEA},
}

// scopedSuccessorIndependent checks a set that an operation installs (a
// proposed or frozen proposed version) against the installed set of every role
// it is paired with, whether or not the operation's own class names that role.
// A started action is checked against the sets bound to it and against the
// sets current now. A paired role that has no installed set has nothing to share.
func scopedSuccessorIndependent(v scopedAuthorityView, binding scopedAuthorityRequirement, s scopedAuthoritySet, memberLimit uint64) bool {
	installed := []map[string]scopedAuthoritySet{v.current}
	if binding.source == scopedFrozenProposed {
		installed = append(installed, v.bound)
	}
	for _, pair := range scopedIndependentPairs {
		other := pair[1]
		if pair[1] == binding.role {
			other = pair[0]
		} else if pair[0] != binding.role {
			continue
		}
		for _, sets := range installed {
			peer, exists := sets[other]
			if !exists {
				continue
			}
			if uint64(len(peer.members)) > memberLimit || validateProgrammeAuthorityIndependentPair(s.id, peer.id, s.members, peer.members) != nil {
				return false
			}
		}
	}
	return true
}

func scopedBusinessArmAllowed(r scopedAuthorityRequest, v scopedAuthorityView) bool {
	if r.use != scopedCEBChange && r.use != scopedRoleRotation && r.use != scopedRetirement {
		return false
	}
	c := v.arm
	return c != nil && c.use == r.use && c.targetShard == r.targetShard && r.targetShard != core.MetachainShardId &&
		bytes.Equal(c.action, r.action) && bytes.Equal(c.owner, r.owner) && bytes.Equal(c.digest, r.digest)
}

type scopedAuthorityLimits struct {
	members, proofs, bytes uint64
	lifetime               HeaderMilliseconds
}

// scopedCancellationRoles represents only the adopted CONDITIONAL P09 quorum
// relation. It does not adjudicate a loss/compromise claim. The consuming check
// below rejects every nonempty claim except under the synthetic qualification
// premise; the real claim-evidence policy remains OPEN.
func scopedCancellationRoles(v scopedAuthorityView) ([]string, error) {
	if v.claim == "" && len(v.lostRoles) == 0 {
		roles := []string{scopedPA, scopedPR}
		if v.highImpact {
			roles = append(roles, scopedATA)
		}
		return roles, nil
	}
	if v.claim != "UNAVAILABLE" && v.claim != "COMPROMISED" {
		return nil, errInvalidAuthoritySignatures
	}
	missing := make(map[string]bool)
	for _, role := range v.lostRoles {
		if missing[role] {
			return nil, errInvalidAuthoritySignatures
		}
		missing[role] = true
	}
	switch {
	case len(missing) == 1 && missing[scopedPA]:
		return []string{scopedPR, scopedSA, scopedATA}, nil
	case len(missing) == 1 && missing[scopedPR]:
		return []string{scopedPA, scopedSA, scopedATA}, nil
	case len(missing) == 2 && missing[scopedPA] && missing[scopedPR]:
		return []string{scopedSA, scopedATA, scopedEA}, nil
	case len(missing) == 1 && missing[scopedATA] && v.highImpact && v.targetRole == scopedATA:
		return []string{scopedPA, scopedPR, scopedSA}, nil
	default:
		return nil, errInvalidAuthoritySignatures
	}
}

func scopedAuthorityPlan(r scopedAuthorityRequest, v scopedAuthorityView) (proofs, bindings []scopedAuthorityRequirement, err error) {
	add := func(role, kind string, source int) {
		bindings = append(bindings, scopedAuthorityRequirement{role, kind, source})
	}
	business := false
	if len(r.action) == 0 || len(r.owner) == 0 {
		return nil, nil, errInvalidAuthoritySignatures
	}
	if r.use != scopedAdministrativeTransfer && r.use != scopedATCancellation && r.use != scopedDecisionWriter && r.purpose != "" {
		return nil, nil, errInvalidAuthoritySignatures
	}
	independentRole, err := scopedBootstrapIndependentRole(r, v)
	if err != nil {
		return nil, nil, err
	}
	switch r.use {
	case scopedScopeAppointment:
		// The enrolment's form, EXPERIMENTAL, initial synthetic qualification
		// only (owner decisions 98 (a) and 114 item 3): the appointment genesis
		// committed for the scope's owner and programme. Part 1: "The
		// independent set is the Program Recovery Authority of the table." -
		// the proposed scopedPR is the appointment's independent set. Part 2:
		// "The proofs the writer already verifies are adopted as the evidence
		// for this row" - when the view carries view.adoptedPossession, each
		// "possession" below is the install-form possession proof of that set,
		// verified through it, and no certificate of this table's grammar is
		// taken. Without it, the row's own certificates (SP2-27).
		if r.phase != scopedDirect || !scopedAppointmentAllowed(r, v) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedIPAA, "possession", scopedProposed)
		add(independentRole, "possession", scopedProposed)
	case scopedIntent, scopedRegistration:
		if r.phase != scopedDirect || v.intent != "OPEN" || len(v.nativeAuthentication) == 0 || len(v.nativeIssuerKey) == 0 || !scopedAppointmentAllowed(r, v) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedIPAA, "admission", scopedCurrent)
		add(independentRole, "approval", scopedCurrent)
		add(scopedPA, "possession", scopedProposed)
	case scopedActivation:
		if r.phase != scopedDirect || v.activation != "BootstrapDeny" || v.intent != "CONSUMED" || !scopedAppointmentAllowed(r, v) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedIPAA, "admission", scopedCurrent)
		add(scopedPA, "approval", scopedProposed)
		add(independentRole, "approval", scopedCurrent)
		if v.highImpact {
			add(scopedATA, "approval", scopedCurrent)
		}
	case scopedUnusedIntentCancellation, scopedAdmissionWithdrawal:
		if r.phase != scopedDirect || r.use == scopedUnusedIntentCancellation && v.intent != "OPEN" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		kind := "withdrawal"
		if r.use == scopedUnusedIntentCancellation {
			kind = "cancellation"
		}
		add(scopedIPAA, kind, scopedCurrent)
	case scopedRegisteredCancellation:
		if r.phase != scopedDirect || v.activation != "BootstrapDeny" || v.intent != "CONSUMED" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedPA, "cancellation", scopedProposed)
		add(independentRole, "cancellation", scopedCurrent)
	case scopedCEBChange, scopedCapIncrease, scopedRoleRotation, scopedRetirement:
		business = true
		add(scopedPA, "approval", scopedCurrent)
		add(scopedPR, "approval", scopedCurrent)
		if v.highImpact {
			add(scopedATA, "approval", scopedCurrent)
		}
		if r.use == scopedCapIncrease {
			add(scopedSA, "cap", scopedCurrent)
		}
		if r.use == scopedRoleRotation {
			if v.targetRole == "" || v.targetRole == scopedIPAA {
				return nil, nil, errInvalidAuthoritySignatures
			}
			add(v.targetRole, "predecessor", scopedCurrent)
			add(v.targetRole, "possession", scopedProposed)
		}
	case scopedCEBCancellation:
		if r.phase != scopedCancel || (v.status != "PROPOSED" && v.status != "EXECUTABLE" && v.status != "IN_PROGRESS") ||
			len(v.frozenPolicy) == 0 || len(v.noTargetMutation) == 0 || len(v.irreversibleAdmin) != 0 || len(v.targetCurrent) != 0 || len(v.permissions) != 0 ||
			(v.status == "IN_PROGRESS" && !bytes.Equal(v.activeOwner, r.owner)) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		roles, e := scopedCancellationRoles(v)
		if e != nil {
			return nil, nil, e
		}
		for _, role := range roles {
			add(role, "cancellation", scopedBound)
		}
	case scopedAdministrativeTransfer, scopedATCancellation:
		if r.purpose != "HOLDER_RECOVERY" && r.purpose != "REDEMPTION" && r.purpose != "EXTERNAL_ORDER" && r.purpose != "PROGRAM_WIND_DOWN" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		if v.lrc == "REQUALIFYING" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		kind := "approval"
		if r.use == scopedATCancellation {
			if r.phase != scopedCancel || v.status != "PROPOSED" {
				return nil, nil, errInvalidAuthoritySignatures
			}
			kind = "cancellation"
		} else {
			business = true
		}
		add(scopedPA, kind, scopedCurrent)
		add(scopedATA, kind, scopedCurrent)
		if r.purpose == "EXTERNAL_ORDER" || r.purpose == "PROGRAM_WIND_DOWN" {
			add(scopedPR, kind, scopedCurrent)
		}
	case scopedRetirementSeal, scopedRetirementCommit, scopedTerminalBurn:
		if r.phase != scopedDirect || v.status != "IN_PROGRESS" || !bytes.Equal(v.activeOwner, r.owner) || len(v.authorization) == 0 {
			return nil, nil, errInvalidAuthoritySignatures
		}
		want := "WIND_DOWN"
		if r.use == scopedRetirementCommit {
			want = "WIND_DOWN_SEALED"
		}
		if v.lrc != want {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedPA, "request", scopedCurrent)
		if r.use == scopedTerminalBurn {
			add(scopedSA, "burn", scopedCurrent)
		}
	case scopedEmergencyAdd, scopedEmergencyRelease:
		if r.phase != scopedDirect || v.lrc == "WIND_DOWN_SEALED" || v.lrc == "RETIRED" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		if r.use == scopedEmergencyAdd {
			add(scopedEA, "add", scopedCurrent)
		} else {
			add(scopedPA, "release", scopedCurrent)
			add(scopedPR, "release", scopedCurrent)
			if v.highImpact {
				add(scopedATA, "release", scopedCurrent)
			}
		}
	case scopedProviderBinding:
		if v.providerRole == "" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		if v.preToken {
			// Adopted P17 names the lawful scope owner. Since R01 the view
			// identifies that owner; any other authenticated actor is refused.
			if r.phase != scopedDirect || len(v.nativeAuthentication) == 0 || !scopedOwnerActs(r, v) {
				return nil, nil, errInvalidAuthoritySignatures
			}
			add(scopedIPAA, "delegation", scopedCurrent)
			add(scopedPR, "delegation", scopedCurrent)
		} else {
			business = true
			add(scopedPA, "approval", scopedCurrent)
			add(scopedPR, "approval", scopedCurrent)
			if v.highImpact {
				add(scopedATA, "approval", scopedCurrent)
			}
		}
		add(v.providerRole, "predecessor", scopedCurrent)
		add(v.providerRole, "possession", scopedProposed)
	case scopedDecisionWriter:
		c := v.writer
		if r.phase != scopedDirect || c == nil || !bytes.Equal(c.subject, r.subject) || !bytes.Equal(c.digest, r.digest) ||
			len(c.ceb) == 0 || !bytes.Equal(c.ceb, c.currentCEB) ||
			(r.purpose != scopedCDA && r.purpose != scopedFCA && !(r.purpose == scopedIRA && v.reconciliationEnabled)) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedCDA, "writer", scopedCurrent)
		add(scopedFCA, "writer", scopedCurrent)
		if v.reconciliationEnabled {
			add(scopedIRA, "writer", scopedCurrent)
		}
		return []scopedAuthorityRequirement{{r.purpose, "writer", scopedCurrent}}, bindings, nil
	case scopedAdmissionDecisionRecord:
		// The EXPERIMENTAL row of owner decision 114 item 4 (initial synthetic
		// qualification only): the programme's current admission set alone, by
		// one certificate of kind "admission". The scope appointed; the
		// natively authenticated actor the issuer whose decision it is (owner
		// decision 102 answer 2, issuer only). scopedAppointmentAllowed refuses
		// an issuer that is the scope's owner (owner decision 101 (a), case 1);
		// the bindings check below refuses an issuer whose key is a member of
		// the admission set (case 3). These check key equality and membership
		// only; they do NOT establish that the persons behind the keys are
		// independent (entry 101).
		if r.phase != scopedDirect || len(v.nativeAuthentication) == 0 || len(v.nativeIssuerKey) == 0 || !scopedAppointmentAllowed(r, v) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedIPAA, "admission", scopedCurrent)
	case scopedSetupSeal, scopedSetupOpen:
		// A Program Administration control operation of an activated token:
		// the seal from SETUP, the open from SETUP_SEALED. The current set
		// alone; no admission, recovery or further role is part of it. That
		// the current CEB is unchanged and the open is qualified is the
		// lifecycle owner's check, not this plan's.
		from := "SETUP"
		if r.use == scopedSetupOpen {
			from = "SETUP_SEALED"
		}
		if r.phase != scopedDirect || v.activation != "Active" || v.lrc != from {
			return nil, nil, errInvalidAuthoritySignatures
		}
		add(scopedPA, "approval", scopedCurrent)
	case scopedProtectedAdmission, scopedProgrammeRecovery:
		if v.claim != "UNAVAILABLE" || v.lrc == "RETIRED" {
			return nil, nil, errInvalidAuthoritySignatures
		}
		row, e := scopedRecoveryRowFor(v.lostRoles, v.highImpact)
		if e != nil {
			return nil, nil, e
		}
		switch {
		case r.use == scopedProtectedAdmission && r.phase == scopedDirect && v.status == "":
			// One certificate of the row's admission role. The proposer and the
			// targets are bound so that its set and keys are distinct from theirs.
			add(row.admission, "admission", scopedCurrent)
			proofs = append(proofs, bindings...)
			add(row.proposer, "proposal", scopedCurrent)
		case r.use == scopedProgrammeRecovery && r.phase == scopedPropose && v.status == "":
			add(row.proposer, "proposal", scopedCurrent)
			proofs = append(proofs, bindings...)
		case r.use == scopedProgrammeRecovery && r.phase == scopedAuthorize && (v.status == "PROPOSED" || v.status == "EXECUTABLE"):
			// The execution floor. An admission certificate is another use and
			// another kind and fills no slot here.
			for _, role := range row.execution {
				add(role, "recovery", scopedCurrent)
			}
			proofs = append(proofs, bindings...)
		default:
			// Start, arm, drive and cancellation of a recovery belong to the
			// recovery consumer (SP2-55) and are not admitted here.
			return nil, nil, errInvalidAuthoritySignatures
		}
		for _, role := range v.lostRoles {
			add(role, "target", scopedCurrent)
		}
		return proofs, bindings, nil
	default:
		return nil, nil, errInvalidAuthoritySignatures
	}
	proofs = append(proofs, bindings...)
	if !business {
		return proofs, bindings, nil
	}
	// Adopted P16 names proposal, start and driver for P06/P07/P12 actions.
	// No adopted row states them for a cap increase (P08) or an administrative
	// transfer (P10, whose PA arm is stated). The owner admitted the five
	// cells on 28 November 2026 (decision entry 9, point 9c): PA proposal, PA
	// start and unsigned drive of a cap increase; PA proposal and unsigned
	// drive of an administrative transfer. Same standing as P01-P17: synthetic
	// qualification only. A transfer is armed, never started.
	switch r.phase {
	case scopedPropose:
		proofs = []scopedAuthorityRequirement{{scopedPA, "proposal", scopedCurrent}}
	case scopedAuthorize:
		// Existing GAS also revalidates an exact EXECUTABLE authorization as
		// an idempotent no-write call (governedActionRecords.go transition).
		if v.status != "PROPOSED" && v.status != "EXECUTABLE" {
			return nil, nil, errInvalidAuthoritySignatures
		}
	case scopedStart, scopedArm:
		if v.status != "EXECUTABLE" || len(v.authorization) == 0 ||
			(len(v.activeOwner) != 0 && !bytes.Equal(v.activeOwner, r.owner)) ||
			(r.phase == scopedStart && r.use == scopedAdministrativeTransfer) ||
			(r.phase == scopedArm && r.use != scopedAdministrativeTransfer && !scopedBusinessArmAllowed(r, v)) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		kind := "start"
		if r.phase == scopedArm {
			kind = "arm"
		}
		proofs = []scopedAuthorityRequirement{{scopedPA, kind, scopedCurrent}}
	case scopedDrive:
		if v.status != "IN_PROGRESS" || len(v.authorization) == 0 || !bytes.Equal(v.activeOwner, r.owner) {
			return nil, nil, errInvalidAuthoritySignatures
		}
		proofs = nil
		for i := range bindings {
			if bindings[i].source == scopedProposed {
				bindings[i].source = scopedFrozenProposed
			} else {
				bindings[i].source = scopedBound
			}
		}
	default:
		return nil, nil, errInvalidAuthoritySignatures
	}
	return proofs, bindings, nil
}

func scopedAuthorityReference(v scopedAuthorityView, r scopedAuthorityRequirement) (scopedAuthoritySet, bool) {
	switch r.source {
	case scopedCurrent:
		s, ok := v.current[r.role]
		return s, ok
	case scopedBound:
		s, ok := v.bound[r.role]
		return s, ok
	case scopedProposed:
		s, ok := v.proposed[r.role]
		return s, ok
	case scopedFrozenProposed:
		s, ok := v.frozenProposed[r.role]
		return s, ok
	default:
		return scopedAuthoritySet{}, false
	}
}

// verifyScopedAuthority consumes the adopted purpose/phase policy and native
// threshold proofs. A nil result proves ONLY that scoped check in the supplied
// trusted view. It is not native effect admission, canonical evidence, claim
// eligibility, funding, accounting, cancellation serialization or a state write.
// No real claim, real mandatory-member condition or technical cell gets a
// default; a claim passes only under the labelled synthetic premise.
//
// The check owns its time source (owner decision SP2-24 D-3): it runs inside
// the source's current evaluated-header context, and the reader's view must
// carry that same context. A view with the live context of another clock is
// refused, as is every use outside the block that issued the context.
func verifyScopedAuthority(source HeaderTimeSource, codec *registrationRecords, reader scopedAuthorityReader, request scopedAuthorityRequest, proofs []scopedAuthorityProof, limits scopedAuthorityLimits) error {
	if check.IfNil(source) || codec == nil || check.IfNil(reader) {
		return errInvalidAuthoritySignatures
	}
	context, err := source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	_, err = withHeaderTime(source, context, func() (*vmcommon.VMOutput, error) {
		return nil, verifyScopedAuthorityAt(context, codec, reader, request, proofs, limits)
	})
	return err
}

func verifyScopedAuthorityAt(context *HeaderTimeContext, codec *registrationRecords, reader scopedAuthorityReader, request scopedAuthorityRequest, proofs []scopedAuthorityProof, limits scopedAuthorityLimits) error {
	return verifyScopedAuthorityAtPlane(context, codec, reader, request, proofs, limits, "NORMAL")
}

// Only SP2-54's stable additive deny may use the independently read
// Fail-Safe plane. All existing callers keep the exact Normal requirement.
func verifyScopedAuthorityAtPlane(context *HeaderTimeContext, codec *registrationRecords, reader scopedAuthorityReader, request scopedAuthorityRequest, proofs []scopedAuthorityProof, limits scopedAuthorityLimits, plane string) error {
	if plane != "NORMAL" && !(plane == "FAIL_SAFE" && request.use == scopedEmergencyAdd) {
		return errInvalidAuthoritySignatures
	}

	if limits.members == 0 || limits.proofs == 0 || limits.bytes == 0 || limits.lifetime == 0 || uint64(len(proofs)) > limits.proofs {
		return errInvalidAuthoritySignatures
	}
	remaining := limits.bytes
	for _, field := range [][]byte{request.domain, request.scope, request.subject, request.action, request.owner, request.digest, []byte(request.purpose), request.nonce} {
		if uint64(len(field)) > remaining {
			return errInvalidAuthoritySignatures
		}
		remaining -= uint64(len(field))
	}
	if len(request.domain) == 0 || len(request.scope) == 0 || len(request.subject) == 0 || len(request.digest) == 0 {
		return errInvalidAuthoritySignatures
	}
	_, sourced := scopedNonceSources[request.use]
	if request.use == scopedDecisionWriter {
		// Owner181 covers the two holder decision classes only. An
		// optional reconciliation request is not a holder nonce source.
		sourced = sourced && (request.purpose == scopedCDA || request.purpose == scopedFCA)
		if sourced && len(request.nonce) != 8 {
			return errInvalidAuthoritySignatures
		}
	}
	if sourced != (len(request.nonce) != 0) {
		// A class with an approved nonce source never runs without the nonce,
		// and no other class carries a value nobody approved.
		return errInvalidAuthoritySignatures
	}
	r := request.clone()
	v, err := reader.ReadScopedAuthority(r.clone())
	if err != nil {
		return err
	}
	e := v.request
	if r.use != e.use || r.phase != e.phase || r.purpose != e.purpose || r.locus != e.locus || r.targetShard != e.targetShard ||
		!bytes.Equal(r.domain, e.domain) || !bytes.Equal(r.scope, e.scope) || !bytes.Equal(r.subject, e.subject) ||
		!bytes.Equal(r.action, e.action) || !bytes.Equal(r.owner, e.owner) || !bytes.Equal(r.digest, e.digest) ||
		!bytes.Equal(r.nonce, e.nonce) || v.plane != plane ||
		v.time != context || v.memberRule != scopedSyntheticThresholdOnly {
		return errInvalidAuthoritySignatures
	}
	// The adopted evidence is the scope-appointment row's only (owner
	// decision 114 item 3 part 2): every other row refuses a view that
	// carries it.
	adopted := v.adoptedPossession != nil
	if adopted && r.use != scopedScopeAppointment {
		return errInvalidAuthoritySignatures
	}
	if (v.claim != "" || len(v.lostRoles) != 0 || v.syntheticClaim != nil) && !scopedSyntheticClaimAdmitted(r, v) &&
		!scopedSyntheticRecoveryClaimAdmitted(r, v) {
		return errInvalidAuthoritySignatures
	}
	_, locus := v.time.HeaderIdentity()
	if locus != r.locus {
		return errInvalidAuthoritySignatures
	}
	required, bindings, err := scopedAuthorityPlan(r, v)
	if err != nil {
		return err
	}
	if r.phase == scopedAuthorize || r.phase == scopedStart || r.phase == scopedArm {
		if err = v.window.mayStart(v.time); err != nil {
			return err
		}
	}
	// mayStart takes its own lease. Acquire our lasting lease afterwards:
	// recursively taking an RWMutex read lock can deadlock behind Reset.
	// The same still-active capability necessarily has the same time coordinate.
	at, _, release, err := v.time.Lease()
	if err != nil {
		return err
	}
	defer release()
	// With the adopted evidence, no proof of this grammar is taken.
	if adopted && len(proofs) != 0 {
		return errInvalidAuthoritySignatures
	}
	if !adopted && len(proofs) != len(required) {
		return errInvalidAuthoritySignatures
	}
	// Resolve the complete class bundle even when the phase needs only PA's
	// proposal/start/arm proof. Merely EXECUTABLE work cannot grandfather keys.
	for i, binding := range bindings {
		s, ok := scopedAuthorityReference(v, binding)
		if !ok || len(s.id) == 0 || len(s.hash) == 0 || uint64(len(s.members)) > limits.members || validateProgrammeAuthorityThreshold(uint64(len(s.members)), s.threshold) != nil {
			return errInvalidAuthoritySignatures
		}
		if r.phase == scopedAuthorize || r.phase == scopedStart || r.phase == scopedArm || r.use == scopedCEBCancellation {
			old, exists := v.bound[binding.role]
			if binding.source == scopedBound {
				old, exists = v.current[binding.role]
			}
			if binding.source != scopedProposed && (!exists || old.version != s.version || !bytes.Equal(old.id, s.id) || !bytes.Equal(old.hash, s.hash)) {
				return errInvalidAuthoritySignatures
			}
		}
		if binding.source == scopedProposed && binding.kind == "possession" && (r.use == scopedRoleRotation || r.use == scopedProviderBinding) {
			old, exists := v.current[binding.role]
			if !exists || !bytes.Equal(old.id, s.id) || s.version <= old.version || !bytes.Equal(s.predecessor, old.hash) || s.predecessorVersion != old.version || bytes.Equal(s.hash, old.hash) {
				return errInvalidAuthoritySignatures
			}
		}
		if (binding.source == scopedProposed || binding.source == scopedFrozenProposed) && !scopedSuccessorIndependent(v, binding, s, limits.members) {
			return errInvalidAuthoritySignatures
		}
		for _, other := range bindings[:i] {
			if binding.role == other.role {
				continue
			} // same role/purposes count once
			peer, _ := scopedAuthorityReference(v, other)
			if validateProgrammeAuthorityIndependentPair(s.id, peer.id, s.members, peer.members) != nil {
				return errInvalidAuthoritySignatures
			}
		}
		// Owner decision 101 (a), case 3, at the admission (scopedAdmissionDecisionRecord)
		// as at the intent and the registration.
		if (r.use == scopedIntent || r.use == scopedRegistration || r.use == scopedAdmissionDecisionRecord) && binding.role == scopedIPAA {
			for _, key := range s.members {
				if bytes.Equal(key, v.nativeIssuerKey) {
					return errInvalidAuthoritySignatures
				}
			}
		}
	}
	if adopted {
		for _, want := range required {
			s, ok := scopedAuthorityReference(v, want)
			if !ok || want.kind != "possession" || want.source != scopedProposed {
				return errInvalidAuthoritySignatures
			}
			if err = v.adoptedPossession(want.role, s); err != nil {
				return err
			}
		}
		return nil
	}
	seen := make(map[scopedAuthorityRequirement]bool)
	for _, proof := range proofs {
		found := false
		for _, want := range required {
			found = found || proof.requirement == want
		}
		if !found || seen[proof.requirement] {
			return errInvalidAuthoritySignatures
		}
		seen[proof.requirement] = true
		s, ok := scopedAuthorityReference(v, proof.requirement)
		if !ok || proof.version != s.version || !bytes.Equal(proof.id, s.id) || !bytes.Equal(proof.hash, s.hash) ||
			proof.until < proof.notBefore || proof.until-proof.notBefore > limits.lifetime || at < proof.notBefore || at > proof.until {
			return errInvalidAuthoritySignatures
		}
		raw, bodyErr := scopedAuthorityCertificate(codec, r, proof, s)
		if bodyErr != nil {
			return bodyErr
		}
		digest := codec.hasher.Compute(string(raw))
		if err = verifyProgrammeAuthoritySignatures("ED25519_M_OF_N", s.threshold, s.members, proof.indices, proof.signatures, bytes.Clone(digest), limits.members, limits.bytes); err != nil {
			return err
		}
	}
	return nil
}

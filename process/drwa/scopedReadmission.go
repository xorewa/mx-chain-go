package drwa

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental versioned F04 component (OC1–OC7). It is deliberately not
// installed by the legacy admission operation: the native finality/history
// producer, assessed competent purpose authority, measured profile and
// versioned intent/registration/activation consumers must first be admitted.
// Legacy opaque decision versions and permanent standing/tombstones are never
// reinterpreted or reset.
type scopedReadmissionDecision struct {
	owner, program, issuer, commitment, authority, predecessor []byte
	generation, ordinal                                        uint64
	validUntil                                                 HeaderMilliseconds
}

type scopedReadmissionHead struct {
	generation, ordinal uint64
	id                  []byte
	withdrawn           bool
}

// A native owner verifies the exact predecessor and versioned history at the
// executing context, including the canonical withdrawal and absence of any
// intervening successor. Merely seeing a local tombstone or no head is not
// sufficient. The owner must establish the link from final history to the
// executing block; no caller-selected final coordinate is accepted here.
type scopedReadmissionHistory interface {
	VerifyReadmissionHistory(context *HeaderTimeContext, scope, issuer []byte, predecessor scopedReadmissionHead, legacy bool) error
	IsInterfaceNil() bool
}

// Native authorization is a separate dependency. Each call must authenticate
// the exact bounded body/purpose and current lawful scope authority. For
// READMISSION the second producer must be the assessed competent independent
// scope authority (OC2); no role is inferred from enrolment or recovery.
type scopedReadmissionAuthorities interface {
	ReadAdmissionAuthority(context *HeaderTimeContext, scope, issuer []byte) (scopedAuthoritySet, []byte, error)
	ReadCompetentReadmissionCoapproval(context *HeaderTimeContext, scope, issuer []byte) (scopedAuthoritySet, error)
	IsInterfaceNil() bool
}

type scopedReadmissionProof struct {
	raw        []byte
	indices    []uint64
	signatures [][]byte
}

type scopedReadmissionEvidence struct {
	admission, coapproval scopedReadmissionProof
}

const scopedReadmissionPurpose = "READMISSION"
const scopedReadmissionSuccessorPurpose = "ADMISSION_SUCCESSOR"
const scopedReadmissionWithdrawPurpose = "WITHDRAW"

func (s *scopedAdmissionRecords) readmissionIdentity(d scopedReadmissionDecision) (scope, id, body []byte, err error) {
	scope, err = s.scope(d.owner, d.program)
	n := s.codec.hasher.Size()
	if err != nil || len(d.issuer) != len(d.owner) || d.generation == 0 || d.ordinal == 0 ||
		len(d.commitment) == 0 || len(d.authority) != n || len(d.predecessor) != n {
		return nil, nil, nil, errScopedAdmission
	}
	g, o := certificateNumber(d.generation), certificateNumber(d.ordinal)
	id, err = s.digest("VERSIONED_DECISION_V1", scope, d.issuer, g, o)
	if err != nil {
		return nil, nil, nil, err
	}
	body, err = s.codec.frame([]byte("SCOPED_ADMISSION_V1"), scope, d.issuer, g, o, d.predecessor, d.commitment, d.authority, certificateNumber(uint64(d.validUntil)))
	return
}

func (s *scopedAdmissionRecords) readmissionHeadKey(scope, issuer []byte) ([]byte, error) {
	id, err := s.digest("VERSIONED_STANDING_V1", scope, issuer)
	if err != nil {
		return nil, err
	}
	return s.key("standingV1", id), nil
}

func (s *scopedAdmissionRecords) encodeReadmissionHead(h scopedReadmissionHead) []byte {
	raw := binary.BigEndian.AppendUint64(nil, h.generation)
	raw = binary.BigEndian.AppendUint64(raw, h.ordinal)
	raw = append(raw, h.id...)
	if h.withdrawn {
		return append(raw, 1)
	}
	return append(raw, 0)
}

func (s *scopedAdmissionRecords) decodeReadmissionHead(raw []byte) (scopedReadmissionHead, error) {
	n := s.codec.hasher.Size()
	if len(raw) != 17+n || raw[16+n] > 1 {
		return scopedReadmissionHead{}, errScopedAdmission
	}
	h := scopedReadmissionHead{binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:]), bytes.Clone(raw[16 : 16+n]), raw[16+n] == 1}
	if h.generation == 0 || h.ordinal == 0 {
		return scopedReadmissionHead{}, errScopedAdmission
	}
	return h, nil
}

// All callers must hold the original owning read or write capability. The
// legacy standing must remain permanently ended even after a versioned success.
func (s *scopedAdmissionRecords) readmissionPredecessor(account state.UserAccountHandler, scope, issuer, predecessor []byte) (scopedReadmissionHead, bool, error) {
	standingKey, err := s.standingKey(scope, issuer)
	if err != nil {
		return scopedReadmissionHead{}, false, err
	}
	standing, _, err := account.RetrieveValue(standingKey)
	if err != nil || !bytes.Equal(standing, scopedStandingWithdrawn) {
		return scopedReadmissionHead{}, false, errScopedAdmission
	}
	key, err := s.readmissionHeadKey(scope, issuer)
	if err != nil {
		return scopedReadmissionHead{}, false, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return scopedReadmissionHead{}, false, err
	}
	if len(raw) == 0 {
		// An absent versioned head is NOT authorization to initialize: the
		// independent history owner must establish this legacy predecessor.
		stored, _, e := account.RetrieveValue(s.key("decision", predecessor))
		if e != nil {
			return scopedReadmissionHead{}, false, e
		}
		ended, _, e := account.RetrieveValue(s.key("withdrawn", predecessor))
		f, e2 := s.codec.unframe(stored, 6)
		if e != nil || e2 != nil || !bytes.Equal(stored, ended) || !bytes.Equal(f[0], scope) || !bytes.Equal(f[1], issuer) {
			return scopedReadmissionHead{}, false, errScopedAdmission
		}
		expected, e := s.digest("DECISION", scope, issuer, f[2])
		if e != nil || !bytes.Equal(expected, predecessor) {
			return scopedReadmissionHead{}, false, errScopedAdmission
		}
		return scopedReadmissionHead{id: bytes.Clone(predecessor), withdrawn: true}, true, nil
	}
	head, err := s.decodeReadmissionHead(raw)
	if err != nil || !bytes.Equal(head.id, predecessor) {
		return scopedReadmissionHead{}, false, errScopedAdmission
	}
	body, _, err := account.RetrieveValue(s.key("decisionV1", head.id))
	if err != nil {
		return scopedReadmissionHead{}, false, err
	}
	f, err := s.codec.unframe(body, 9)
	if err != nil || !bytes.Equal(f[0], []byte("SCOPED_ADMISSION_V1")) || !bytes.Equal(f[1], scope) || !bytes.Equal(f[2], issuer) ||
		!bytes.Equal(f[3], certificateNumber(head.generation)) || !bytes.Equal(f[4], certificateNumber(head.ordinal)) {
		return scopedReadmissionHead{}, false, errScopedAdmission
	}
	expected, err := s.digest("VERSIONED_DECISION_V1", scope, issuer, f[3], f[4])
	if err != nil || !bytes.Equal(expected, head.id) {
		return scopedReadmissionHead{}, false, errScopedAdmission
	}
	tomb, _, err := account.RetrieveValue(s.key("withdrawnV1", head.id))
	if err != nil || head.withdrawn != (len(tomb) != 0) || (head.withdrawn && !bytes.Equal(body, tomb)) {
		return scopedReadmissionHead{}, false, errScopedAdmission
	}
	return head, false, nil
}

func readmissionNext(h scopedReadmissionHead, d scopedReadmissionDecision) (string, error) {
	if h.withdrawn {
		if h.generation == math.MaxUint64 || d.generation != h.generation+1 || d.ordinal != 1 {
			return "", errScopedAdmission
		}
		return scopedReadmissionPurpose, nil
	}
	if h.ordinal == math.MaxUint64 || d.generation != h.generation || d.ordinal != h.ordinal+1 {
		return "", errScopedAdmission
	}
	return scopedReadmissionSuccessorPurpose, nil
}

func (s *scopedAdmissionRecords) verifyReadmissionProof(scope, issuer, digest []byte, purpose, kind string,
	set scopedAuthoritySet, proof scopedReadmissionProof, limits certificateLimits) error {
	body := certificateBody{network: s.domain, operation: []byte("DRWA/SCOPED_READMISSION/experimental1"), version: 1, purpose: []byte(purpose),
		scope: scope, subjects: [][]byte{issuer}, kind: []byte(kind), payload: digest, setID: set.id, setHash: set.hash, setVersion: set.version,
		predecessor: set.predecessor, predecessorVersion: set.predecessorVersion}
	return verifyCertificate(s.codec, s.timeSource, body, proof.raw, set, proof.indices, proof.signatures, limits)
}

// prepareReadmission provides the same read-only and owned-write forms as
// prepareAdmit. The separate versioned record is not recognized by legacy
// consumers. No positive native route is installed until every consumer and
// the native history/authority owners are qualified.
func (s *scopedAdmissionRecords) prepareReadmission(context *HeaderTimeContext, actor []byte, d scopedReadmissionDecision,
	history scopedReadmissionHistory, authorities scopedReadmissionAuthorities, evidence scopedReadmissionEvidence,
	limits certificateLimits, apply bool) (func() (*vmcommon.VMOutput, error), error) {
	if check.IfNil(history) || check.IfNil(authorities) || !bytes.Equal(actor, d.issuer) || bytes.Equal(d.owner, actor) || initialQualificationCaller(actor) != nil {
		return nil, errScopedAdmission
	}
	at, epoch, err := scopedAdmissionTime(context)
	if err != nil || at > d.validUntil {
		return nil, errScopedAdmission
	}
	scope, id, body, err := s.readmissionIdentity(d)
	if err != nil {
		return nil, err
	}
	headKey, err := s.readmissionHeadKey(scope, d.issuer)
	if err != nil {
		return nil, err
	}
	return func() (*vmcommon.VMOutput, error) {
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		h, legacy, e := s.readmissionPredecessor(account, scope, d.issuer, d.predecessor)
		if e != nil {
			return nil, e
		}
		purpose, e := readmissionNext(h, d)
		if e != nil {
			return nil, e
		}
		current, e := s.admissionPurposeHead().read(account, scope)
		if e != nil || !bytes.Equal(current, d.authority) {
			return nil, errScopedAdmission
		}
		payload, e := s.digest(purpose, body)
		if e != nil {
			return nil, e
		}
		// Separate native owners: no caller-selected set, authority or receipt.
		e = s.verifyMandateState([][]byte{headKey, s.key("decisionV1", id), s.key("withdrawnV1", id)}, func() error {
			if e := history.VerifyReadmissionHistory(context, scope, d.issuer, h, legacy); e != nil {
				return e
			}
			admission, reference, e := authorities.ReadAdmissionAuthority(context, scope, d.issuer)
			if e != nil || !bytes.Equal(reference, current) {
				return errScopedAdmission
			}
			if containsReadmissionMember(admission.members, actor) {
				return errScopedAdmission
			}
			if e = s.verifyReadmissionProof(scope, d.issuer, payload, purpose, "admission", admission, evidence.admission, limits); e != nil {
				return e
			}
			if purpose == scopedReadmissionPurpose {
				co, e := authorities.ReadCompetentReadmissionCoapproval(context, scope, d.issuer)
				if e != nil {
					return e
				}
				if containsReadmissionMember(co.members, actor) {
					return errScopedAdmission
				}
				if e = validateProgrammeAuthorityIndependentPair(admission.id, co.id, admission.members, co.members); e != nil {
					return e
				}
				return s.verifyReadmissionProof(scope, d.issuer, payload, purpose, "coapproval", co, evidence.coapproval, limits)
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
		release, e := scopedAdmissionLease(context)
		if e != nil {
			return nil, e
		}
		defer release()
		account, e = s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		for _, key := range [][]byte{s.key("decisionV1", id), s.key("withdrawnV1", id)} {
			old, _, e := account.RetrieveValue(key)
			if e != nil {
				return nil, e
			}
			if len(old) != 0 {
				return nil, errScopedAdmission
			}
		}
		next := scopedReadmissionHead{d.generation, d.ordinal, id, false}
		return nil, s.retainAdmissionWith(account, epoch, apply, scopedAdmissionWrite{s.key("withdrawnV1", id), body},
			scopedAdmissionWrite{s.key("decisionV1", id), body}, scopedAdmissionWrite{headKey, s.encodeReadmissionHead(next)})
	}, nil
}

func containsReadmissionMember(members [][]byte, issuer []byte) bool {
	for _, member := range members {
		if bytes.Equal(member, issuer) {
			return true
		}
	}
	return false
}

// checkReadmissionAt is the versioned consumer prerequisite. It cannot make
// a legacy intent/token current; those consumers continue using checkDecisionAt.
func (s *scopedAdmissionRecords) checkReadmissionAt(context *HeaderTimeContext, d scopedReadmissionDecision) error {
	currentContext, err := s.timeSource.EvaluatedHeaderTimeContext()
	if err != nil || currentContext != context {
		return ErrInactiveHeaderTime
	}
	at, _, err := scopedAdmissionTime(context)
	if err != nil || at > d.validUntil {
		return errScopedAdmission
	}
	release, err := scopedAdmissionLease(context)
	if err != nil {
		return err
	}
	defer release()
	scope, id, body, err := s.readmissionIdentity(d)
	if err != nil {
		return err
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return err
	}
	h, legacy, err := s.readmissionPredecessor(account, scope, d.issuer, id)
	if err != nil || legacy || h.withdrawn || h.generation != d.generation || h.ordinal != d.ordinal {
		return errScopedAdmission
	}
	stored, _, err := account.RetrieveValue(s.key("decisionV1", id))
	if err != nil || !bytes.Equal(stored, body) {
		return errScopedAdmission
	}
	current, err := s.admissionPurposeHead().read(account, scope)
	if err != nil || !bytes.Equal(current, d.authority) {
		return errScopedAdmission
	}
	return nil
}

// prepareReadmissionWithdrawal ends the current versioned generation from
// any retained, exact decision of that generation using its independently
// authenticated withdrawal purpose. Only the head's reserved tombstone is
// written: ordered predecessors remain immutable. It does not wait
// for finality before the native deny write; finality is required by a later
// re-admission. The original budget's reserved tombstone and exempt accounting
// remain in force, and the head is a fixed-width rewrite.
func (s *scopedAdmissionRecords) prepareReadmissionWithdrawal(context *HeaderTimeContext, d scopedReadmissionDecision,
	authorities scopedReadmissionAuthorities, proof scopedReadmissionProof, limits certificateLimits, apply bool) (func() (*vmcommon.VMOutput, error), error) {
	if check.IfNil(authorities) {
		return nil, errScopedAdmission
	}
	_, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return nil, err
	}
	scope, id, body, err := s.readmissionIdentity(d)
	if err != nil {
		return nil, err
	}
	key, err := s.readmissionHeadKey(scope, d.issuer)
	if err != nil {
		return nil, err
	}
	return func() (*vmcommon.VMOutput, error) {
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		rawHead, _, e := account.RetrieveValue(key)
		if e != nil {
			return nil, e
		}
		head, e := s.decodeReadmissionHead(rawHead)
		if e != nil || head.generation != d.generation || d.ordinal > head.ordinal {
			return nil, errScopedAdmission
		}
		h, legacy, e := s.readmissionPredecessor(account, scope, d.issuer, head.id)
		if e != nil || legacy {
			return nil, errScopedAdmission
		}
		stored, _, e := account.RetrieveValue(s.key("decisionV1", id))
		if e != nil || !bytes.Equal(stored, body) {
			return nil, errScopedAdmission
		}
		headBody := body
		if !bytes.Equal(h.id, id) {
			headBody, _, e = account.RetrieveValue(s.key("decisionV1", h.id))
			if e != nil {
				return nil, e
			}
		}
		current, e := s.admissionPurposeHead().read(account, scope)
		if e != nil {
			return nil, e
		}
		payload, e := s.digest(scopedReadmissionWithdrawPurpose, body, current)
		if e != nil {
			return nil, e
		}
		e = s.verifyMandateState([][]byte{key, s.key("decisionV1", id), s.key("decisionV1", h.id), s.key("withdrawnV1", h.id)}, func() error {
			admission, reference, e := authorities.ReadAdmissionAuthority(context, scope, d.issuer)
			if e != nil || !bytes.Equal(reference, current) {
				return errScopedAdmission
			}
			return s.verifyReadmissionProof(scope, d.issuer, payload, scopedReadmissionWithdrawPurpose, "withdrawal", admission, proof, limits)
		})
		if e != nil {
			return nil, e
		}
		release, e := scopedAdmissionLease(context)
		if e != nil {
			return nil, e
		}
		defer release()
		if h.withdrawn {
			return nil, nil
		}
		account, e = s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		h.withdrawn = true
		return nil, s.retainWithdrawal(account, epoch, apply, scopedAdmissionWrite{s.key("withdrawnV1", h.id), headBody},
			scopedAdmissionWrite{key, s.encodeReadmissionHead(h)})
	}, nil
}

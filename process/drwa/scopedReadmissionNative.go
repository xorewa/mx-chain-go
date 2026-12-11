package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
)

// SP2-31 package 31.2.H-E (F04; Part A F.2 L11037, IA-12 L11115; entry 255
// V01–V03): the row-owned typed adapter of the versioned F04 component
// (scopedReadmission.go) over this node's native state, built to the existing
// scopedReadmissionAuthorities and scopedReadmissionHistory interfaces.
//
// It is bound to one exact scope (the native creating owner and programme)
// and reads only what native state already holds:
//   - the scope's current admission authority is the REGISTER_TOKEN_ADMISSION
//     purpose head and its VERSION reference, read and lineage-checked by
//     readAuthorityPurposeHead at the evaluated header (V01: own R(1));
//   - the assessed competent independent READMISSION coapproval (V01: R(9))
//     has no native appointment record: package 31.2.H-APPT supplies it. Until
//     then every coapproval read is refused;
//   - the canonical retained withdrawal history (31.2.H-HIST, SP2-22) has no
//     native interface yet. Until then every history verification is refused.
//
// It is installed by no native operation or ingress: the positive-admission
// HOLD (entries 204, 260) stands, and composed only of these native readers a
// re-admission is always refused. No appointment, currentization or
// canonicality is supplied or inferred here.
type scopedReadmissionNativeOwner struct {
	records                    *scopedAdmissionRecords
	bodies                     *authorityBodyCodec
	owner, programme, role, sc []byte
}

// errReadmissionCoapprovalUnappointed: no assessed competent independent
// READMISSION appointment exists in native state (31.2.H-APPT).
var errReadmissionCoapprovalUnappointed = errors.New("DRWA re-admission coapproval has no native appointment")

// errReadmissionHistoryUnavailable: no canonical retained history interface
// exists for the versioned predecessor (31.2.H-HIST, SP2-22).
var errReadmissionHistoryUnavailable = errors.New("DRWA re-admission canonical history is not available")

// newScopedReadmissionNativeOwner binds the adapter to the exact scope of the
// native owner and programme. admissionRole is the admission authority's role
// from the native subject, never from a transaction.
func newScopedReadmissionNativeOwner(records *scopedAdmissionRecords, bodies *authorityBodyCodec,
	owner, programme, admissionRole []byte) (*scopedReadmissionNativeOwner, error) {
	if records == nil || records.codec == nil || bodies == nil || bodies.source != records.codec || len(admissionRole) == 0 {
		return nil, errScopedAdmission
	}
	scope, err := records.scope(owner, programme)
	if err != nil {
		return nil, err
	}
	return &scopedReadmissionNativeOwner{records: records, bodies: bodies, owner: bytes.Clone(owner),
		programme: bytes.Clone(programme), role: bytes.Clone(admissionRole), sc: scope}, nil
}

func (o *scopedReadmissionNativeOwner) IsInterfaceNil() bool { return o == nil }

// exact refuses any scope other than the bound one: no other owner, programme
// or domain is read or answered.
func (o *scopedReadmissionNativeOwner) exact(scope []byte) error {
	if o == nil || !bytes.Equal(scope, o.sc) {
		return errScopedAdmission
	}
	return nil
}

// ReadAdmissionAuthority is scopedReadmissionAuthorities: the current
// admission set of the exact scope and its VERSION reference, at the context.
func (o *scopedReadmissionNativeOwner) ReadAdmissionAuthority(context *HeaderTimeContext, scope, _ []byte) (scopedAuthoritySet, []byte, error) {
	if err := o.exact(scope); err != nil {
		return scopedAuthoritySet{}, nil, err
	}
	body, reference, err := o.records.readAuthorityPurposeHead(context, o.owner, o.programme, registrationAdmissionPurpose, o.role, o.bodies)
	if err != nil {
		return scopedAuthoritySet{}, nil, err
	}
	// scopedSetOfBody refuses only the version widths bodies.decode has
	// already refused (authoritySetVersion.go:58-60); its error is returned
	// as is, and every caller refuses on an error before using the reference.
	set, err := scopedSetOfBody(body)
	return set, reference, err
}

// ReadCompetentReadmissionCoapproval is scopedReadmissionAuthorities. It is
// refused until 31.2.H-APPT supplies a native assessed appointment.
func (o *scopedReadmissionNativeOwner) ReadCompetentReadmissionCoapproval(_ *HeaderTimeContext, scope, _ []byte) (scopedAuthoritySet, error) {
	if err := o.exact(scope); err != nil {
		return scopedAuthoritySet{}, err
	}
	return scopedAuthoritySet{}, errReadmissionCoapprovalUnappointed
}

// VerifyReadmissionHistory is scopedReadmissionHistory. It is refused until
// 31.2.H-HIST supplies the canonical retained history interface.
func (o *scopedReadmissionNativeOwner) VerifyReadmissionHistory(_ *HeaderTimeContext, scope, _ []byte, _ scopedReadmissionHead, _ bool) error {
	if err := o.exact(scope); err != nil {
		return err
	}
	return errReadmissionHistoryUnavailable
}

// observePriorLegacyWithdrawal produces only the exact native execution-parent
// DATA prerequisite of canonical scoped history. Reuse the installed
// metachain finality owner's bounded, authenticated system-account reader;
// there is no caller-selected root, storage callback or remote scope.
// In particular this observation does not promote a local withdrawal to
// canonical effectivity or supply an independent appointment.
func (o *scopedReadmissionNativeOwner) observePriorLegacyWithdrawal(f *FinalityImport, context *HeaderTimeContext,
	scope, issuer, identity []byte) (holderPriorObservation, error) {
	var none holderPriorObservation
	if err := o.exact(scope); err != nil {
		return none, err
	}
	if f == nil || f.args.SelfShardID != core.MetachainShardId || f.metaControlPrior == nil ||
		o.records.codec.state.accounts != f.args.Accounts || len(issuer) != len(o.owner) ||
		len(identity) != o.records.codec.hasher.Size() {
		return none, errScopedAdmission
	}
	current, err := o.records.timeSource.EvaluatedHeaderTimeContext()
	if err != nil || context == nil || current != context {
		return none, ErrInactiveHeaderTime
	}
	r := f.metaControlPrior
	var raw []byte
	prior, err := r.withPriorSystemTrieMode(context, true, func(tracker state.DataTrieTracker) error {
		// A legacy observation is only valid while there is no physical
		// versioned head in either native data-trie layout.
		head, err := o.records.readmissionHeadKey(scope, issuer)
		if err != nil {
			return err
		}
		if err := r.requireNativeHolderItemNonmembership(tracker, head); err != nil {
			return err
		}
		standingKey, err := o.records.standingKey(scope, issuer)
		if err != nil {
			return err
		}
		var values [3][]byte
		for i, key := range [][]byte{standingKey, o.records.key("decision", identity), o.records.key("withdrawn", identity)} {
			value, _, err := tracker.RetrieveValue(key)
			if err != nil {
				return err
			}
			// Reject a still-active standing before reading decision bodies.
			if len(value) > r.codec.maxBytes || (i == 0 && !bytes.Equal(value, scopedStandingWithdrawn)) {
				return errScopedAdmission
			}
			values[i] = bytes.Clone(value)
		}
		body, tombstone := values[1], values[2]
		if len(body) == 0 || !bytes.Equal(body, tombstone) ||
			o.records.decodeEndedLegacyAdmission(body, scope, issuer, identity) != nil {
			return errScopedAdmission
		}
		raw = body
		return nil
	})
	if err != nil {
		return none, err
	}
	if err = r.recheckNativePrior(context, prior); err != nil {
		return none, err
	}
	prior.encoded = raw
	prior.commitment = bytes.Clone(r.codec.hasher.Compute(string(raw)))
	return prior, nil
}

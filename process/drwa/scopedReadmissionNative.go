package drwa

import (
	"bytes"
	"errors"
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

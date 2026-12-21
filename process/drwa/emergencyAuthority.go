package drwa

import (
	"bytes"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// emergencyScopedAuthority reuses SP2-27's independent certificate floors.
// The scope/owner binding and clock are supplied by the native authority
// owner; the record owner fixes the class, object, action and commitment.
// Q54.2 A selects predecessor version/ID and the independent release
// authority floor. This experimental adapter binds the signed operation digest;
// the explicit certificate nonce source and native SP2-58 reader still require
// independent review before direct admission.
type emergencyScopedAuthority struct {
	source               HeaderTimeSource
	reader               scopedAuthorityReader
	limits               scopedAuthorityLimits
	domain, scope, owner []byte
}

func (a *emergencyScopedAuthority) request(key []byte, operation string, digest []byte, locus uint32) scopedAuthorityRequest {
	use := scopedEmergencyAdd
	if operation == EmergencyRelease {
		use = scopedEmergencyRelease
	}
	return scopedAuthorityRequest{use: use, phase: scopedDirect, locus: locus, targetShard: locus,
		domain: bytes.Clone(a.domain), scope: bytes.Clone(a.scope), subject: bytes.Clone(key),
		action: bytes.Clone(digest), owner: bytes.Clone(a.owner), digest: bytes.Clone(digest)}
}

func (a *emergencyScopedAuthority) verify(codec *registrationRecords, key []byte, proposal EmergencyHeadProposal, digest []byte, locus uint32, ctx EmergencyHeadContext) error {
	if a == nil || check.IfNil(a.source) || check.IfNil(a.reader) {
		return ErrEmergencyHead
	}
	slots := []scopedAuthorityRequirement{{scopedEA, "add", scopedCurrent}}
	if proposal.Operation == EmergencyRelease {
		slots = []scopedAuthorityRequirement{{scopedPA, "release", scopedCurrent}, {scopedPR, "release", scopedCurrent}, {scopedATA, "release", scopedCurrent}}
	}
	frames, err := registrationBoundedFields(codec, proposal.Authorization, 1, len(slots), codec.maxBytes)
	if err != nil {
		return err
	}
	proofs := make([]scopedAuthorityProof, len(frames))
	for i, raw := range frames {
		proofs[i], err = decodeScopedAuthorityProof(codec, a.limits, raw, slots[i])
		if err != nil {
			return err
		}
	}
	// The verifier requires the actual current authority view and exact set
	// of required roles, including the third independent floor when high impact.
	context, err := a.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	request := a.request(key, proposal.Operation, digest, locus)
	_, err = withHeaderTime(a.source, context, func() (*vmcommon.VMOutput, error) {
		return nil, verifyScopedAuthorityAtPlane(context, codec, &emergencyScopedReader{inner: a.reader, ctx: ctx}, request, proofs, a.limits, ctx.Plane)
	})
	return err
}

// Bind both authority and transition checks to the same locally applied
// plane/lifecycle, never a caller-supplied or normalized state.
type emergencyScopedReader struct {
	inner scopedAuthorityReader
	ctx   EmergencyHeadContext
}

func (r *emergencyScopedReader) IsInterfaceNil() bool { return r == nil }
func (r *emergencyScopedReader) ReadScopedAuthority(q scopedAuthorityRequest) (scopedAuthorityView, error) {
	v, err := r.inner.ReadScopedAuthority(q)
	if err != nil || v.lrc != r.ctx.Lifecycle || v.plane != r.ctx.Plane {
		return scopedAuthorityView{}, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return v, nil
}

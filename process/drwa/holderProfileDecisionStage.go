package drwa

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Approved entry-181 synthetic bounds. The conditional composition is not a
// released format and has no path for caller-selected limits.
const (
	holderSyntheticRecordBytes = 4096
	holderSyntheticFieldBytes  = 2048
)

// holderProfileCompositionOwner belongs to the original native decision
// writer. For each absent head it must authenticate the corresponding first
// proof; for each existing head, current canonical provenance. It owns B3,
// retention, exact native block origin and bounded registered workset,
// certificate, nonce CAS eligibility and combined resource reserve.
// Empty observations are NOT proofs. No implementation is installed here.
type holderProfileCompositionOwner interface {
	pendingFinalHost
	VerifyHolderProfileComposition(view HolderDecisionView, origin, profileFinal, decisionFinal, body, certificate []byte) error
}

// stageOwnedHolderProfileDecision composes the entry-184 layout only inside
// the original journal. The host owns accounting; this component has no
// separate profile transaction, authorization, charge or promotion path.
func stageOwnedHolderProfileDecision(op *rollbackOperation, admission *HolderDecisionAdmission,
	host holderProfileCompositionOwner, request HolderDecisionRequest, origin []byte) ([]*vmcommon.VMOutput, error) {
	if op == nil || op.owner == nil || admission == nil {
		return nil, ErrHolderDecisionAdmission
	}
	var outputs []*vmcommon.VMOutput
	err := op.withWrite(op.owner, admission.args.Accounts, func() error {
		if check.IfNil(host) || len(origin) != 32 || admission.codec == nil ||
			admission.codec.maxBytes != holderSyntheticRecordBytes || len(request.Body) > holderSyntheticRecordBytes {
			return ErrHolderDecisionAdmission
		}
		request.Token, request.Holder = bytes.Clone(request.Token), bytes.Clone(request.Holder)
		request.Body, request.Certificate, request.Predecessor = bytes.Clone(request.Body), bytes.Clone(request.Certificate), bytes.Clone(request.Predecessor)
		origin = bytes.Clone(origin)
		records := &pendingFinalRecords{codec: admission.codec, boundary: op.owner, host: &holderProfileReadOnlyHost{pendingFinalHost: host, boundary: op.owner}}
		codec, err := newHolderRecordCodec(admission.codec, holderSyntheticFieldBytes)
		if err != nil {
			return err
		}
		key, err := HolderDecisionKey(request.Class, request.Token, request.Holder)
		if err != nil {
			return err
		}
		pk, err := codec.profileKey(request.Holder)
		if err != nil {
			return err
		}
		profile, _, err := records.final(pk)
		if err != nil {
			return err
		}
		decision, digest, err := records.final(key)
		if err != nil {
			return err
		}
		body, err := codec.decision(request.Class, request.Body)
		if err != nil || body.version != request.Version || !body.identity.matches(holderFactorIdentity{
			token: request.Token, holder: request.Holder, cebEpoch: request.CEBEpoch, holderControlEpoch: body.identity.holderControlEpoch,
		}) || !bytes.Equal(digest, request.Predecessor) {
			return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		prior := uint64(0)
		if len(decision) != 0 {
			d, e := codec.decisionEnvelope(request.Class, request.Token, request.Holder, decision)
			if e != nil {
				return e
			}
			prior = d.version
		}
		if prior == ^uint64(0) || request.Version != prior+1 {
			return ErrHolderDecisionAdmission
		}
		candidates := make([]pendingFinalCandidate, 0, 2)
		if len(profile) == 0 {
			// Restrictive-only profile inception remains unselected (#33).
			f := body.eligibility
			if prior != 0 || body.identity.holderControlEpoch != 0 ||
				!(f.mayHold || f.maySend || f.mayReceive || body.financialCrime.cleared) {
				return ErrHolderDecisionAdmission
			}
			pbody, e := codec.profileBody(0)
			if e != nil {
				return e
			}
			candidates = append(candidates, pendingFinalCandidate{key: pk, version: 1, body: pbody, origin: origin})
		} else {
			epoch, e := codec.profileEnvelope(pk, profile)
			if e != nil || epoch != body.identity.holderControlEpoch {
				return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
			}
		}
		candidates = append(candidates, pendingFinalCandidate{key: key, version: request.Version,
			predecessor: request.Predecessor, body: request.Body, origin: origin})
		manifest, err := records.originItems(origin)
		if err != nil {
			return err
		}
		// The native origin is the block's complete bounded workset, not
		// this operation's own origin. Retain the existing ordered prefix;
		// append the operation-local profile and decision (or successor
		// decision) in order. Later native operations may append further
		// entries, and the original importer must consume the full block.
		var profilePending, decisionPending []byte
		verifySlots := func() error {
			for _, slot := range []struct{ key, final, pending []byte }{{pk, profile, profilePending}, {key, decision, decisionPending}} {
				f, _, e := records.final(slot.key)
				if e != nil {
					return e
				}
				q, e := records.key("pending", slot.key)
				if e != nil {
					return e
				}
				p, e := records.read(q)
				if e != nil {
					return e
				}
				if !bytes.Equal(f, slot.final) || !bytes.Equal(p, slot.pending) {
					return ErrHolderDecisionAdmission
				}
			}
			items, e := records.originItems(origin)
			if e != nil {
				return e
			}
			if !slices.EqualFunc(items, manifest, bytes.Equal) {
				return ErrHolderDecisionAdmission
			}
			return nil
		}
		if err = verifySlots(); err != nil {
			return err
		}
		err = verifyReadOnlyNativeState(op.owner.stores, func() error {
			view, e := admission.Admit(request)
			if e != nil {
				return e
			}
			return host.VerifyHolderProfileComposition(view.clone(), bytes.Clone(origin), bytes.Clone(profile),
				bytes.Clone(decision), bytes.Clone(request.Body), bytes.Clone(request.Certificate))
		}, ErrHolderDecisionAdmission)
		if err != nil {
			return err
		}
		for _, candidate := range candidates {
			if err = verifySlots(); err != nil {
				return err
			}
			encoded, e := records.encode(candidate)
			if e != nil {
				return e
			}
			if _, e = codec.fields(encoded, 5); e != nil {
				return e
			}
			stage, e := records.prepareStage(candidate)
			if e != nil {
				return e
			}
			out, e := stage()
			if e != nil {
				return e
			}
			if out == nil {
				return ErrHolderDecisionAdmission
			}
			outputs = append(outputs, out)
			manifest = append(manifest, records.codec.hasher.Compute(string(encoded)))
			if bytes.Equal(candidate.key, pk) {
				profilePending = encoded
			} else {
				decisionPending = encoded
			}
			if err = verifySlots(); err != nil {
				return err
			}
			if err = records.check(candidate, encoded, false); err != nil {
				return err
			}
		}
		// Recheck the first item's registration after the second owner's
		// initialization as well as the complete ordered native manifest.
		for _, candidate := range candidates {
			encoded, e := records.encode(candidate)
			if e != nil {
				return e
			}
			if e = records.check(candidate, encoded, false); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return outputs, nil
}

// profileEnvelope is a structural reader, not canonical proof. The profile
// body is immutable here; other owner-controlled profile evolution is outside
// the approved first-profile composition and must not be silently repaired.
func (c *holderRecordCodec) profileEnvelope(key, raw []byte) (uint64, error) {
	f, e := c.fields(raw, 5)
	if e != nil || !bytes.Equal(f[0], key) || len(f[1]) != 8 || binary.BigEndian.Uint64(f[1]) != 1 ||
		len(f[2]) != 0 || len(f[4]) != 32 {
		return 0, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
	}
	return c.readProfile(f[3])
}

// Class admission is a read-only participant; initialization is separately
// owned and co-journaled by the original class owner.
type holderProfileReadOnlyHost struct {
	pendingFinalHost
	boundary *RollbackContainment
}

func (h *holderProfileReadOnlyHost) Admit(candidate []byte) error {
	return verifyReadOnlyNativeState(h.boundary.stores, func() error {
		return h.pendingFinalHost.Admit(candidate)
	}, ErrHolderDecisionAdmission)
}

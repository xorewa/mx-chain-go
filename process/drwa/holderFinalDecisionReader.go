package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// holderFinalReadOwner is implemented by the registered native holder
// finality class, not by a transfer caller. It must prove the retained
// canonical origin/item, current native head version, admitted holder profile
// and current purpose-specific CEB authority (including scope and version).
// If the source eligibility policy applies, it must be decoded from that
// same current admitted CEB, not a default or a supplied transaction flag.
// The returned reference must be the exact current CEB reference. Nothing in
// this reader supplies a default or installs the still-missing class.
type holderFinalReadOwner interface {
	FinalityRecordClass
	finalityRecordPromotionGate
	CurrentHolderFinalState(*HeaderTimeContext, HolderDecisionView) (holderFinalReadState, error)
}

// holderFinalProfileOwner is the separately registered native profile class.
// The proof is independent of the physical envelope observed by this reader.
type holderFinalProfileOwner interface {
	FinalityRecordClass
	finalityRecordPromotionGate
	CurrentHolderFinalProfile(*HeaderTimeContext, []byte) (holderFinalProfileState, error)
}

type holderFinalProfileState struct {
	controlEpoch       uint64
	origin, commitment []byte
}

type holderFinalReadState struct {
	version, controlEpoch                            uint64
	authority                                        cebAuthority
	origin, commitment                               []byte
	decisionEnvelope, certificateHash, requestDigest []byte
	fieldBytes                                       int
	role                                             string
	sourceMustRemainEligible                         *bool
}

// holderFinalHead uses the actual finality owner of the execution, including
// its longest-prefix class selection. An unregistered holder class, a
// different execution or a class without the canonical current reader is
// not sufficient even if a physical final slot happens to exist.
func (f *FinalityImport) holderFinalHead(header *HeaderTimeContext, key []byte, expectedPrefix string) (FinalityRecordClass, []byte, []byte, error) {
	f.mut.Lock()
	defer f.mut.Unlock()
	hash, shard := header.HeaderIdentity()
	executing, _, _, err := f.executingBlock()
	if err != nil || f.records == nil || shard != f.args.SelfShardID || !bytes.Equal(hash, executing) {
		return nil, nil, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	for _, prefix := range f.prefixes {
		if !bytes.HasPrefix(key, []byte(prefix)) {
			continue
		}
		owner := f.args.Classes[prefix]
		if prefix != expectedPrefix || check.IfNil(owner) {
			break
		}
		raw, digest, err := f.records.final(key)
		if errors.Is(err, state.ErrAccNotFound) {
			return nil, nil, nil, ErrHolderDecisionAdmission
		}
		return owner, raw, digest, err
	}
	return nil, nil, nil, ErrHolderDecisionAdmission
}

// verifyCurrentFinalProfile reuses the existing holder key and profile body
// decoder and native FINAL reader. Owner 184 selected the first profile's
// native version-1 envelope; unselected successor formats are not admitted.
func (f *FinalityImport) verifyCurrentFinalProfile(header *HeaderTimeContext, codec *holderRecordCodec, holder []byte, controlEpoch uint64) error {
	key, err := codec.profileKey(holder)
	if err != nil {
		return err
	}
	class, raw, digest, err := f.holderFinalHead(header, key, holderProfileKeyPrefix)
	if err != nil {
		return err
	}
	owner, ok := class.(holderFinalProfileOwner)
	if !ok || check.IfNil(owner) || len(raw) == 0 {
		return ErrHolderDecisionAdmission
	}
	_, native := owner.(*registeredHolderProfileClass)
	var prior holderPriorObservation
	if native {
		prior, err = f.currentHolderLineage(header, key, raw, digest)
		if err != nil {
			return err
		}
	}
	expected, err := owner.CurrentHolderFinalProfile(header, bytes.Clone(holder))
	if err != nil {
		return err
	}
	// The native records reader has already checked the outer candidate.
	fields, err := codec.fields(raw, 5)
	if err != nil || len(fields[1]) != 8 || binary.BigEndian.Uint64(fields[1]) != 1 ||
		len(fields[2]) != 0 || len(expected.origin) != 32 || !bytes.Equal(fields[4], expected.origin) ||
		!bytes.Equal(digest, expected.commitment) || controlEpoch != expected.controlEpoch {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	epoch, err := codec.readProfile(fields[3])
	if err != nil || epoch != controlEpoch {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	_, after, afterDigest, err := f.holderFinalHead(header, key, holderProfileKeyPrefix)
	if err != nil {
		return err
	}
	if !bytes.Equal(after, raw) || !bytes.Equal(afterDigest, digest) {
		return ErrHolderDecisionAdmission
	}
	if native {
		return f.holderPrior.recheckNativePrior(header, prior)
	}
	return nil
}

// readCurrentFinalDecision is the typed counterpart of F5's raw observation.
// It is called inside the original read/operation boundary, after the route
// selects its current token/epoch. The current CEB dependency reader and the
// registered native finality class must agree; neither raw readback nor a
// pending candidate can establish canonicality. The result is only the one
// canonical decision fact, not source/destination, plane, fence, emergency,
// route, profile-inception or transfer admission. The size ceilings are
// entry 181's synthetic-only approval; no release profile is inferred.
func (a *HolderDecisionAdmission) readCurrentFinalDecision(finality *FinalityImport, header *HeaderTimeContext,
	class HolderDecisionClass, token, holder []byte, epoch uint64) (holderDecisionRecord, error) {
	var out holderDecisionRecord
	if a == nil || finality == nil || header == nil || epoch == 0 ||
		finality != a.inputs().finality ||
		finality.args.Accounts != a.args.Accounts || finality.args.SelfShardID != a.args.Coordinator.SelfId() ||
		a.codec.maxBytes != 4096 ||
		finality.args.MaxRecordBytes != a.codec.maxBytes {
		return out, ErrHolderDecisionAdmission
	}
	key, err := HolderDecisionKey(class, token, holder)
	if err != nil || a.args.Coordinator.ComputeId(holder) != a.args.Coordinator.SelfId() {
		return out, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	token, holder = bytes.Clone(token), bytes.Clone(holder)
	_, err = withHeaderTime(a.inputs().source, header, func() (*vmcommon.VMOutput, error) {
		return nil, verifyReadOnlyNativeState([]state.AccountsAdapter{a.args.Accounts}, func() error {
			_, blockEpoch, _, round, err := header.ExecutionCoordinates()
			if err != nil {
				return err
			}
			if err = finality.args.Activation(blockEpoch, round); err != nil {
				return err
			}
			if err = a.VerifyLocalHolderEOA(holder); err != nil {
				return err
			}
			registered, raw, digest, err := finality.holderFinalHead(header, key, HolderDecisionKeyPrefix)
			if err != nil {
				return err
			}
			owner, ok := registered.(holderFinalReadOwner)
			if !ok || check.IfNil(owner) || len(raw) == 0 {
				return ErrHolderDecisionAdmission
			}
			// Preserve the exact F5 observation seam; it must read the same
			// owning final slot, not an independent cache or pending value.
			local, localDigest, err := a.ReadLocalFinalHolderHead(class, token, holder)
			if err != nil {
				return err
			}
			if !bytes.Equal(local, raw) || !bytes.Equal(localDigest, digest) {
				return ErrHolderDecisionAdmission
			}
			cebHash, dependencyHash, err := a.args.Dependencies.VerifyCurrentEpoch(token, epoch)
			if err != nil {
				return err
			}
			current, err := a.args.Dependencies.current.resolve(token, epoch, cebHash)
			if err != nil {
				return err
			}
			ceb, err := decodeCEB(a.codec, current.body)
			if err != nil {
				return err
			}
			var nativeAuthority *authorityBody
			var prior holderPriorObservation
			var nativeBinding HolderAppliedPlaneBinding
			registeredDecision, native := owner.(*registeredHolderDecisionClass)
			_, successRequired := a.inputs().authority.(*HolderNativeWriter)
			successRequired = native && successRequired
			if native {
				prior, err = finality.currentHolderLineage(header, key, raw, digest)
				if err != nil {
					return err
				}
				nativeAuthority, err = a.currentHolderAuthorityMaterial(current, ceb, class)
				if err != nil {
					return err
				}
				// Only the independently installed runtime plane owner can
				// qualify the execution shard's current positive-holder plane.
				// The genesis NORMAL record is not a runtime substitute.
				nativeBinding, err = a.verifyNativeHolderPlane(a.inputs(), header, token, epoch, cebHash, dependencyHash, current)
				if err != nil {
					return err
				}
				if err = a.verifyCurrentHolderEnrollment(header, registeredDecision, nativeBinding, current, ceb); err != nil {
					return err
				}
			}
			// Version and commitment are independently resolved by the
			// installed class; the bytes just read are not its input.
			view := HolderDecisionView{Class: class, Token: token, Holder: holder, Key: key,
				CEBEpoch: epoch, CEBHash: cebHash, DependencyHash: dependencyHash}
			expected, err := owner.CurrentHolderFinalState(header, view.clone())
			if err != nil {
				return err
			}
			// A source eligibility policy is supplied by the independently
			// competent current class. For the native selected C01 profile
			// compare its rule with the actual current CEB policy DATA;
			// never supply false from the representation as a fallback.
			if native && class == HolderEligibilityDecision && expected.sourceMustRemainEligible != nil {
				policy, e := a.readCurrentC01HolderPolicy(header, registeredDecision, nativeBinding, current, ceb)
				if e != nil {
					return e
				}
				if policy.sourceMustRemainEligible != *expected.sourceMustRemainEligible {
					return ErrHolderDecisionAdmission
				}
			}
			role := scopedCDA
			if class == HolderFinancialCrimeDecision {
				role = scopedFCA
			}
			if expected.role != role || string(expected.authority.purpose) != role || expected.fieldBytes != 2048 || !bytes.Equal(expected.commitment, digest) || len(expected.origin) != 32 ||
				!holderFinalAuthorityMatches(ceb, expected.authority) ||
				nativeAuthority != nil && !holderAuthorityBodyMatches(nativeAuthority, expected.authority) {
				return ErrHolderDecisionAdmission
			}
			if successRequired && (!bytes.Equal(expected.decisionEnvelope, raw) ||
				len(expected.certificateHash) != a.codec.hasher.Size() ||
				len(expected.requestDigest) != a.codec.hasher.Size()) {
				return ErrHolderDecisionAdmission
			}
			codec, err := newHolderRecordCodec(a.codec, expected.fieldBytes)
			if err != nil {
				return err
			}
			record, err := codec.decisionEnvelope(class, token, holder, raw)
			if err != nil {
				return err
			}
			fields, err := codec.fields(raw, 5)
			if err != nil || !bytes.Equal(fields[4], expected.origin) || record.version != expected.version ||
				record.authority != expected.authority.version || record.identity.cebEpoch != epoch ||
				record.identity.holderControlEpoch != expected.controlEpoch {
				return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
			}
			if err = finality.verifyCurrentFinalProfile(header, codec, holder, expected.controlEpoch); err != nil {
				return err
			}
			at, err := header.Milliseconds()
			if err != nil {
				return err
			}
			if class == HolderEligibilityDecision {
				if uint64(at) < record.eligibility.validFrom || uint64(at) > record.eligibility.validUntil {
					return ErrHolderDecisionAdmission
				}
				record.eligibility.canonicalFinal = true
			} else {
				if uint64(at) > record.financialCrime.clearanceValidUntil {
					return ErrHolderDecisionAdmission
				}
				record.financialCrime.canonicalFinal = true
			}
			// The class may not change the native execution while reading.
			_, after, afterDigest, err := finality.holderFinalHead(header, key, HolderDecisionKeyPrefix)
			if err != nil || !bytes.Equal(after, raw) || !bytes.Equal(afterDigest, digest) {
				return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
			}
			if native {
				// Current clearances and eligibility cannot survive a
				// native parent/result replacement during any owner callback.
				if err = finality.holderPrior.recheckNativePrior(header, prior); err != nil {
					return err
				}
				if err = a.recheckNativeHolderBinding(a.inputs(), header, nativeBinding, current); err != nil {
					return err
				}
			}
			record.finalHeadDigest, record.finalCEBHash = bytes.Clone(digest), bytes.Clone(cebHash)
			if successRequired {
				record.finalCertificateHash = bytes.Clone(expected.certificateHash)
				record.finalRequestDigest = bytes.Clone(expected.requestDigest)
			}
			if expected.sourceMustRemainEligible != nil {
				policy := *expected.sourceMustRemainEligible
				record.sourceMustRemainEligible = &policy
			}
			out = record
			return nil
		}, ErrHolderDecisionAdmission)
	})
	if err != nil {
		return holderDecisionRecord{}, err
	}
	return out, nil
}

// Purpose selection belongs to the registered native class; compare every
// coordinate of its independently resolved reference against the actual
// current CEB, without guessing a purpose allocation or accepting a version
// from a different authority.
func holderFinalAuthorityMatches(ceb *cebBody, authority cebAuthority) bool {
	for _, ref := range ceb.authorities {
		if bytes.Equal(ref.purpose, authority.purpose) && bytes.Equal(ref.setID, authority.setID) &&
			ref.version == authority.version && bytes.Equal(ref.hash, authority.hash) {
			return true
		}
	}
	return false
}

// nativeHolderFinalFactors provides only the current C/D reader interfaces.
// It is not the complete directHolderCurrentPolicy: other native owners must
// supply route, price, lifecycle, plane, fence and restriction checks. The
// F07 native installer composes it with the F1 registered class pair and
// current route policy. Both calls occur inside the original native operation;
// absent independent evidence owners refuse.
type nativeHolderFinalFactors struct {
	admission *HolderDecisionAdmission
}

var _ destinationHolderFactSource = (*nativeHolderFinalFactors)(nil)

func (r *nativeHolderFinalFactors) IsInterfaceNil() bool { return r == nil }

func (r *nativeHolderFinalFactors) pair(header *HeaderTimeContext, token, holder []byte, epoch uint64) (holderDecisionRecord, holderDecisionRecord, error) {
	var none holderDecisionRecord
	if r == nil || r.admission == nil {
		return none, none, ErrHolderDecisionAdmission
	}
	var e, c holderDecisionRecord
	finality := r.admission.inputs().finality
	err := verifyReadOnlyNativeState([]state.AccountsAdapter{r.admission.args.Accounts}, func() error {
		var err error
		e, err = r.admission.readCurrentFinalDecision(finality, header, HolderEligibilityDecision, token, holder, epoch)
		if err != nil {
			return err
		}
		c, err = r.admission.readCurrentFinalDecision(finality, header, HolderFinancialCrimeDecision, token, holder, epoch)
		if err != nil {
			return err
		}
		if !e.identity.matches(c.identity) || !bytes.Equal(e.finalCEBHash, c.finalCEBHash) {
			return ErrHolderDecisionAdmission
		}
		return nil
	}, ErrHolderDecisionAdmission)
	if err != nil {
		return none, none, err
	}
	return e, c, nil
}

func (r *nativeHolderFinalFactors) CurrentDestinationHolderFactors(token, holder []byte, epoch uint64) (bool, uint64, *holderEligibilityFact, *holderFinancialCrimeFact, error) {
	if r == nil || r.admission == nil || check.IfNil(r.admission.inputs().source) {
		return false, 0, nil, nil, ErrHolderDecisionAdmission
	}
	header, err := r.admission.inputs().source.EvaluatedHeaderTimeContext()
	if err != nil {
		return false, 0, nil, nil, err
	}
	e, c, err := r.pair(header, token, holder, epoch)
	if err != nil {
		return false, 0, nil, nil, err
	}
	// The registered class has independently proved the current profile
	// and compatibility epoch; no marker is inferred from decision presence.
	return true, e.identity.holderControlEpoch, &e.eligibility, &c.financialCrime, nil
}

// currentDestinationFactorsForCEB is only used inside the recipient's
// original current-lifecycle operation. Its exact evaluated header and CEB
// are supplied by that local native owner, not by the source carrier's clock
// or an independent subsequent selection.
func (p *NativeHolderPolicy) currentDestinationFactorsForCEB(header *HeaderTimeContext, token, holder []byte, epoch uint64,
	hash []byte) (bool, uint64, *holderEligibilityFact, *holderFinancialCrimeFact, error) {
	if p == nil || p.admission == nil || p.admission.NativeHolderPolicy() != p || header == nil ||
		len(hash) != p.admission.codec.hasher.Size() {
		return false, 0, nil, nil, ErrHolderDecisionAdmission
	}
	hash = bytes.Clone(hash)
	e, c, err := p.pair(header, token, holder, epoch)
	if err != nil {
		return false, 0, nil, nil, err
	}
	if !bytes.Equal(e.finalCEBHash, hash) || !bytes.Equal(c.finalCEBHash, hash) {
		return false, 0, nil, nil, ErrHolderDecisionAdmission
	}
	return true, e.identity.holderControlEpoch, &e.eligibility, &c.financialCrime, nil
}

func (r *nativeHolderFinalFactors) CurrentDirectHolderFactors(header *HeaderTimeContext, binding positionTransferBinding,
	source, destination []byte, sourceHeads, destinationHeads directHolderHeads) (directHolderFactorObservation, error) {
	var none directHolderFactorObservation
	se, sc, err := r.pair(header, binding.token, source, binding.epoch)
	if err != nil {
		return none, err
	}
	de, dc, err := r.pair(header, binding.token, destination, binding.epoch)
	if err != nil {
		return none, err
	}
	// Bind the exact observations passed by the existing original route
	// to the native class reader's current head and CEB; no second head
	// choice, copy from another shard or source-policy default.
	if err = r.verifyDirectHolderReadHeads(binding, sourceHeads, se, sc); err != nil {
		return none, err
	}
	if err = r.verifyDirectHolderReadHeads(binding, destinationHeads, de, dc); err != nil {
		return none, err
	}
	if se.sourceMustRemainEligible == nil {
		return none, ErrHolderDecisionAdmission
	}
	return directHolderFactorObservation{source: se.identity, destination: de.identity,
		sourceMustRemainEligible: se.sourceMustRemainEligible, sourceEligibility: &se.eligibility,
		destinationEligibility: &de.eligibility, sourceCrime: &sc.financialCrime, destinationCrime: &dc.financialCrime}, nil
}

// verifyDirectHolderReadHeads binds one local holder's actual original FINAL
// observations to the canonical F07 pair and the original expected CEB.
// The source-only route uses precisely the same check as the local pair.
func (r *nativeHolderFinalFactors) verifyDirectHolderReadHeads(binding positionTransferBinding, heads directHolderHeads, eligibility, crime holderDecisionRecord) error {
	hasher := r.admission.codec.hasher
	for _, item := range []struct {
		record holderDecisionRecord
		head   []byte
	}{
		{eligibility, heads.eligibility}, {crime, heads.financialCrime},
	} {
		if len(item.head) == 0 || len(item.head) > r.admission.codec.maxBytes ||
			!bytes.Equal(item.record.finalHeadDigest, hasher.Compute(string(item.head))) ||
			!bytes.Equal(item.record.finalCEBHash, binding.cebHash) {
			return ErrHolderDecisionAdmission
		}
	}
	return nil
}

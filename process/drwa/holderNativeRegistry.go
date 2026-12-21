package drwa

import (
	"bytes"
	"encoding/binary"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// HolderNativeWriter is the destination-native consumer of the original
// admitted operation. The factory creates its two experimental1 classes
// before constructing the original shard FinalityImport. No transaction or
// VM dispatcher is installed by the writer.
type HolderNativeWriter struct {
	admission *HolderDecisionAdmission
	profile   *registeredHolderProfileClass
	decision  *registeredHolderDecisionClass

	mut           sync.RWMutex
	profileOwner  holderFinalProfileOwner
	decisionOwner holderProfileProofOwner
}

// NewHolderNativeWriter registers only the owner-approved experimental
// holder representation. Without qualified class fact/resource owners, the
// registered classes remain closed.
func NewHolderNativeWriter(admission *HolderDecisionAdmission) (*HolderNativeWriter, error) {
	if admission == nil || admission.codec == nil || admission.codec.maxBytes != holderSyntheticRecordBytes {
		return nil, ErrHolderDecisionAdmission
	}
	w := &HolderNativeWriter{admission: admission}
	w.profile = &registeredHolderProfileClass{registeredHolderClass{writer: w, profile: true}}
	w.decision = &registeredHolderDecisionClass{registeredHolderClass{writer: w}}
	return w, nil
}

// FinalityClasses supplies only this writer's exact registered owners,
// sharing the native importer's existing pending/final namespaces and bound.
func (w *HolderNativeWriter) FinalityClasses() map[string]FinalityRecordClass {
	return map[string]FinalityRecordClass{holderProfileKeyPrefix: w.profile, HolderDecisionKeyPrefix: w.decision}
}

// BindClassOwners is a construction-time owning-service join. In particular,
// no operation caller can select it. The actual F07 importer must not have
// been published yet; missing current proof, certificate or tariff owners
// cannot be replaced with a default.
func (w *HolderNativeWriter) BindClassOwners(profile holderFinalProfileOwner, decision holderProfileProofOwner) error {
	if w == nil || check.IfNil(profile) || check.IfNil(decision) {
		return ErrHolderDecisionAdmission
	}
	w.mut.Lock()
	defer w.mut.Unlock()
	if w.admission.inputs().finality != nil || w.profileOwner != nil || w.decisionOwner != nil {
		return ErrHolderDecisionAdmission
	}
	w.profileOwner, w.decisionOwner = profile, decision
	return nil
}

// holderFirstProfileEvidenceOwner is the native canonical non-membership
// contract of the same profile owner. An empty physical slot is not proof
// that this holder has never had a profile. The service must resolve the
// independently retained first-use fact at the evaluated native header,
// without reentering the original finality importer or opening a journal.
type holderFirstProfileEvidenceOwner interface {
	VerifyHolderProfileFirst(*HeaderTimeContext, []byte) error
}

var _ HolderDecisionAccount = (*HolderNativeWriter)(nil)

func (w *HolderNativeWriter) IsInterfaceNil() bool { return w == nil }

// VerifyHolderDecisionAccount supplies the F07 account/control participant
// from the sole original native writer. It consumes the exact class's
// independent first/current evidence and checks the observed physical slot
// under the existing read-only admission boundary. Neither absence nor a
// structurally valid stored envelope is sufficient. The original combined
// writer still owns profile inception, CAS and complete resource admission.
func (w *HolderNativeWriter) VerifyHolderDecisionAccount(view HolderDecisionView, body []byte) error {
	if w == nil || w.admission == nil {
		return ErrHolderDecisionAdmission
	}
	a := w.admission
	in := a.inputs()
	if in.finality == nil || check.IfNil(in.source) || a.NativeHolderPolicy() == nil ||
		in.finality.args.Classes[holderProfileKeyPrefix] != w.profile || in.finality.args.Classes[HolderDecisionKeyPrefix] != w.decision {
		return ErrHolderDecisionAdmission
	}
	if err := a.VerifyLocalHolderEOA(view.Holder); err != nil {
		return err
	}
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	decision, err := codec.decision(view.Class, body)
	if err != nil || decision.version != view.Version || !decision.identity.matches(holderFactorIdentity{
		token: view.Token, holder: view.Holder, cebEpoch: view.CEBEpoch, holderControlEpoch: decision.identity.holderControlEpoch,
	}) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	header, err := in.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	if header == nil {
		return ErrHolderDecisionAdmission
	}
	key, err := codec.profileKey(view.Holder)
	if err != nil {
		return err
	}
	raw, digest, err := a.heads.final(key)
	if err != nil {
		return err
	}
	control := decision.identity.holderControlEpoch
	if len(raw) == 0 {
		// The approved first profile is the ordinary positive epoch-zero
		// initialization, not a restrictive or inferred successor.
		f := decision.eligibility
		if len(digest) != 0 || control != 0 || view.Version != 1 ||
			!(f.mayHold || f.maySend || f.mayReceive || decision.financialCrime.cleared) {
			return ErrHolderDecisionAdmission
		}
		// The locally executed parent is a mandatory independent read source,
		// not the proof of first-ever use. The class proof remains mandatory.
		prior, e := in.finality.readPriorHolderFinal(header, key)
		if e != nil || len(prior.encoded) != 0 || len(prior.commitment) != 0 {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		first, ok := w.profile.owner().(holderFirstProfileEvidenceOwner)
		if !ok {
			return ErrHolderDecisionAdmission
		}
		if err = first.VerifyHolderProfileFirst(header, bytes.Clone(view.Holder)); err != nil {
			return err
		}
	} else {
		// The current slot must also be continuous with the actual native
		// prior execution or the same original import's committed promotion.
		if err = in.finality.verifyCurrentHolderLineage(header, key, raw, digest); err != nil {
			return err
		}
		// The same F2 class supplies its independently authenticated current
		// origin, commitment and control epoch; do not derive them from raw.
		expected, e := w.profile.CurrentHolderFinalProfile(header, bytes.Clone(view.Holder))
		if e != nil {
			return e
		}
		epoch, e := codec.profileEnvelope(key, raw)
		if e != nil {
			return e
		}
		fields, e := codec.fields(raw, 5)
		if e != nil || epoch != control || expected.controlEpoch != control || len(expected.origin) != 32 ||
			!bytes.Equal(fields[4], expected.origin) || !bytes.Equal(digest, expected.commitment) {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
	}
	after, afterDigest, err := a.heads.final(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(after, raw) || !bytes.Equal(afterDigest, digest) {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// StageOwned is the consuming entry for the original native holder
// destination route. The operation is the original write capability;
// callers cannot select an import owner, proof source, origin or second
// journal. The native transport owner authenticates the full request and
// retains the original fee/refund and output-publishing obligation.
func (w *HolderNativeWriter) StageOwned(operation *rollbackOperation, request HolderDecisionRequest,
	charge func(uint64) error) ([]*vmcommon.VMOutput, error) {
	if w == nil || operation == nil || operation.owner == nil {
		return nil, ErrHolderDecisionAdmission
	}
	importer := w.admission.inputs().finality
	policy := w.admission.NativeHolderPolicy()
	if policy == nil || policy.admission != w.admission || importer == nil || importer.args.Classes[holderProfileKeyPrefix] != w.profile ||
		importer.args.Classes[HolderDecisionKeyPrefix] != w.decision {
		return nil, operation.withWrite(operation.owner, w.admission.args.Accounts, func() error {
			return ErrHolderDecisionAdmission
		})
	}
	return stageNativeHolderProfileDecision(operation, w.admission, importer, request, charge, w)
}

// StageOwnedNativeDecision is the writer-side producer for an authenticated
// native destination original. The transport owner must authenticate its
// destination, class, and exact record/certificate bytes before invoking
// this consumer; this method installs no dispatcher or source-half effect.
// The existing operation and fee owner remain the sole journal/charge owner.
// Resolve CAS from the independent native parent/current class, never from
// an invented wire field or an unproved current slot.
func (w *HolderNativeWriter) StageOwnedNativeDecision(operation *rollbackOperation, class HolderDecisionClass,
	receiver, body, certificate []byte, charge func(uint64) error) ([]*vmcommon.VMOutput, error) {
	if w == nil || w.admission == nil || operation == nil || operation.owner == nil {
		return nil, ErrHolderDecisionAdmission
	}
	a := w.admission
	var request HolderDecisionRequest
	err := operation.withWrite(operation.owner, a.args.Accounts, func() error {
		return verifyReadOnlyNativeState(operation.owner.stores, func() error {
			if len(body) > holderSyntheticRecordBytes || len(certificate) > holderSyntheticRecordBytes {
				return ErrHolderDecisionAdmission
			}
			codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
			if err != nil {
				return err
			}
			record, err := codec.decision(class, body)
			if err != nil || !bytes.Equal(receiver, record.identity.holder) ||
				a.args.Coordinator.ComputeId(receiver) != a.args.Coordinator.SelfId() {
				return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
			}
			c, ok := w.decision.owner().(*holderNativeClassOwner)
			if !ok || c == nil || c.writer != w {
				return ErrHolderDecisionAdmission
			}
			in := a.inputs()
			if check.IfNil(in.source) {
				return ErrHolderDecisionAdmission
			}
			header, err := in.source.EvaluatedHeaderTimeContext()
			if err != nil {
				return err
			}
			key, err := HolderDecisionKey(class, record.identity.token, record.identity.holder)
			if err != nil {
				return err
			}
			var predecessor []byte
			if record.version == 1 {
				if err = c.first(header, key); err != nil {
					return err
				}
			} else {
				prior, _, e := c.canonical(header, key)
				if e != nil || binary.BigEndian.Uint64(prior.version) != record.version-1 {
					return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
				}
				predecessor = bytes.Clone(prior.commitment)
			}
			request = HolderDecisionRequest{Class: class, Token: bytes.Clone(record.identity.token),
				Holder: bytes.Clone(record.identity.holder), CEBEpoch: record.identity.cebEpoch,
				Version: record.version, Predecessor: predecessor, Body: bytes.Clone(body), Certificate: bytes.Clone(certificate)}
			return nil
		}, ErrHolderDecisionAdmission)
	})
	if err != nil {
		return nil, err
	}
	// StageOwned rechecks the class and CAS at the owning write boundary.
	return w.StageOwned(operation, request, charge)
}

type registeredHolderClass struct {
	writer  *HolderNativeWriter
	profile bool
}

func (c *registeredHolderClass) owner() FinalityRecordClass {
	w := c.writer
	w.mut.RLock()
	defer w.mut.RUnlock()
	if c.profile {
		return w.profileOwner
	}
	return w.decisionOwner
}

// Structural profile/decision validation stays in the sole registered class
// on both original admission and canonical promotion. This preserves the
// reviewed F2 representation and native B3 at the actual owning boundary.
func (c *registeredHolderClass) validate(key []byte, version uint64, predecessor, body []byte) error {
	if c == nil || c.writer == nil || version == 0 || c.writer.admission == nil {
		return ErrHolderDecisionAdmission
	}
	a := c.writer.admission
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	if c.profile {
		if !bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) || version != 1 || len(predecessor) != 0 {
			return ErrHolderDecisionAdmission
		}
		fields, err := codec.fields(key[len(holderProfileKeyPrefix):], 1)
		if err != nil {
			return err
		}
		expected, err := codec.profileKey(fields[0])
		if err != nil || !bytes.Equal(expected, key) {
			return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		epoch, err := codec.readProfile(body)
		if err != nil || epoch != 0 {
			return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		return a.VerifyLocalHolderEOA(fields[0])
	}
	if !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) || (version == 1 && len(predecessor) != 0) || (version > 1 && len(predecessor) != a.codec.hasher.Size()) {
		return ErrHolderDecisionAdmission
	}
	fields, err := codec.fields(key[len(HolderDecisionKeyPrefix):], 3)
	if err != nil {
		return err
	}
	class := HolderDecisionClass(fields[0])
	record, err := codec.decision(class, body)
	if err != nil || record.version != version || !bytes.Equal(fields[1], record.identity.token) || !bytes.Equal(fields[2], record.identity.holder) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	expected, err := HolderDecisionKey(class, fields[1], fields[2])
	if err != nil || !bytes.Equal(expected, key) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return a.VerifyLocalHolderEOA(fields[2])
}

// Generic standalone finality staging is not the holder destination
// operation. The private class-owned admission is used only after the
// holder writer has verified the current native admission and proof.
func (c *registeredHolderClass) Admit([]byte, uint64, []byte, []byte) error {
	return ErrHolderDecisionAdmission
}

func (c *registeredHolderClass) admitOwnedHolder(key []byte, version uint64, predecessor, body []byte) error {
	if err := c.validate(key, version, predecessor, body); err != nil {
		return err
	}
	owner := c.owner()
	if check.IfNil(owner) {
		return ErrHolderDecisionAdmission
	}
	return owner.Admit(key, version, predecessor, body)
}

func (c *registeredHolderClass) FinalizationGas(encodedLength, registeredItems int) uint64 {
	owner := c.owner()
	if check.IfNil(owner) {
		return 0
	}
	return owner.FinalizationGas(encodedLength, registeredItems)
}

func (c *registeredHolderClass) VerifyPromotion(key []byte, version uint64, predecessor, body []byte) error {
	if err := c.validate(key, version, predecessor, body); err != nil {
		return err
	}
	factOwner := c.owner()
	owner, ok := factOwner.(finalityRecordPromotionGate)
	if !ok || check.IfNil(factOwner) {
		return ErrHolderDecisionAdmission
	}
	return owner.VerifyPromotion(key, version, predecessor, body)
}

type registeredHolderProfileClass struct{ registeredHolderClass }

func (c *registeredHolderProfileClass) IsInterfaceNil() bool { return c == nil }

func (c *registeredHolderProfileClass) CurrentHolderFinalProfile(header *HeaderTimeContext, holder []byte) (holderFinalProfileState, error) {
	owner, ok := c.owner().(holderFinalProfileOwner)
	if !ok || check.IfNil(owner) {
		return holderFinalProfileState{}, ErrHolderDecisionAdmission
	}
	return owner.CurrentHolderFinalProfile(header, holder)
}

type registeredHolderDecisionClass struct{ registeredHolderClass }

func (c *registeredHolderDecisionClass) IsInterfaceNil() bool { return c == nil }

func (c *registeredHolderDecisionClass) CurrentHolderFinalState(header *HeaderTimeContext, view HolderDecisionView) (holderFinalReadState, error) {
	owner, ok := c.owner().(holderFinalReadOwner)
	if !ok || check.IfNil(owner) {
		return holderFinalReadState{}, ErrHolderDecisionAdmission
	}
	return owner.CurrentHolderFinalState(header, view)
}

func (c *registeredHolderDecisionClass) VerifyHolderProfileComposition(profile holderFinalProfileOwner, view HolderDecisionView,
	origin, profileFinal, decisionFinal, body, certificate []byte) error {
	return c.verifyHolderProfileComposition(profile, view, origin, profileFinal, decisionFinal, body, certificate, nil, nil)
}

func (c *registeredHolderDecisionClass) verifyHolderProfileComposition(profile holderFinalProfileOwner, view HolderDecisionView,
	origin, profileFinal, decisionFinal, body, certificate []byte, costs *[]uint64, executionGas *uint64) error {
	if profile != c.writer.profile {
		return ErrHolderDecisionAdmission
	}
	w := c.writer
	w.mut.RLock()
	actualProfile, actualDecision := w.profileOwner, w.decisionOwner
	w.mut.RUnlock()
	if check.IfNil(actualProfile) || check.IfNil(actualDecision) {
		return ErrHolderDecisionAdmission
	}
	if native, ok := actualDecision.(*holderNativeClassOwner); ok {
		return native.verifyHolderProfileComposition(actualProfile, view, origin, profileFinal, decisionFinal, body, certificate, costs, executionGas)
	}
	return actualDecision.VerifyHolderProfileComposition(actualProfile, view, origin, profileFinal, decisionFinal, body, certificate)
}

var _ holderFinalProfileOwner = (*registeredHolderProfileClass)(nil)
var _ holderProfileProofOwner = (*registeredHolderDecisionClass)(nil)

package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// errInitialSupplyActionUnbound refuses a policy read that is not bound to
// one exact authenticated native first-supply original. An action policy is
// never a generic answer for a digest it did not see authenticated.
var errInitialSupplyActionUnbound = errors.New("DRWA initial supply action policy: no authenticated action bound")

// errInitialSupplyActionSelectionUnavailable refuses missing competent evidence.
// Entry 280 selects synthetic engineering values only; operational selection stays held.
var errInitialSupplyActionSelectionUnavailable = errors.New("DRWA initial supply action policy: competent selection unavailable")

// The admitted SP2-48 48-S01 option A increase row (owner entry 271):
// B3, C1, C4, D1 and E1 required; C2 and C3 are not applicable as forward
// debit/credit. Part A L3100-3109 requires D1 in both ordinary directions.
// The programme owner independently reads the CEB row; the native consumer
// (validateSupplyProgramme) requires both tables to be identical.
const (
	nativeInitialSupplyIncreaseRequired      = supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1
	nativeInitialSupplyIncreaseNotApplicable = supplyFactorC2 | supplyFactorC3
)

// nativeInitialSupplyActionSelected carries the values that need a
// competent selection or observation. Each is cross-checked against authoritative native data where
// such data exist; none of them can widen what the native readers observe.
type nativeInitialSupplyActionSelected struct {
	// PS-2: the P05 PA/SA certificate limits (49-Q4 remains measured limits).
	certificate certificateLimits
	// PS-3: interpretation of the current CEB max_cumulative_issued bytes.
	capped bool
	cap    *big.Int
	// PS-4: trie version of the origin position leaf write.
	leafVersion core.TrieNodeVersion
	// PS-5: programme ownership/denominator assessment (48-S04/S07).
	ownershipClear bool
}

// nativeInitialSupplyActionSelection is the competent owner of the PS-1..PS-5
// inputs for the exact current scope. Entry 280 permits a detached synthetic
// component; no operational supplier is installed.
type nativeInitialSupplyActionSelection interface {
	// PS-1: the current manifest/profile identity competently selected for
	// this exact scope (entry-205 runtime digests remain HOLD, entry 255).
	SelectedInitialSupplyProfile(*HeaderTimeContext, nativeInitialSupplyProfileBinding) (LocalDependencyReference, error)
	SelectedInitialSupplyAction(*HeaderTimeContext, nativeInitialSupplyProfileBinding, []byte, *big.Int, int) (nativeInitialSupplyActionSelected, error)
	IsInterfaceNil() bool
}

// nativeInitialSupplyActionPolicy is the P3 exact action-policy owner for the
// first origin-only SETUP FT issuance (Part A L6286-6291, L11048; Part B
// L982-984). It belongs to exactly one classified native ingress and reads
// only that ingress's Setup and holder admission. It is constructed
// detached: installing it as nativeFirstSupplyIngress.policy is held by the
// entry-252 F09 standing gate until the joined positive order proof exists.
type nativeInitialSupplyActionPolicy struct {
	ingress   *nativeFirstSupplyIngress
	selection nativeInitialSupplyActionSelection
}

var _ supplyActionPolicyReader = (*nativeInitialSupplyActionPolicy)(nil)
var _ nativeInitialSupplyC01ProfilePolicy = (*nativeInitialSupplyActionPolicy)(nil)
var _ supplyActionPolicyReader = (*nativeInitialSupplyBoundAction)(nil)
var _ nativeInitialSupplyC01ProfilePolicy = (*nativeInitialSupplyBoundAction)(nil)

// newClassifiedInitialSupplyActionPolicy constructs the owner for the exact
// classified ingress. It does not attach it. An absent selection owner is
// allowed: every bound read then refuses with the exact unavailable error.
func (r *nativeFirstSupplyIngress) newClassifiedInitialSupplyActionPolicy(selection nativeInitialSupplyActionSelection) (*nativeInitialSupplyActionPolicy, error) {
	if r == nil || !r.belongsTo(r.setup) || !check.IfNil(r.policy) {
		return nil, errSupplyAccounting
	}
	return &nativeInitialSupplyActionPolicy{ingress: r, selection: selection}, nil
}

func (p *nativeInitialSupplyActionPolicy) IsInterfaceNil() bool { return p == nil }

func (p *nativeInitialSupplyActionPolicy) attached() bool {
	return p != nil && p.ingress != nil && p.ingress.belongsTo(p.ingress.setup)
}

// ReadSupplyAction of the unbound owner always refuses: the policy is only
// for the one exact authenticated action it was bound to.
func (p *nativeInitialSupplyActionPolicy) ReadSupplyAction(*HeaderTimeContext, lifecycleReadView, []byte) (supplyActionPolicy, error) {
	return supplyActionPolicy{}, errInitialSupplyActionUnbound
}

// VerifyCurrentC01SupplyProfile of the unbound owner always refuses.
func (p *nativeInitialSupplyActionPolicy) VerifyCurrentC01SupplyProfile(*HeaderTimeContext, nativeInitialSupplyProfileBinding) error {
	return errInitialSupplyActionUnbound
}

// nativeInitialSupplyBoundAction is the owner bound to one exact native
// original: the P05 body decoded from its authenticated call data, the exact
// authenticated body bytes, their P05 digest and the selected physical limits
// that decoded them.
type nativeInitialSupplyBoundAction struct {
	owner   *nativeInitialSupplyActionPolicy
	body    supplyActionBody
	payload []byte
	digest  []byte
	limits  initialSupplyPhysicalLimits
}

func (b *nativeInitialSupplyBoundAction) IsInterfaceNil() bool { return b == nil }

// bindInitialSupplyAction binds the owner to the exact authenticated
// original. The native source observation must match this transaction on
// this shard. The action is not supplied by the caller: it is decoded from
// the authenticated call data with the native original owner's own argument
// parser, and the bound payload must be exactly the authenticated first
// argument, so that the P05 digest is computed over the authenticated bytes.
func (p *nativeInitialSupplyActionPolicy) bindInitialSupplyAction(tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization,
	parser process.ArgumentsParser, limits initialSupplyPhysicalLimits) (*nativeInitialSupplyBoundAction, error) {
	if !p.attached() || tx == nil || check.IfNil(parser) || !auth.MatchesOriginal(tx, p.ingress.setup.args.Coordinator.SelfId()) ||
		!bytes.Equal(tx.SndAddr, tx.RcvAddr) {
		return nil, errSupplyAccounting
	}
	name, arguments, err := parser.ParseCallData(string(tx.Data))
	if err != nil || name != NativeInitialSupplyFunctionName || len(arguments) != 2 {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	// As for the native holder-decision original (holderNativeDecisionIngress.go):
	// the parsed arguments must re-encode to exactly the authenticated bytes.
	canonical := name + "@" + hex.EncodeToString(arguments[0]) + "@" + hex.EncodeToString(arguments[1])
	if !bytes.Equal(tx.Data, []byte(canonical)) {
		return nil, errSupplyAccounting
	}
	decoded, err := decodeFirstSupplyPhysical(p.ingress.setup.codec, arguments, limits)
	if err != nil {
		return nil, err
	}
	inner := &vmcommon.ContractCallInput{Function: decoded.body.function, RecipientAddr: bytes.Clone(tx.SndAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), CallValue: big.NewInt(0), CallType: vm.DirectCall,
			Arguments: decoded.inner.Arguments}}
	bound, err := p.bindAuthenticatedOrigin(tx.SndAddr, decoded.body, inner, limits)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(bound.payload, arguments[0]) {
		return nil, errSupplyAccounting
	}
	return bound, nil
}

// bindAuthenticatedOrigin checks the exact current native first-supply
// action: origin-only ordinary FT local mint, first SupplyState action nonce,
// genesis CEB epoch. Its payload is the single existing P05 preimage and its
// digest the existing P05 digest of that payload. Production reaches it only
// through bindInitialSupplyAction, with the decoded authenticated action.
func (p *nativeInitialSupplyActionPolicy) bindAuthenticatedOrigin(signer []byte, body supplyActionBody,
	inner *vmcommon.ContractCallInput, limits initialSupplyPhysicalLimits) (*nativeInitialSupplyBoundAction, error) {
	if !p.attached() || inner == nil || len(signer) == 0 || !bytes.Equal(signer, body.origin) ||
		p.ingress.setup.args.Coordinator.ComputeId(signer) != p.ingress.setup.args.Coordinator.SelfId() ||
		body.class != supplyOrdinaryIncrease || body.function != core.BuiltInFunctionESDTLocalMint ||
		body.family != uint32(core.Fungible) || body.actionNonce != 0 || body.nonce != 0 ||
		body.previousNonce != 0 || body.epoch != registrationGenesisEpoch {
		return nil, errSupplyAccounting
	}
	codec, err := boundedInitialSupplyCodec(p.ingress.setup.codec, limits)
	if err != nil {
		return nil, err
	}
	payload, err := encodeExactSupplyBody(codec, body, inner, limits.amountBytes)
	if err != nil {
		return nil, err
	}
	digest, err := certificateDigest(codec, payload)
	if err != nil {
		return nil, err
	}
	return &nativeInitialSupplyBoundAction{owner: p, body: cloneInitialSupplyBody(body), payload: payload, digest: digest, limits: limits}, nil
}

func cloneInitialSupplyBody(b supplyActionBody) supplyActionBody {
	b.token, b.cebHash, b.origin, b.evidence = bytes.Clone(b.token), bytes.Clone(b.cebHash), bytes.Clone(b.origin), bytes.Clone(b.evidence)
	b.schema, b.construction, b.retirement = bytes.Clone(b.schema), bytes.Clone(b.construction), bytes.Clone(b.retirement)
	if b.quantity != nil {
		b.quantity = new(big.Int).Set(b.quantity)
	}
	return b
}

// matchesView requires the exact current SETUP view of the bound action.
func (b *nativeInitialSupplyBoundAction) matchesView(view lifecycleReadView) bool {
	return view.activation == "Active" && view.lifecycle == "SETUP" && bytes.Equal(view.token, b.body.token) &&
		bytes.Equal(view.cebHash, b.body.cebHash) && view.cebEpoch == b.body.epoch &&
		bytes.Equal(view.supplyOrigin, b.body.origin) && view.tokenType == b.body.family &&
		view.supplyOriginShard == b.owner.ingress.setup.args.Coordinator.SelfId()
}

func (b *nativeInitialSupplyBoundAction) ReadSupplyAction(header *HeaderTimeContext, view lifecycleReadView, digest []byte) (supplyActionPolicy, error) {
	var none supplyActionPolicy
	if b == nil || !b.owner.attached() || header == nil || !bytes.Equal(digest, b.digest) || !b.matchesView(view) {
		return none, errSupplyAccounting
	}
	facts, err := b.owner.nativeFacts(header, view)
	if err != nil {
		return none, err
	}
	return b.compose(header, view, facts)
}

// VerifyCurrentC01SupplyProfile is the selected-profile capability called by
// the native current-policy consumer with its own independently read binding.
func (b *nativeInitialSupplyBoundAction) VerifyCurrentC01SupplyProfile(header *HeaderTimeContext, binding nativeInitialSupplyProfileBinding) error {
	if b == nil || !b.owner.attached() || header == nil || !bytes.Equal(binding.digest, b.digest) || !b.matchesView(binding.view) {
		return errSupplyAccounting
	}
	return b.owner.verifySelectedProfile(header, binding)
}

// nativeInitialSupplyActionFacts are the observations of the existing native
// readers, produced only by nativeFacts in production.
type nativeInitialSupplyActionFacts struct {
	current                         *currentLocalView
	ceb                             *cebBody
	control                         HolderAppliedPlaneBinding
	positive                        supplyFactor
	normalPlane, tokenIncreaseClear bool
}

// nativeFacts reads the exact current CEB and applied plane and observes each
// required increase factor with its existing native reader. Every reader's
// refusal is final; no observation is inferred from another one.
func (p *nativeInitialSupplyActionPolicy) nativeFacts(header *HeaderTimeContext, view lifecycleReadView) (nativeInitialSupplyActionFacts, error) {
	var none nativeInitialSupplyActionFacts
	a := p.ingress.holder
	in := a.inputs()
	if in.nativeCurrent == nil || in.nativeCurrent.setup != p.ingress.setup {
		return none, errSupplyAccounting
	}
	current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(view.token, view.cebEpoch)
	if err != nil || !bytes.Equal(current.hash, view.cebHash) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	ceb, err := decodeCEB(a.codec, current.body)
	if err != nil {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	// The installed native plane owner establishes the applied plane; its
	// initial plane is NORMAL (nativeInitialPlane.go). FAIL_SAFE refuses.
	control, err := a.verifyNativeHolderPlane(in, header, view.token, view.cebEpoch, view.cebHash, dependency, current)
	if err != nil || control.ActivationState != "Active" {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	facts := nativeInitialSupplyActionFacts{current: current, ceb: ceb, control: control, normalPlane: true}
	// B3: actual local EOA account at the origin (Part A L1079).
	if err = a.VerifyLocalHolderEOA(view.supplyOrigin); err != nil {
		return none, err
	}
	facts.positive |= supplyFactorB3
	// C1/C4 and D1 from the registered native F07 pair at the SETUP origin.
	if err = verifyNativeFirstSupplyHolderFactors(a, header, view); err != nil {
		return none, err
	}
	facts.positive |= supplyFactorC1 | supplyFactorC4 | supplyFactorD1
	// E1: the token-scope TOKEN_SUPPLY_INCREASE emergency head (C-N3).
	if err = a.verifyNativeTokenSupplyIncreaseClearance(header, view, current, control); err != nil {
		return none, err
	}
	facts.positive |= supplyFactorE1
	facts.tokenIncreaseClear = true
	return facts, nil
}

// compose joins the exact action, the current CEB's independent PA/SA pair,
// the selected C01 P3 row and the competent selection into the policy.
func (b *nativeInitialSupplyBoundAction) compose(header *HeaderTimeContext, view lifecycleReadView,
	facts nativeInitialSupplyActionFacts) (supplyActionPolicy, error) {
	var none supplyActionPolicy
	a := b.owner.ingress.holder
	current, ceb := facts.current, facts.ceb
	control := facts.control
	if current == nil || ceb == nil || !facts.normalPlane || !facts.tokenIncreaseClear ||
		facts.positive != nativeInitialSupplyIncreaseRequired || control.ActivationState != "Active" ||
		len(control.NetworkDomain) != a.codec.hasher.Size() || control.Shard != view.supplyOriginShard ||
		!bytes.Equal(current.token, view.token) || current.epoch != view.cebEpoch || !bytes.Equal(current.hash, view.cebHash) ||
		!bytes.Equal(ceb.token, view.token) || ceb.epoch != view.cebEpoch || ceb.tokenType != view.tokenType ||
		!bytes.Equal(ceb.supplyOrigin, view.supplyOrigin) || ceb.supplyOriginShard != view.supplyOriginShard ||
		!bytes.Equal(ceb.closurePlan, view.closurePlan) || len(ceb.perNonceCapPolicy) != 0 {
		return none, errSupplyAccounting
	}
	material, err := readNativeSupplyAuthorityMaterial(current, a.args.AuthorityMaterialLimits)
	if err != nil {
		return none, err
	}
	scope, err := a.codec.frame(facts.control.NetworkDomain, material.pa.owner, material.pa.programme)
	if err != nil {
		return none, err
	}
	if err = verifyNativeInitialSupplyC01Capability(a.codec, ceb, view); err != nil {
		return none, err
	}
	profile, err := readNativeInitialSupplyProfileBinding(current, ceb, view, facts.control, scope, b.digest)
	if err != nil {
		return none, err
	}
	if err = b.owner.verifySelectedProfile(header, profile); err != nil {
		return none, err
	}
	selected, err := b.owner.selection.SelectedInitialSupplyAction(header, cloneInitialSupplyProfileBinding(profile), bytes.Clone(ceb.maxCumulativeIssued), new(big.Int).Set(b.body.quantity), b.limits.amountBytes)
	if err != nil {
		return none, err
	}
	cumulativeCap, err := matchInitialSupplyCap(ceb.maxCumulativeIssued, selected, b.limits.amountBytes)
	if err != nil {
		return none, err
	}
	version := selected.leafVersion
	if selected.certificate.members == 0 || selected.certificate.bytes == 0 || selected.certificate.lifetime == 0 ||
		selected.certificate.bytes > uint64(b.limits.certificateBytes) || !validWriteLeafVersion(&version) || !selected.ownershipClear {
		return none, errSupplyAccounting
	}
	return supplyActionPolicy{
		domain: bytes.Clone(facts.control.NetworkDomain), scope: scope, digest: bytes.Clone(b.digest),
		pa: activationSet(material.pa), sa: activationSet(material.sa), limits: selected.certificate,
		cumulativeCap: cumulativeCap, leafVersion: &version,
		profileResolved: true, capability: true, nativeOriginSigned: true, normalPlane: true,
		tokenSupplyIncreaseClear: true, ownershipClear: true, ordinaryLifecycleAllowed: true,
		factors:  ordinarySupplyFactorTable{required: nativeInitialSupplyIncreaseRequired, notApplicable: nativeInitialSupplyIncreaseNotApplicable},
		positive: facts.positive,
	}, nil
}

// verifySelectedProfile requires the competent selection to name exactly the
// current CEB's retained manifest/profile dependency, content-verified again.
func (p *nativeInitialSupplyActionPolicy) verifySelectedProfile(header *HeaderTimeContext, binding nativeInitialSupplyProfileBinding) error {
	if check.IfNil(p.selection) {
		return errInitialSupplyActionSelectionUnavailable
	}
	selected, err := p.selection.SelectedInitialSupplyProfile(header, cloneInitialSupplyProfileBinding(binding))
	if err != nil {
		return err
	}
	ref, hasher := binding.manifestProfile.reference, p.ingress.setup.codec.hasher
	if string(ref.Kind) != cebManifestKind || len(binding.manifestProfile.material) == 0 ||
		!bytes.Equal(hasher.Compute(string(binding.manifestProfile.material)), ref.Hash) ||
		!bytes.Equal(selected.Kind, ref.Kind) || !bytes.Equal(selected.ID, ref.ID) ||
		!bytes.Equal(selected.Version, ref.Version) || !bytes.Equal(selected.Hash, ref.Hash) {
		return errSupplyAccounting
	}
	return nil
}

func cloneInitialSupplyProfileBinding(b nativeInitialSupplyProfileBinding) nativeInitialSupplyProfileBinding {
	ref := b.manifestProfile.reference
	return nativeInitialSupplyProfileBinding{
		view: cloneLifecycleReadView(b.view), control: b.control.clone(), scope: bytes.Clone(b.scope), digest: bytes.Clone(b.digest),
		manifestProfile: currentManifestProfileData{material: bytes.Clone(b.manifestProfile.material), reference: LocalDependencyReference{
			Kind: bytes.Clone(ref.Kind), ID: bytes.Clone(ref.ID), Version: bytes.Clone(ref.Version), Hash: bytes.Clone(ref.Hash)}},
	}
}

// matchInitialSupplyCap reads the authoritative current CEB bytes. Absent
// bytes are an explicitly unbounded cap (Part A L2559, L3011) only when the
// selection agrees; present bytes must be exactly the PS-3 canonical
// unsigned big-endian form of the selected value (zero as one 0x00 byte).
func matchInitialSupplyCap(raw []byte, selected nativeInitialSupplyActionSelected, amountBytes int) (*big.Int, error) {
	if len(raw) == 0 {
		if selected.capped || selected.cap != nil {
			return nil, errSupplyAccounting
		}
		return nil, nil
	}
	if !selected.capped || !supplyIntegerFits(selected.cap, amountBytes) {
		return nil, errSupplyAccounting
	}
	encoded := selected.cap.Bytes()
	if len(encoded) == 0 {
		encoded = []byte{0}
	}
	if !bytes.Equal(encoded, raw) {
		return nil, errSupplyAccounting
	}
	return new(big.Int).Set(selected.cap), nil
}

package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The route policy owner supplies the CEB-bound programme capability/profile,
// pricing, normal plane requirements, A/B/D4/E1 and applicable restrictions.
// These fields are presently not a decoded policy format in genesisCEB.go.
type nativeHolderRoutePolicyOwner interface {
	VerifyDirectHolderProfile(*HeaderTimeContext, positionTransferBinding, directHolderRouteProfile) error
	VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte, *nativeValidation.NativeOriginalSourceAuthorization) error
	IsInterfaceNil() bool
}

// NativeHolderPolicy is the native shard-local current holder policy. It
// shares the F1 writer's one exact registered promotion-aware class pair and
// the F07 admission. It creates neither a class registry nor an ingress.
type NativeHolderPolicy struct {
	nativeHolderFinalFactors
	routeProfile directHolderRouteProfile
	route        nativeHolderRoutePolicyOwner
}

var _ directHolderCurrentPolicy = (*NativeHolderPolicy)(nil)
var _ destinationHolderFactSource = (*NativeHolderPolicy)(nil)

func (p *NativeHolderPolicy) IsInterfaceNil() bool { return p == nil }

// BindLocalFinalityAndNativeHolderPolicy attaches the F1 writer's exact pair
// to the original F07 native importer and pins the classified route profile
// in the same once-only binding. Unset profile fields deny direct routes.
func (a *HolderDecisionAdmission) BindLocalFinalityAndNativeHolderPolicy(owner *FinalityImport, writer *HolderNativeWriter, positiveAmountBytes, gateGas uint64) error {
	if a == nil || owner == nil || writer == nil || writer.admission != a ||
		owner.args.Classes[holderProfileKeyPrefix] != writer.profile ||
		owner.args.Classes[HolderDecisionKeyPrefix] != writer.decision {
		return ErrHolderDecisionAdmission
	}
	p := &NativeHolderPolicy{nativeHolderFinalFactors: nativeHolderFinalFactors{admission: a},
		routeProfile: directHolderRouteProfile{positiveAmountBytes, gateGas}}
	return a.bindLocalFinality(owner, p)
}

// NativeHolderPolicy returns the installed and original-bound composition,
// not an admission result; callers must invoke the existing owned predicates.
func (a *HolderDecisionAdmission) NativeHolderPolicy() *NativeHolderPolicy {
	if a == nil {
		return nil
	}
	a.mut.RLock()
	defer a.mut.RUnlock()
	if a.finality == nil {
		return nil
	}
	return a.nativePolicy
}

// withDirectCurrent uses the existing F07 exact local CEB/lifecycle and
// evaluated header reader in a read-only native boundary. No independent
// journal writes are permitted and no positive route is created here.
func (p *NativeHolderPolicy) withDirectCurrent(header *HeaderTimeContext, binding positionTransferBinding, read func() error) error {
	return p.withDirectCurrentOn(nil, header, binding, read)
}

// withDirectCurrentOn borrows the original route's existing native lifecycle
// reader when there is an active original operation. The standalone read
// boundary creates no persistence or write owner and is only for observations
// outside an original operation; an original must not reenter it.
func (p *NativeHolderPolicy) withDirectCurrentOn(original *currentLifecycleReader, header *HeaderTimeContext, binding positionTransferBinding, read func() error) error {
	if p == nil || p.admission == nil || header == nil || read == nil {
		return errDirectHolderRoute
	}
	a := p.admission
	in := a.inputs()
	if in.finality == nil || check.IfNil(in.source) {
		return errDirectHolderRoute
	}
	identity, shard := header.HeaderIdentity()
	in.finality.mut.Lock()
	executing, _, _, err := in.finality.executingBlock()
	in.finality.mut.Unlock()
	if err != nil || shard != a.args.Coordinator.SelfId() || !bytes.Equal(executing, identity) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	_, blockEpoch, _, round, err := header.ExecutionCoordinates()
	if err != nil {
		return err
	}
	if err = in.finality.args.Activation(blockEpoch, round); err != nil {
		return err
	}
	hash, dependency, err := a.args.Dependencies.VerifyCurrentEpoch(binding.token, binding.epoch)
	if err != nil {
		return err
	}
	if !bytes.Equal(hash, binding.cebHash) {
		return errDirectHolderRoute
	}
	applyRead := func(reader *currentLifecycleReader) (*vmcommon.VMOutput, error) {
		return reader.withBoundCurrentAndApply(header, binding.token, binding.epoch, hash, dependency, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
			if v.activation != "Active" || v.lifecycle != "OPEN" || v.tokenType != uint32(core.Fungible) || !bytes.Equal(v.closurePlan, []byte("preserve-and-close")) {
				return nil, errDirectHolderRoute
			}
			if err := verifyReadOnlyNativeState(reader.boundary.stores, read, errDirectHolderRoute); err != nil {
				return nil, err
			}
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}, nil)
	}
	if original != nil {
		if !p.ownsOriginalLifecycle(original) {
			return errDirectHolderRoute
		}
		_, err = applyRead(original)
		return err
	}
	host, err := newSetupCurrentHost(a.codec, in.source, a.args.Coordinator)
	if err != nil {
		return err
	}
	current, err := newCurrentLocalDependencies(a.args.Accounts, a.codec.marshaller, a.codec.hasher, a.codec.maxBytes, a.codec.maxBytes/2, host)
	if err != nil {
		return err
	}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, boundary, in.source, a.args.Coordinator)
	if err != nil {
		return err
	}
	return boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return applyRead(reader)
	})
}

// ownsOriginalLifecycle admits only the once-bound F07 policy and the same
// native shard's setup/local-state reader. Its own active boundary predicate
// is still mandatory at the time of each read.
func (p *NativeHolderPolicy) ownsOriginalLifecycle(reader *currentLifecycleReader) bool {
	if p == nil || p.admission == nil || p.admission.NativeHolderPolicy() != p ||
		reader == nil || reader.current == nil || reader.current.codec == nil || reader.current.codec.state == nil ||
		reader.boundary == nil || !reader.boundary.nativeOwned || len(reader.boundary.stores) != 1 {
		return false
	}
	a := p.admission
	host, ok := reader.current.host.(*setupCurrentHost)
	return ok && host != nil && reader.host == host &&
		reader.source == a.inputs().source && host.source == reader.source &&
		reader.coordinator == a.args.Coordinator && host.coordinator == reader.coordinator &&
		reader.current.codec.state.accounts == a.args.Accounts && reader.boundary.stores[0] == a.args.Accounts &&
		reader.current.codec.marshaller == a.codec.marshaller && reader.current.codec.hasher == a.codec.hasher &&
		reader.current.codec.maxBytes == a.codec.maxBytes && reader.current.maxReferences == a.codec.maxBytes/2
}

// nativeOriginalHolderPolicy is the operation-local direct adapter. Its
// field is the original SetupShard.localState lifecycle reader; no new owner
// or rollback boundary is constructed here.
type nativeOriginalHolderPolicy struct {
	*NativeHolderPolicy
	reader     *currentLifecycleReader
	sourceAuth *nativeValidation.NativeOriginalSourceAuthorization
}

var _ directHolderCurrentPolicy = (*nativeOriginalHolderPolicy)(nil)

func (p *NativeHolderPolicy) directPolicyForOriginal(reader *currentLifecycleReader) (*nativeOriginalHolderPolicy, error) {
	if !p.ownsOriginalLifecycle(reader) {
		return nil, errDirectHolderRoute
	}
	return &nativeOriginalHolderPolicy{NativeHolderPolicy: p, reader: reader}, nil
}

// directPolicyForAuthenticatedOriginal retains the existing native original
// observation for policy capability and restrictions. The source transaction
// owner alone established its guardian/relay classification. A local reader
// or a signature-only observation cannot substitute for that owner.
func (p *NativeHolderPolicy) directPolicyForAuthenticatedOriginal(reader *currentLifecycleReader, tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization) (*nativeOriginalHolderPolicy, error) {
	bound, err := p.directPolicyForOriginal(reader)
	if err != nil {
		return nil, err
	}
	if !auth.MatchesOriginal(tx, reader.coordinator.SelfId()) {
		return nil, errDirectHolderRoute
	}
	bound.sourceAuth = auth
	return bound, nil
}

func (p *nativeOriginalHolderPolicy) IsInterfaceNil() bool { return p == nil }

func (p *nativeOriginalHolderPolicy) VerifyDirectHolderProfile(header *HeaderTimeContext, binding positionTransferBinding, profile directHolderRouteProfile) error {
	if p == nil {
		return errDirectHolderRoute
	}
	return p.NativeHolderPolicy.verifyDirectHolderProfileOn(p.reader, header, binding, profile)
}

func (p *nativeOriginalHolderPolicy) CurrentDirectHolderFactors(header *HeaderTimeContext, binding positionTransferBinding,
	source, destination []byte, sourceHeads, destinationHeads directHolderHeads) (directHolderFactorObservation, error) {
	if p == nil {
		return directHolderFactorObservation{}, errDirectHolderRoute
	}
	var facts directHolderFactorObservation
	err := p.NativeHolderPolicy.withDirectCurrentOn(p.reader, header, binding, func() error {
		var err error
		facts, err = p.NativeHolderPolicy.CurrentDirectHolderFactors(header, binding, source, destination, sourceHeads, destinationHeads)
		return err
	})
	if err != nil {
		return directHolderFactorObservation{}, err
	}
	return facts, nil
}

// VerifyCurrentDirectSourceHolderFactors supplies only the source-side
// C2/C4/conditional C1 and D1 checks in the original FT source operation.
// The destination's holder state is never looked up on this shard. Separate
// source authentication, restrictions, capability, pricing and effect owners
// remain mandatory; this method neither reserves nor mutates anything.
func (p *nativeOriginalHolderPolicy) VerifyCurrentDirectSourceHolderFactors(header *HeaderTimeContext,
	binding positionTransferBinding, source []byte, heads directHolderHeads) error {
	if p == nil || p.NativeHolderPolicy == nil {
		return errDirectHolderRoute
	}
	source = bytes.Clone(source)
	return p.NativeHolderPolicy.withDirectCurrentOn(p.reader, header, binding, func() error {
		eligibility, crime, err := p.pair(header, binding.token, source, binding.epoch)
		if err != nil {
			return err
		}
		if err = p.verifyDirectHolderReadHeads(binding, heads, eligibility, crime); err != nil {
			return err
		}
		at, err := header.Milliseconds()
		if err != nil {
			return err
		}
		if err = checkGatedDirectSourceEligibility(eligibility.identity, uint64(at), eligibility.sourceMustRemainEligible, &eligibility.eligibility); err != nil {
			return err
		}
		return checkGatedDirectFinancialCrime(eligibility.identity, uint64(at), &crime.financialCrime)
	})
}

func (p *nativeOriginalHolderPolicy) VerifyDirectHolderRestrictions(header *HeaderTimeContext, binding positionTransferBinding, source, destination []byte) error {
	if p == nil {
		return errDirectHolderRoute
	}
	return p.NativeHolderPolicy.verifyDirectHolderRestrictionsOn(p.reader, p.sourceAuth, header, binding, source, destination)
}

func (p *NativeHolderPolicy) VerifyDirectHolderProfile(header *HeaderTimeContext, binding positionTransferBinding, profile directHolderRouteProfile) error {
	return p.verifyDirectHolderProfileOn(nil, header, binding, profile)
}

func (p *NativeHolderPolicy) verifyDirectHolderProfileOn(original *currentLifecycleReader, header *HeaderTimeContext, binding positionTransferBinding, profile directHolderRouteProfile) error {
	if p == nil || profile != p.routeProfile || profile.positiveAmountBytes == 0 || profile.gateGas == 0 {
		return errDirectHolderRoute
	}
	return p.withDirectCurrentOn(original, header, binding, func() error {
		if original == nil || check.IfNil(p.route) {
			return errDirectHolderRoute
		}
		if err := p.route.VerifyDirectHolderProfile(header, cloneDirectBinding(binding), profile); err != nil {
			return err
		}
		return p.verifyCurrentC01DirectProfile(header, binding)
	})
}

func (p *NativeHolderPolicy) VerifyDirectHolderRestrictions(header *HeaderTimeContext, binding positionTransferBinding, source, destination []byte) error {
	return p.verifyDirectHolderRestrictionsOn(nil, nil, header, binding, source, destination)
}

func (p *NativeHolderPolicy) verifyDirectHolderRestrictionsOn(original *currentLifecycleReader, auth *nativeValidation.NativeOriginalSourceAuthorization,
	header *HeaderTimeContext, binding positionTransferBinding, source, destination []byte) error {
	return p.withDirectCurrentOn(original, header, binding, func() error {
		a := p.admission
		in := a.inputs()
		if err := a.VerifyLocalHolderEOA(source); err != nil {
			return err
		}
		if err := a.VerifyLocalHolderEOA(destination); err != nil {
			return err
		}
		if check.IfNil(in.fence) {
			return errDirectHolderRoute
		}
		if err := in.fence.VerifyHolderDecisionFence(bytes.Clone(binding.token), binding.epoch); err != nil {
			return err
		}
		if original == nil || auth == nil || check.IfNil(p.route) {
			return errDirectHolderRoute
		}
		facts := auth.Snapshot()
		if facts.SourceShard != original.coordinator.SelfId() || !bytes.Equal(facts.Sender, source) ||
			len(facts.OriginalHash) != a.codec.hasher.Size() {
			return errDirectHolderRoute
		}
		// The current route owner must interpret the selected capability against
		// this exact native original. The holder identities alone do not
		// distinguish a relayed or guarded original.
		return p.route.VerifyDirectHolderRestrictions(header, cloneDirectBinding(binding), bytes.Clone(source), bytes.Clone(destination), auth)
	})
}

// VerifyNativeRecipientRestrictions is the installed F07 recipient boundary.
// The three calls (pre/native transfer/post) borrow the already-owned local
// lifecycle read and original settlement journal. The carrier supplies only
// its authenticated source effect, never the destination epoch or policy.
// Current holder C/D checks remain independently required before and after
// credit. Do not re-read source-holder state or reauthorize the source.
func (p *NativeHolderPolicy) VerifyNativeRecipientRestrictions(reader *currentLifecycleReader, header *HeaderTimeContext,
	current nativeRecipientCurrentBinding, effect *recipientSourceEffectBinding) error {
	if !p.ownsOriginalLifecycle(reader) || header == nil {
		return errDirectHolderRoute
	}
	// The pre/post caller holds the original operation and the transfer
	// caller already holds its lifecycle read. Do not reacquire that read;
	// independently require the exact original containment to remain live.
	reader.boundary.mut.Lock()
	active := reader.boundary.running && !reader.boundary.closed && reader.boundary.failure == nil
	reader.boundary.mut.Unlock()
	if !active || effect == nil || effect.record == nil || effect.item == nil ||
		effect.item.membership == nil || check.IfNil(p.route) {
		return errDirectHolderRoute
	}
	route, ok := p.route.(nativeRecipientRoutePolicyOwner)
	if !ok {
		return errDirectHolderRoute
	}
	a := p.admission
	in := a.inputs()
	member := effect.item.membership
	identity, shard := header.HeaderIdentity()
	if in.finality == nil || member.owner != in.finality || shard != member.consumer ||
		shard != a.args.Coordinator.SelfId() || member.producer == shard ||
		!bytes.Equal(member.consumerHash, identity) || effect.roles.Guarded || effect.roles.Relayed ||
		effect.identity.class != directFTKind || !sameNativeValueEffect(effect.identity, effect.record.identity) ||
		!bytes.Equal(effect.identity.token, current.position.token) ||
		!bytes.Equal(effect.destination, effect.record.destination) ||
		current.epoch != current.position.epoch || !bytes.Equal(current.hash, current.position.cebHash) ||
		check.IfNil(in.fence) {
		return errDirectHolderRoute
	}
	if err := a.VerifyLocalHolderEOA(effect.destination); err != nil {
		return err
	}
	if err := in.fence.VerifyHolderDecisionFence(bytes.Clone(effect.identity.token), current.epoch); err != nil {
		return err
	}
	// Resolve the destination's actual native current owner independently
	// of the source epoch. This does not enter another lifecycle/header
	// lease while the original position owner is already executing.
	view, dependencies, err := a.args.Dependencies.verifiedCurrentEpoch(current.position.token, current.epoch)
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(view.hash, current.hash) || !bytes.Equal(dependencies, current.dependencies) {
		return errCurrentLocalDependency
	}
	binding, err := a.verifyNativeHolderPlane(in, header, current.position.token, current.epoch, current.hash, current.dependencies, view)
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if binding.ActivationState != "Active" {
		return errDirectHolderRoute
	}
	if err = a.verifyNativeRecipientTokenForward(header, in, binding); err != nil {
		return err
	}
	// The existing competent route owner still independently interprets
	// capability, A/B, holder-local canonical receive restriction and
	// applicable D4 against the actual current CEB. It cannot be replaced
	// by this canonical token replica read or by a source holder decision.
	if err = route.VerifyNativeRecipientRestrictions(header, cloneDirectBinding(current.position), effect); err != nil {
		return err
	}
	return a.recheckNativeHolderBinding(in, header, binding, view)
}

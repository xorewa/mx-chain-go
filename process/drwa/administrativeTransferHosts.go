package drwa

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The class owner supplies the already admitted frozen purpose and profile.
// The carrier/funding owner supplies the existing output and unused-finalization
// services in the same exclusive transaction. There is no default supplier.
type administrativeTransferFrozenResolver interface {
	FrozenAdministrativeTransfer(envelope []byte) (administrativeTransferBinding, error)
}

type administrativeTransferClassServices interface {
	administrativeTransferFrozenResolver
	AdministrativeTransferLifetime(envelope []byte) (projectionLifetimeBounds, *HeaderMilliseconds, error)
	IsInterfaceNil() bool
}

type administrativeTransferCarrierServices interface {
	EmitAdministrativeTransfer(projection sourceGrantProjection, sourceShard uint32) (*vmcommon.VMOutput, error)
	FinalizeAdministrativeTransferUnused(projection sourceGrantProjection, origin []byte) error
	IsInterfaceNil() bool
}

// Keep the actual D03 admission service in front of the class-specific arm
// hooks. Embedding the two distinct interfaces preserves the generic GAS
// lifecycle and does not expose a second public ingress.
type administrativeTransferMetaHost struct {
	governedActionHost
	governedActionAdmissionHost
	classes     administrativeTransferClassServices
	carrier     administrativeTransferCarrierServices
	coordinator vmcommon.Coordinator
}

func newAdministrativeTransferMetaHost(owner governedActionHost, classes administrativeTransferClassServices, carrier administrativeTransferCarrierServices,
	coordinator vmcommon.Coordinator) (*administrativeTransferMetaHost, error) {
	admission, ok := owner.(governedActionAdmissionHost)
	if !ok || check.IfNil(owner) || check.IfNil(classes) || check.IfNil(carrier) || check.IfNil(coordinator) || coordinator.SelfId() != core.MetachainShardId {
		return nil, errAdministrativeTransfer
	}
	return &administrativeTransferMetaHost{owner, admission, classes, carrier, coordinator}, nil
}

func (h *administrativeTransferMetaHost) IsInterfaceNil() bool { return h == nil }

func (h *administrativeTransferMetaHost) FrozenAdministrativeTransfer(envelope []byte) (administrativeTransferBinding, error) {
	binding, err := h.classes.FrozenAdministrativeTransfer(bytes.Clone(envelope))
	if err != nil {
		return administrativeTransferBinding{}, err
	}
	if len(binding.source) != len(core.SystemAccountAddress) || binding.shard == core.MetachainShardId ||
		binding.shard >= h.coordinator.NumberOfShards() || h.coordinator.ComputeId(binding.source) != binding.shard {
		return administrativeTransferBinding{}, errAdministrativeTransfer
	}
	binding.source, binding.destination = bytes.Clone(binding.source), bytes.Clone(binding.destination)
	return binding, nil
}

func (h *administrativeTransferMetaHost) AdministrativeTransferLifetime(envelope []byte) (projectionLifetimeBounds, *HeaderMilliseconds, error) {
	bounds, earlier, err := h.classes.AdministrativeTransferLifetime(bytes.Clone(envelope))
	if earlier != nil {
		value := *earlier
		earlier = &value
	}
	return bounds, earlier, err
}

func (h *administrativeTransferMetaHost) EmitAdministrativeTransfer(p sourceGrantProjection, shard uint32) (*vmcommon.VMOutput, error) {
	if len(p.source) != len(core.SystemAccountAddress) || shard >= h.coordinator.NumberOfShards() ||
		h.coordinator.ComputeId(p.source) != shard || p.expiry == 0 {
		return nil, errAdministrativeTransfer
	}
	return h.carrier.EmitAdministrativeTransfer(cloneAdministrativeProjection(p), shard)
}

func (h *administrativeTransferMetaHost) FinalizeAdministrativeTransferUnused(p sourceGrantProjection, origin []byte) error {
	if len(origin) == 0 || len(p.source) != len(core.SystemAccountAddress) || h.coordinator.ComputeId(p.source) >= h.coordinator.NumberOfShards() {
		return errAdministrativeTransfer
	}
	return h.carrier.FinalizeAdministrativeTransferUnused(cloneAdministrativeProjection(p), bytes.Clone(origin))
}

func cloneAdministrativeProjection(p sourceGrantProjection) sourceGrantProjection {
	p.token, p.source, p.action, p.digest, p.body = bytes.Clone(p.token), bytes.Clone(p.source), bytes.Clone(p.action), bytes.Clone(p.digest), bytes.Clone(p.body)
	return p
}

// This reader authenticates the *historical* IN_PROGRESS GAS at its exact
// metachain key and the canonical local application of that arm's projection.
// It must use the admitted native route and local provenance, not a caller
// supplied record or a foreign database read. The transport owner supplies it;
// no fallback from an unavailable proof service is permitted.
type administrativeArmReader interface {
	ReadAppliedAdministrativeArm(actionKey, projection, evidence []byte) (armRecord []byte, err error)
	IsInterfaceNil() bool
}

// The current facts are a private read-only composition of the source's
// actual current-CEB/LRC/plane, balance/ATES and holder-policy owners. They
// are not request flags, an admitted physical representation or a new
// authorization. The existing source owner's full validation remains mandatory.
type administrativeTransferCurrentFacts struct {
	bindings, token, source, destination          []byte
	purpose, authorizationClass, plane, lifecycle string
	allowedLifecycle                              []string
	sourceValuePresent, atesAbsent                bool
	tokenAdminRestricted, sourceAdminRestricted   bool
	destinationAccepted                           bool // exact destination checks under the admitted purpose
	supplyOrigin                                  []byte
}

type administrativeTransferCurrentReader interface {
	ReadAdministrativeTransferCurrent(projection []byte) (administrativeTransferCurrentFacts, error)
	IsInterfaceNil() bool
}

// The source host strengthens the source-owner contract with independent
// exact-record checks. It preserves all admission/current-policy, unused-proof,
// funding and native effect checks of the exclusive source owner. In
// particular the current predicate and physical value services stay mandatory.
type administrativeTransferSourceHost struct {
	sourceGrantHost
	records     *sourceGrantRecords
	identity    *governedActionRecords
	armReader   administrativeArmReader
	current     administrativeTransferCurrentReader
	class       administrativeTransferClassServices
	coordinator vmcommon.Coordinator
}

func newAdministrativeTransferSourceHost(records *sourceGrantRecords, domain []byte,
	subject governedClassSubject, reader administrativeArmReader, class administrativeTransferClassServices, current administrativeTransferCurrentReader,
	coordinator vmcommon.Coordinator) (*administrativeTransferSourceHost, error) {
	if records == nil || check.IfNil(records.host) || len(domain) == 0 || len(domain) > records.codec.maxBytes ||
		!subject.tokenAffecting || !validGovernedClassSubject(subject) || check.IfNil(reader) ||
		check.IfNil(class) || check.IfNil(current) || check.IfNil(coordinator) || coordinator.SelfId() != records.shard {
		return nil, errAdministrativeTransfer
	}
	identity := &governedActionRecords{codec: records.codec, domain: bytes.Clone(domain),
		subjects: map[string]governedClassSubject{administrativeTransferClass: subject}}
	return &administrativeTransferSourceHost{records.host, records, identity, reader, current, class, coordinator}, nil
}

func (h *administrativeTransferSourceHost) IsInterfaceNil() bool { return h == nil }

type resolvedAdministrativeProjection struct {
	projection          sourceGrantProjection
	key, frozenBindings []byte
	binding             administrativeTransferBinding
	earliest, until     HeaderMilliseconds
}

// Resolve just the existing retained envelope/identity. No counter or state
// from the source shard is interpreted as metachain state.
func (h *administrativeTransferSourceHost) projection(raw []byte) (resolvedAdministrativeProjection, error) {
	c := h.records.codec
	f, err := c.unframe(raw, 6)
	if err != nil || len(f[4]) != 8 {
		return resolvedAdministrativeProjection{}, errAdministrativeTransfer
	}
	p := sourceGrantProjection{token: f[0], source: f[1], action: f[2], digest: f[3], expiry: HeaderMilliseconds(binary.BigEndian.Uint64(f[4])), body: f[5]}
	key, canonical, err := encodeSourceGrantProjection(c, p)
	if err != nil || !bytes.Equal(canonical, raw) || h.coordinator.ComputeId(p.source) != h.records.shard {
		return resolvedAdministrativeProjection{}, errAdministrativeTransfer
	}
	e, err := c.unframe(p.body, 10)
	if err != nil || !bytes.Equal(e[0], h.identity.domain) || string(e[2]) != administrativeTransferClass ||
		!bytes.Equal(e[3], p.token) || len(e[4]) != 8 || len(e[5]) != 8 || len(e[6]) != 8 || len(e[7]) != 8 {
		return resolvedAdministrativeProjection{}, errAdministrativeTransfer
	}
	proposal := governedActionProposal{subject: e[1], class: e[2], token: e[3],
		nonce: binary.BigEndian.Uint64(e[4]), earliest: HeaderMilliseconds(binary.BigEndian.Uint64(e[6])),
		until: HeaderMilliseconds(binary.BigEndian.Uint64(e[7])), payload: e[8], bindings: e[9]}
	proposed := HeaderMilliseconds(binary.BigEndian.Uint64(e[5]))
	envelope, err := h.identity.envelope(proposal, proposed)
	digest, id := h.identity.identity(p.body, proposal)
	if err != nil || !bytes.Equal(envelope, p.body) || !bytes.Equal(digest, p.digest) ||
		!bytes.Equal(id, p.action) || proposal.earliest <= proposed || proposal.until <= proposal.earliest {
		return resolvedAdministrativeProjection{}, errAdministrativeTransfer
	}
	binding, err := resolvedAdministrativeTransferBinding(envelope, h.class)
	if err != nil || binding.shard != h.records.shard || !bytes.Equal(binding.source, p.source) {
		return resolvedAdministrativeProjection{}, errAdministrativeTransfer
	}
	return resolvedAdministrativeProjection{p, key, bytes.Clone(proposal.bindings), binding, proposal.earliest, proposal.until}, nil
}

func (h *administrativeTransferSourceHost) VerifyProjection(projection, evidence []byte) error {
	resolved, err := h.projection(projection)
	if err != nil {
		return err
	}
	p := resolved.projection
	key, err := h.identity.key("action", h.identity.domain, p.action)
	if err != nil {
		return err
	}
	var record []byte
	err = verifyReadOnlyNativeState(h.records.boundary.stores, func() error {
		var readErr error
		record, readErr = h.armReader.ReadAppliedAdministrativeArm(key, bytes.Clone(projection), bytes.Clone(evidence))
		record = bytes.Clone(record)
		return readErr
	}, errAdministrativeTransfer)
	if err != nil {
		return err
	}
	f, err := h.records.codec.unframe(record, 7)
	if err != nil || !bytes.Equal(f[0], p.body) || !bytes.Equal(f[1], p.digest) ||
		string(f[2]) != "IN_PROGRESS" || len(f[3]) != 1 || f[3][0] > 1 ||
		len(f[4]) != 8 || len(f[5]) != 8 || len(f[6]) != 0 {
		return errAdministrativeTransfer
	}
	started := HeaderMilliseconds(binary.BigEndian.Uint64(f[4]))
	if p.expiry != HeaderMilliseconds(binary.BigEndian.Uint64(f[5])) || p.expiry <= started {
		return errAdministrativeTransfer
	}
	if started < resolved.earliest || started >= resolved.until {
		return errAdministrativeTransfer
	}
	return h.sourceGrantHost.VerifyProjection(bytes.Clone(projection), bytes.Clone(evidence))
}

// OPEN is a positive retained fact, never inferred from absent ATES. The
// surrounding sourceGrantRecords transition holds the same T04 boundary and
// independently checks this fact again before the native effect/closure.
func (h *administrativeTransferSourceHost) requireOpen(projection []byte) (resolvedAdministrativeProjection, error) {
	resolved, err := h.projection(projection)
	if err != nil {
		return resolvedAdministrativeProjection{}, err
	}
	return resolved, h.records.check(resolved.key, projection, "OPEN", "", nil)
}

func (h *administrativeTransferSourceHost) ValidateConsume(projection []byte) error {
	resolved, err := h.requireOpen(projection)
	if err != nil {
		return err
	}
	err = verifyReadOnlyNativeState(h.records.boundary.stores, func() error {
		facts, readErr := h.current.ReadAdministrativeTransferCurrent(bytes.Clone(projection))
		if readErr != nil {
			return readErr
		}
		return checkAdministrativeTransferCurrent(facts, resolved.binding, resolved.projection, resolved.frozenBindings)
	}, errAdministrativeTransfer)
	if err != nil {
		return err
	}
	return h.sourceGrantHost.ValidateConsume(bytes.Clone(projection))
}

// Part A 4.12: only the route-specific administrative restrictions apply
// to the source. The actual destination owner supplies the exact policy result;
// no new receiver exception, mask allocation, or ordinary source predicate is
// inferred here. A matching fact is necessary, never sufficient authorization.
func checkAdministrativeTransferCurrent(f administrativeTransferCurrentFacts, b administrativeTransferBinding, p sourceGrantProjection, frozenBindings []byte) error {
	if !bytes.Equal(f.bindings, frozenBindings) || !bytes.Equal(f.token, p.token) ||
		!bytes.Equal(f.source, p.source) || !bytes.Equal(f.destination, b.destination) ||
		f.purpose != b.purpose || f.authorizationClass != b.authorizationClass ||
		f.plane != "NORMAL" || f.lifecycle == "" || f.lifecycle == "REQUALIFYING" || !slices.Contains(f.allowedLifecycle, f.lifecycle) ||
		!f.sourceValuePresent || !f.atesAbsent || f.tokenAdminRestricted || f.sourceAdminRestricted ||
		!f.destinationAccepted || len(f.supplyOrigin) != len(core.SystemAccountAddress) ||
		f.lifecycle == "WIND_DOWN" && bytes.Equal(p.source, f.supplyOrigin) {
		return errAdministrativeTransfer
	}
	return nil
}

func (h *administrativeTransferSourceHost) VerifyUnused(projection []byte, reason string, evidence []byte) error {
	if reason != "EXPIRED" && reason != "STALE_BINDING" {
		return errAdministrativeTransfer
	}
	if _, err := h.requireOpen(projection); err != nil {
		return err
	}
	return h.sourceGrantHost.VerifyUnused(bytes.Clone(projection), reason, bytes.Clone(evidence))
}

var _ administrativeTransferArmHost = (*administrativeTransferMetaHost)(nil)
var _ governedActionAdmissionHost = (*administrativeTransferMetaHost)(nil)
var _ sourceGrantHost = (*administrativeTransferSourceHost)(nil)

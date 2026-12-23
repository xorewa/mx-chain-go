package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const administrativeTransferClass = "ADMINISTRATIVE_TRANSFER"

var errAdministrativeTransfer = errors.New("invalid DRWA administrative transfer")

// The native GAS class owner resolves the immutable, admitted purpose/body,
// including exact destination, quantity, nonce and evidence, from the retained
// envelope. It must resolve O-02 recovery circumstances/destination rules
// from the frozen CEB, not infer them from missing holder credentials. There
// is no default recovery purpose, third approval or numerical profile here.
type administrativeTransferBinding struct {
	source, destination         []byte
	shard                       uint32
	purpose, authorizationClass string
}

// An extension of the existing exclusive GAS host, not an independent ingress.
// Start must already have authenticated the exact current PA arm and versions,
// following authorization at the applicable independent class floor. The
// native owner must supply the admitted profile and publish exactly this one
// projection in the existing T04 output. Frozen resolution for observation
// must not require current versions (they may have changed after consumption).
type administrativeTransferArmHost interface {
	FrozenAdministrativeTransfer(envelope []byte) (administrativeTransferBinding, error)
	AdministrativeTransferLifetime(envelope []byte) (projectionLifetimeBounds, *HeaderMilliseconds, error)
	EmitAdministrativeTransfer(projection sourceGrantProjection, sourceShard uint32) (*vmcommon.VMOutput, error)
	// Resolve and close the admitted funding/retention obligations for the
	// canonical unused action in the same GAS boundary. No default refund.
	FinalizeAdministrativeTransferUnused(projection sourceGrantProjection, origin []byte) error
}

func administrativeTransferProjection(r *governedActionRecord, host administrativeTransferArmHost) (sourceGrantProjection, uint32, error) {
	if r == nil || string(r.proposal.class) != administrativeTransferClass || len(r.proposal.token) == 0 || r.window.earliest <= r.window.proposedAt {
		return sourceGrantProjection{}, 0, errAdministrativeTransfer
	}
	b, err := resolvedAdministrativeTransferBinding(r.envelope, host)
	if err != nil {
		return sourceGrantProjection{}, 0, err
	}
	return sourceGrantProjection{token: bytes.Clone(r.proposal.token), source: bytes.Clone(b.source),
		action: bytes.Clone(r.id), digest: bytes.Clone(r.digest), body: bytes.Clone(r.envelope), expiry: r.expiry}, b.shard, nil
}

// Resolve a frozen, admitted class independently of its currentness. Shared
// by the arm and the exact source-side verifier.
func resolvedAdministrativeTransferBinding(envelope []byte, host administrativeTransferFrozenResolver) (administrativeTransferBinding, error) {
	b, err := host.FrozenAdministrativeTransfer(bytes.Clone(envelope))
	if err != nil {
		return administrativeTransferBinding{}, err
	}
	if b.purpose == "" || len(b.source) != len(core.SystemAccountAddress) || len(b.destination) != len(core.SystemAccountAddress) || b.shard == core.MetachainShardId {
		return administrativeTransferBinding{}, errAdministrativeTransfer
	}
	switch b.authorizationClass {
	case "HOLDER_RECOVERY", "REDEMPTION", "EXTERNAL_ORDER", "PROGRAM_WIND_DOWN":
	default:
		return administrativeTransferBinding{}, errAdministrativeTransfer
	}
	b.source, b.destination = bytes.Clone(b.source), bytes.Clone(b.destination)
	return b, nil
}

// Check the existing SP2-45 bound at the actual arm coordinate, independently
// of the host's generic start-kind/lifetime response. No request expiry is used.
func administrativeTransferArm(r *governedActionRecord, host governedActionHost, context *HeaderTimeContext, arm bool, lifetime HeaderMilliseconds) (administrativeTransferArmHost, HeaderMilliseconds, error) {
	h, ok := host.(administrativeTransferArmHost)
	if !ok || !arm {
		return nil, 0, errAdministrativeTransfer
	}
	bounds, earlier, err := h.AdministrativeTransferLifetime(bytes.Clone(r.envelope))
	if err != nil {
		return nil, 0, err
	}
	expiry, err := r.window.projectionExpiryForClass(context, bounds, earlier)
	if err != nil {
		return nil, 0, err
	}
	t, err := governedTimeAt(context, core.MetachainShardId)
	if err != nil {
		return nil, 0, errors.Join(errAdministrativeTransfer, vm.DRWAKeepClass(err, err))
	}
	if expiry <= t || expiry-t != lifetime {
		return nil, 0, errAdministrativeTransfer
	}
	return h, expiry, nil
}

// Called only by the authenticated, ordinary fee-paying transaction ingress.
// The normalized receiver MUST be the retained source, not the initiating
// actor or the final beneficiary. A foreign submitter shard only routes the
// transaction using upstream ingress: it must not call this debit handler.
// Current policy, ATES absence, canonical grant, funds and native effects
// remain the mandatory sourceGrantHost's checks inside the same T04 journal.
// This component is private and not a new public transaction/codec allocation.
func (s *sourceGrantRecords) submitAdministrativeTransfer(context *HeaderTimeContext, coordinator vmcommon.Coordinator,
	sender, receiver, normalizedBody []byte, p sourceGrantProjection, evidence []byte) error {
	if s == nil || check.IfNil(coordinator) || len(sender) != len(core.SystemAccountAddress) ||
		!bytes.Equal(receiver, p.source) || !bytes.Equal(normalizedBody, p.body) ||
		coordinator.SelfId() != s.shard || coordinator.ComputeId(receiver) != s.shard {
		return errAdministrativeTransfer
	}
	// The native body retained by GAS is the complete envelope, not a
	// caller-selected operation tag. Other shard-executed classes must not
	// enter this administrative receiver route.
	fields, err := s.codec.unframe(p.body, 10)
	if err != nil || string(fields[2]) != administrativeTransferClass || !bytes.Equal(fields[3], p.token) {
		return errAdministrativeTransfer
	}
	return s.consume(context, p, evidence)
}

// Reconcile only the expiry form of F06's canonical unused closure. A source
// observation of OPEN or CONSUMED is not terminal; a stale-binding closure
// needs the action-specific safe terminal mapping, not this expiry rule.
// No local clock or missing ACK is ever a substitute for a source witness.
// Retain the exact arm coordinates so a duplicate verifies the same grant.
func (g *governedActionRecords) reconcileAdministrativeTransferUnused(context *HeaderTimeContext, reader *ConvergenceHost, id, evidence []byte) error {
	host, ok := g.host.(administrativeTransferArmHost)
	if !ok || reader == nil || reader.args.Accounts != g.codec.state.accounts {
		return errAdministrativeTransfer
	}
	return executeWithHeaderTime(g.boundary, g.timeSource, context, func() (*vmcommon.VMOutput, error) {
		r, key, value, err := g.load(id)
		if err != nil {
			return nil, err
		}
		if r.expiry <= r.started || r.status != "IN_PROGRESS" && (r.status != "EXPIRED" || r.reason != "EXPIRED") {
			return nil, errAdministrativeTransfer
		}
		snapshot := []governedActionWrite{{key, value}}
		counter, err := g.counterSnapshot(r)
		if err != nil {
			return nil, err
		}
		snapshot = append(snapshot, counter)
		var members []governedActionMember
		var activeKey, activeValue []byte
		if r.status == "IN_PROGRESS" {
			members, activeKey, activeValue, err = g.active(r)
			if err != nil {
				return nil, err
			}
			snapshot = append(snapshot, governedActionWrite{activeKey, activeValue})
		}
		p, observation, err := readAdministrativeTransferSource(r, host, reader, evidence)
		if err != nil {
			return nil, err
		}
		if observation.status != "CLOSED_UNUSED" || observation.reason != "EXPIRED" {
			return nil, errAdministrativeTransfer
		}
		_, release, err := g.lease(context)
		if err != nil {
			return nil, err
		}
		defer release()
		if err = g.unchanged(snapshot...); err != nil {
			return nil, err
		}
		if r.status == "EXPIRED" {
			return nil, nil
		}
		if err = host.FinalizeAdministrativeTransferUnused(p, bytes.Clone(observation.origin)); err != nil {
			return nil, err
		}
		if err = g.unchanged(snapshot...); err != nil {
			return nil, err
		}
		r.status, r.reason = "EXPIRED", "EXPIRED"
		encoded, err := g.encode(r)
		if err != nil {
			return nil, err
		}
		remaining := make([]governedActionMember, 0, len(members)-1)
		for _, member := range members {
			if !bytes.Equal(member.id, id) {
				remaining = append(remaining, member)
			}
		}
		aggregate, err := g.aggregate(remaining)
		if err != nil {
			return nil, err
		}
		return nil, g.save(governedActionWrite{key, encoded}, governedActionWrite{activeKey, aggregate})
	})
}

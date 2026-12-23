package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental P16 D4 record material. This construction is deliberately
// private and has no installed ingress. Owner 204/205 remain closed/HOLD.
// It supports only an explicitly selected, locally authoritative
// preserve-and-close position subject in WIND_DOWN, never a generic writer
// exception in FAIL_SAFE, SEALED, RETIRED, or another subject/locus.
const terminalPositionReconciliationTag = "DRWA/TERMINAL_POSITION_RECONCILIATION/experimental1"

type terminalReconciliationWriterFacts struct {
	head        terminalReadbackHead
	requirement reconciliationRequirement
}

// The current CEB/operation registry and scoped authority (SP2-38/27), plane
// and current recovery gate (SP2-57/58), original canonical subject admission
// (SP2-22), funding and exact source operation are owner services. Their
// absence refuses. Authorize must verify the actual CEB-pinned independent
// authority certificate over the exact body, operation identity and native
// predecessor version, including network/programme/token/purpose. No
// requester may implement or choose this adapter.
type terminalReconciliationWriterSource interface {
	ReadTerminalReconciliationWriterFacts(*HeaderTimeContext, []byte) (terminalReconciliationWriterFacts, error)
	AuthorizeTerminalReconciliation(*HeaderTimeContext, reconciliationRequirement, pendingFinalCandidate, []byte) error
	IsInterfaceNil() bool
}

func terminalReconciliationKey(c *registrationRecords, subject reconciliationSubject) ([]byte, error) {
	return c.frameBatch(true, []byte(terminalPositionReconciliationTag), subject.token, []byte(subject.class), subject.key)
}

func terminalReconciliationBody(c *registrationRecords, a reconciliationObservation) ([]byte, error) {
	s := a.subject
	return c.frameBatch(true, []byte(terminalPositionReconciliationTag), s.token, s.key, s.hash, s.cebHash,
		certificateNumber(s.epoch), []byte(s.class), binary.BigEndian.AppendUint32(nil, s.locus), a.authorityID,
		certificateNumber(a.authorityVersion), a.comparatorCommitment, certificateNumber(uint64(a.validFrom)),
		certificateNumber(uint64(a.validUntil)), []byte(a.disposition))
}

// Verify local native locus/identity. Canonicality of this exact subject and
// the plane/recovery/authority predicates remain the independent original
// writer-facts owner's duty; a raw local read alone is never proof.
func readTerminalPositionSubject(roots *rootLeafRecords, f terminalReconciliationWriterFacts, shard uint32) error {
	c := roots.codec
	h, s := f.head, f.requirement.subject
	if h.profile != syntheticPreserveAndClose || h.activation != "WindDownDeny" || h.lifecycle != "WIND_DOWN" ||
		!h.noRecoveryFence || !f.requirement.required || h.executionShards == 0 || shard >= h.executionShards ||
		shard != s.locus || !vmcommon.ValidateToken(s.token) || !bytes.Equal(h.binding.Token, s.token) ||
		s.epoch == 0 || s.epoch != h.binding.CEBEpoch || len(s.cebHash) != common.HashSize ||
		!bytes.Equal(s.cebHash, h.binding.CEBHash) || len(s.hash) != common.HashSize || s.class == "" {
		return errReconciliationReadback
	}
	key, err := roots.outerKey(positionTrackingPrefix, s.token)
	if err != nil || !bytes.Equal(key, s.key) {
		return errReconciliationReadback
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return err
	}
	member, _, err := account.RetrieveValue(shardMemberKey(s.token))
	if err != nil {
		return keepNodeLocalFault(err, errReconciliationReadback)
	} else if !bytes.Equal(member, []byte{1}) {
		return errReconciliationReadback
	}
	epoch, phase, _, err := lifecycleSealRead(c, account, s.token)
	if err != nil || epoch != s.epoch || phase != h.lifecycle {
		return keepNodeLocalFault(err, errReconciliationReadback)
	}
	if err = readTerminalCurrentCEB(c, account, h); err != nil {
		return err
	}
	raw, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), s.token...))
	if err != nil {
		return err
	}
	act, err := c.decodeActivationParent(raw, s.token)
	if err != nil {
		return activationParentFault(err, errReconciliationReadback)
	}
	if !bytes.Equal(act[0], s.token) || len(act[1]) != c.hasher.Size() || string(act[2]) != h.activation {
		return errReconciliationReadback
	}
	position, err := readTerminalLocalRecord(roots, account, positionTrackingPrefix, s.token)
	if err != nil || !bytes.Equal(c.hasher.Compute(string(position)), s.hash) {
		return keepNodeLocalFault(err, errReconciliationReadback)
	}
	p, err := roots.decodePositionRecord(position)
	if err != nil || !bytes.Equal(p.token, s.token) || p.family != h.family {
		return errReconciliationReadback
	}
	return nil
}

func terminalReconciliationCandidate(records *pendingFinalRecords, f terminalReconciliationWriterFacts,
	a reconciliationObservation, origin []byte, at HeaderMilliseconds) (pendingFinalCandidate, error) {
	var none pendingFinalCandidate
	p := f.requirement
	if !reconciliationSubjectEqual(p.subject, a.subject) || len(p.authorityID) == 0 ||
		!bytes.Equal(p.authorityID, a.authorityID) || p.authorityVersion != a.authorityVersion ||
		len(a.comparatorCommitment) != common.HashSize || (a.disposition != "RECONCILED" && a.disposition != "DIVERGED") ||
		certificateWindow(at, a.validFrom, a.validUntil, p.maxValidity) != nil || len(origin) != common.HashSize {
		return none, errReconciliationReadback
	}
	key, err := terminalReconciliationKey(records.codec, p.subject)
	if err != nil {
		return none, err
	}
	body, err := terminalReconciliationBody(records.codec, a)
	if err != nil {
		return none, err
	}
	final, predecessor, err := records.final(key)
	if err != nil {
		return none, err
	}
	version := uint64(1)
	if len(final) != 0 {
		fields, err := records.codec.unframe(final, 5)
		if err != nil || len(fields[1]) != 8 {
			return none, errReconciliationReadback
		}
		// The single final head must retain an applicable positive through
		// its own inclusive expiry, independently of a writer replacement.
		// This only denies a write; it does not authenticate the old record
		// or waive the consumer's current subject/effectivity checks.
		old, err := decodeTerminalReconciliationObservation(records.codec, fields[3])
		if err != nil || (reconciliationSubjectEqual(old.subject, p.subject) && old.disposition == "RECONCILED" && at <= old.validUntil) {
			return none, errReconciliationReadback
		}
		version, err = core.SafeAddUint64(binary.BigEndian.Uint64(fields[1]), 1)
		if err != nil {
			return none, errReconciliationReadback
		}
	}
	return pendingFinalCandidate{key: key, predecessor: predecessor, version: version, body: body, origin: bytes.Clone(origin)}, nil
}

// stageOwnedTerminalReconciliation uses the original native journal and
// existing pending/final owner. Staged candidate is not canonical-final or
// a positive reconciliation. The importer stays separately authenticated by
// pendingFinalHost; no generic promotion route or positive admission exists.
func stageOwnedTerminalReconciliation(op *rollbackOperation, roots *rootLeafRecords, clock HeaderTimeSource,
	ctx *HeaderTimeContext, source terminalReconciliationWriterSource, host pendingFinalHost,
	a reconciliationObservation, origin, certificate []byte) (output *vmcommon.VMOutput, err error) {
	if op == nil || op.owner == nil || roots == nil || roots.codec == nil || roots.codec.state == nil ||
		check.IfNil(clock) || check.IfNil(source) || check.IfNil(host) || len(certificate) == 0 ||
		len(certificate) > roots.codec.maxBytes || clock.GetAccountsAdapter() != roots.codec.state.accounts {
		return nil, errReconciliationReadback
	}
	err = op.withWrite(op.owner, roots.codec.state.accounts, func() error {
		a.subject.token, a.subject.key, a.subject.hash, a.subject.cebHash = bytes.Clone(a.subject.token), bytes.Clone(a.subject.key), bytes.Clone(a.subject.hash), bytes.Clone(a.subject.cebHash)
		a.authorityID, a.comparatorCommitment = bytes.Clone(a.authorityID), bytes.Clone(a.comparatorCommitment)
		origin, certificate = bytes.Clone(origin), bytes.Clone(certificate)
		output, err = withHeaderTime(clock, ctx, func() (*vmcommon.VMOutput, error) {
			_, shard := ctx.HeaderIdentity()
			at, e := ctx.Milliseconds()
			if e != nil {
				return nil, e
			}
			records := &pendingFinalRecords{codec: roots.codec, boundary: op.owner, host: host}
			var candidate pendingFinalCandidate
			e = verifyReadOnlyNativeState(op.owner.stores, func() error {
				f, e := source.ReadTerminalReconciliationWriterFacts(ctx, bytes.Clone(a.subject.token))
				if e != nil {
					return e
				}
				if e = readTerminalPositionSubject(roots, f, shard); e != nil {
					return e
				}
				candidate, e = terminalReconciliationCandidate(records, f, a, origin, at)
				if e != nil {
					return e
				}
				// The certificate verifier receives the exact state-owned
				// predecessor and never supplies the next version.
				copyCandidate := pendingFinalCandidate{key: bytes.Clone(candidate.key), predecessor: bytes.Clone(candidate.predecessor), version: candidate.version, body: bytes.Clone(candidate.body), origin: bytes.Clone(candidate.origin)}
				return source.AuthorizeTerminalReconciliation(ctx, f.requirement, copyCandidate, bytes.Clone(certificate))
			}, errReconciliationReadback)
			if e != nil {
				return nil, e
			}
			stage, e := records.prepareStage(candidate)
			if e != nil {
				return nil, e
			}
			return stage()
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

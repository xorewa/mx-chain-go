package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errReconciliationReadback = errors.New("DRWA independent reconciliation unavailable")

// Logical receiving contract for §4.8, §6.3 and AR-28. The owning operation
// determines its actual subject, not a submitted certificate or comparator.
// The owning registry determines the subject class and authoritative locus;
// neither is selected by this consumer.
type reconciliationSubject struct {
	token, key, hash, cebHash []byte
	epoch                     uint64
	class                     string
	locus                     uint32
}

type reconciliationRequirement struct {
	subject  reconciliationSubject
	required bool
	// The CEB-pinned current writer authority and admitted record validity
	// bound. An independently verified existing record can retain its own
	// authority effectivity through lawful replacement until its own expiry;
	// the current writer set alone must not invalidate or recreate that record.
	authorityID      []byte
	authorityVersion uint64
	maxValidity      HeaderMilliseconds
}

type reconciliationObservation struct {
	subject                           reconciliationSubject
	authorityID, comparatorCommitment []byte
	authorityVersion                  uint64
	validFrom, validUntil             HeaderMilliseconds
	disposition                       string
}

// The requirement reader establishes the exact current CEB class applicability,
// subject residency, and independent authority policy. An unavailable lookup is
// not "optional". The observation reader authenticates the authority, source
// commitment, canonical finality and record at the authoritative locus, with
// the owning record's additional freshness checks. No live remote read.
// These are receiving interfaces; no writer or factory is installed here.
type reconciliationReadbackSource interface {
	ReadReconciliationRequirement(*HeaderTimeContext, reconciliationSubject) (reconciliationRequirement, error)
	ReadVerifiedReconciliation(*HeaderTimeContext, reconciliationRequirement) (reconciliationObservation, error)
	IsInterfaceNil() bool
}

// A lawful writer successor does not itself erase a canonical positive.
// This independent source MUST prove that the retained record was authored
// by the exact then-effective CEB-pinned independent authority under its
// original subject, purpose, version and validity rules, and that the
// current subject/CEB and freshness requirements still apply. No fallback
// to requester-provided authority IDs, a current certificate, or a guessed
// historical set. No installed implementation exists here.
type reconciliationHistoricalAuthoritySource interface {
	VerifyRetainedReconciliationAuthority(*HeaderTimeContext, reconciliationRequirement, reconciliationObservation) error
}

func reconciliationSubjectEqual(a, b reconciliationSubject) bool {
	return bytes.Equal(a.token, b.token) && bytes.Equal(a.key, b.key) && bytes.Equal(a.hash, b.hash) &&
		bytes.Equal(a.cebHash, b.cebHash) && a.epoch == b.epoch && a.class == b.class && a.locus == b.locus
}

// readReconciliation checks D4 when the authoritative operation mapping
// requires it, using the operation's already-issued evaluated-header context
// (§3.4 inclusive validity). This can never authorize a writer or a positive
// value route. Loss, delay, or a new authority is not proof of reconciliation.
func readReconciliation(clock HeaderTimeSource, context *HeaderTimeContext, source reconciliationReadbackSource, subject reconciliationSubject) error {
	if check.IfNil(source) || !vmcommon.ValidateToken(subject.token) || len(subject.key) == 0 ||
		len(subject.hash) != common.HashSize || len(subject.cebHash) != common.HashSize ||
		subject.epoch == 0 || subject.class == "" {
		return errReconciliationReadback
	}
	_, err := withHeaderTime(clock, context, func() (*vmcommon.VMOutput, error) {
		p, e := source.ReadReconciliationRequirement(context, subject)
		if e != nil || !reconciliationSubjectEqual(subject, p.subject) {
			return nil, errReconciliationReadback
		}
		if !p.required {
			return nil, nil // only an explicit, authenticated class mapping
		}
		if len(p.authorityID) == 0 || p.maxValidity == 0 {
			return nil, errReconciliationReadback
		}
		a, e := source.ReadVerifiedReconciliation(context, p)
		if e != nil || !reconciliationSubjectEqual(p.subject, a.subject) || len(a.authorityID) == 0 ||
			len(a.comparatorCommitment) != common.HashSize || a.disposition != "RECONCILED" {
			return nil, errReconciliationReadback
		}
		at, e := context.Milliseconds()
		if e != nil {
			return nil, e
		}
		if a.validUntil < a.validFrom || a.validUntil-a.validFrom > p.maxValidity ||
			at < a.validFrom || at > a.validUntil {
			return nil, errReconciliationReadback
		}
		if !bytes.Equal(p.authorityID, a.authorityID) || a.authorityVersion != p.authorityVersion {
			history, ok := source.(reconciliationHistoricalAuthoritySource)
			if !ok || history.VerifyRetainedReconciliationAuthority(context, p, a) != nil {
				return nil, errReconciliationReadback
			}
		}
		return nil, nil
	})
	return err
}

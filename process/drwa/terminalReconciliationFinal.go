package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-vm-common-go"
)

// Read-only exact final record, not permission to perform a value operation.
// External canonical evidence/authority is still required before using the
// observation as a reconciliationReadbackSource's verified result.
type terminalReconciliationFinal struct {
	observation                              reconciliationObservation
	version                                  uint64
	predecessor, origin, commitment, encoded []byte
}

// readNativeTerminalReconciliationFinal uses the original protected final
// head, not the pending candidate or an asserted amount. It is scoped to
// the exact current native position subject resolved by its owning class.
// It does not establish remote finality, authority or the validity interval.
func readNativeTerminalReconciliationFinal(records *pendingFinalRecords, subject reconciliationSubject) (terminalReconciliationFinal, error) {
	var none terminalReconciliationFinal
	if records == nil || records.codec == nil || records.codec.state == nil ||
		!vmcommon.ValidateToken(subject.token) || len(subject.key) == 0 ||
		len(subject.hash) != common.HashSize || len(subject.cebHash) != common.HashSize ||
		subject.epoch == 0 || subject.class == "" {
		return none, errReconciliationReadback
	}
	c := records.codec
	key, e := terminalReconciliationKey(c, subject)
	if e != nil {
		return none, e
	}
	var out terminalReconciliationFinal
	e = verifyRegistrationState([]state.AccountsAdapter{c.state.accounts}, func() error {
		encoded, digest, e := records.final(key)
		if e != nil {
			return e
		}
		if len(encoded) == 0 || len(digest) != common.HashSize {
			return errReconciliationReadback
		}
		f, e := c.unframe(encoded, 5)
		if e != nil || len(f[1]) != 8 || len(f[4]) != common.HashSize {
			return errReconciliationReadback
		}
		version := binary.BigEndian.Uint64(f[1])
		if version == 0 || (version == 1) != (len(f[2]) == 0) {
			return errReconciliationReadback
		}
		a, e := decodeTerminalReconciliationObservation(c, f[3])
		if e != nil || !reconciliationSubjectEqual(a.subject, subject) {
			return errReconciliationReadback
		}
		// Reconstruct the exact physical candidate using the same native
		// decoder and codec; the original final commitment remains distinct
		// from the class body and the independently authenticated origin.
		candidate := pendingFinalCandidate{key: key, version: version, predecessor: f[2], body: f[3], origin: f[4]}
		again, e := records.encode(candidate)
		if e != nil || !bytes.Equal(again, encoded) {
			return errReconciliationReadback
		}
		out = terminalReconciliationFinal{observation: a, version: version, predecessor: bytes.Clone(f[2]),
			origin: bytes.Clone(f[4]), commitment: bytes.Clone(digest), encoded: bytes.Clone(encoded)}
		return nil
	})
	if e != nil {
		return none, e
	}
	return out, nil
}

// Decode the existing canonical record body for both the final reader and the
// local writer's continuity check. This establishes record shape only, never
// authority effectivity or positive permission.
func decodeTerminalReconciliationObservation(c *registrationRecords, encoded []byte) (reconciliationObservation, error) {
	var none reconciliationObservation
	body, err := c.unframeBatch(true, encoded, 14)
	if err != nil || string(body[0]) != terminalPositionReconciliationTag ||
		len(body[5]) != 8 || len(body[7]) != 4 || len(body[9]) != 8 || len(body[11]) != 8 || len(body[12]) != 8 ||
		len(body[8]) == 0 || len(body[10]) != common.HashSize {
		return none, errReconciliationReadback
	}
	s := reconciliationSubject{token: body[1], key: body[2], hash: body[3], cebHash: body[4], epoch: binary.BigEndian.Uint64(body[5]), class: string(body[6]), locus: binary.BigEndian.Uint32(body[7])}
	a := reconciliationObservation{subject: s, authorityID: body[8], authorityVersion: binary.BigEndian.Uint64(body[9]),
		comparatorCommitment: body[10], validFrom: HeaderMilliseconds(binary.BigEndian.Uint64(body[11])),
		validUntil: HeaderMilliseconds(binary.BigEndian.Uint64(body[12])), disposition: string(body[13])}
	if a.validUntil < a.validFrom || (a.disposition != "RECONCILED" && a.disposition != "DIVERGED") {
		return none, errReconciliationReadback
	}
	return a, nil
}

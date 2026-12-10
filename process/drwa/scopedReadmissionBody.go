package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-go/state"
)

// The entry-255 V02 selection retains the already existing private candidate
// wire body. This is a discriminator for DATA, not a native operation grant.
// Legacy decision bodies remain six-field records and never acquire a
// generation or ordinal by interpretation.
const scopedAdmissionV1Tag = "SCOPED_ADMISSION_V1"

// decodeReadmissionBody only accepts the exact canonical native V1 body and
// the independently selected scope and issuer. The returned identity is the
// existing ordered decision identity, not a certificate or evidence of
// current standing, competent appointment, or canonical history.
func (s *scopedAdmissionRecords) decodeReadmissionBody(raw, scope, issuer []byte) (scopedReadmissionDecision, []byte, error) {
	var none scopedReadmissionDecision
	fields, err := s.codec.unframeBatch(true, raw, 9)
	if err != nil || !bytes.Equal(fields[0], []byte(scopedAdmissionV1Tag)) ||
		!bytes.Equal(fields[1], scope) || !bytes.Equal(fields[2], issuer) ||
		len(fields[3]) != 8 || len(fields[4]) != 8 || len(fields[8]) != 8 {
		return none, nil, errScopedAdmission
	}
	parts, err := s.codec.unframeBatch(true, scope, 3)
	if err != nil || !bytes.Equal(parts[0], s.domain) {
		return none, nil, errScopedAdmission
	}
	d := scopedReadmissionDecision{
		owner: bytes.Clone(parts[1]), program: bytes.Clone(parts[2]), issuer: bytes.Clone(issuer),
		generation: binary.BigEndian.Uint64(fields[3]), ordinal: binary.BigEndian.Uint64(fields[4]),
		predecessor: bytes.Clone(fields[5]), commitment: bytes.Clone(fields[6]), authority: bytes.Clone(fields[7]),
		validUntil: HeaderMilliseconds(binary.BigEndian.Uint64(fields[8])),
	}
	canonicalScope, id, body, err := s.readmissionIdentity(d)
	if err != nil || !bytes.Equal(canonicalScope, scope) || !bytes.Equal(body, raw) {
		return none, nil, errScopedAdmission
	}
	return d, id, nil
}

// readRetainedReadmission retrieves only the distinct immutable V1 namespace.
// Missing or ambiguous historical data is unavailable, never a fallback to
// legacy standing. Callers still own canonical history/currentness and use.
func (s *scopedAdmissionRecords) readRetainedReadmission(account state.UserAccountHandler, scope, issuer, id []byte) (scopedReadmissionDecision, []byte, error) {
	var none scopedReadmissionDecision
	if len(id) != s.codec.hasher.Size() {
		return none, nil, errScopedAdmission
	}
	body, _, err := account.RetrieveValue(s.key("decisionV1", id))
	if err != nil {
		return none, nil, err
	}
	d, expected, err := s.decodeReadmissionBody(body, scope, issuer)
	if err != nil || !bytes.Equal(expected, id) {
		return none, nil, errScopedAdmission
	}
	return d, bytes.Clone(body), nil
}

// decodeEndedLegacyAdmission is a read-only compatibility check for the
// initial versioned predecessor. It preserves the opaque legacy version;
// only the existing exact ended record and its own identity are accepted.
// Neither a present local tombstone nor this decoder proves canonicality.
func (s *scopedAdmissionRecords) decodeEndedLegacyAdmission(raw, scope, issuer, id []byte) error {
	fields, err := s.codec.unframeBatch(true, raw, 6)
	if err != nil || !bytes.Equal(fields[0], scope) || !bytes.Equal(fields[1], issuer) || len(fields[5]) != 8 {
		return errScopedAdmission
	}
	parts, err := s.codec.unframeBatch(true, scope, 3)
	if err != nil || !bytes.Equal(parts[0], s.domain) {
		return errScopedAdmission
	}
	d := scopedAdmissionDecision{owner: parts[1], program: parts[2], issuer: issuer, version: fields[2],
		commitment: fields[3], authority: fields[4], validUntil: HeaderMilliseconds(binary.BigEndian.Uint64(fields[5]))}
	canonicalScope, body, err := s.decisionBody(d)
	if err != nil || !bytes.Equal(canonicalScope, scope) || !bytes.Equal(body, raw) {
		return errScopedAdmission
	}
	expected, err := s.decisionID(scope, d)
	if err != nil || !bytes.Equal(expected, id) {
		return errScopedAdmission
	}
	return nil
}

// decodeVersionedAdmissionDecision is the R38 ingress/intent DATA boundary.
// It uses the existing approval codec's record and field limits, and then
// the selected V1 body decoder. No legacy decoder fallback or migration is
// performed here; native positive admission remains independently held.
func (c *registrationApprovalCodec) decodeVersionedAdmissionDecision(records *scopedAdmissionRecords,
	raw, owner, programme, issuer []byte) (scopedReadmissionDecision, []byte, []byte, error) {
	var none scopedReadmissionDecision
	scope, err := records.scope(owner, programme)
	if err != nil {
		return none, nil, nil, err
	}
	fields, err := c.fields(raw, 9, c.bounds.bytes)
	if err != nil || len(fields[6]) > c.bounds.fieldBytes {
		return none, nil, nil, errScopedAdmission
	}
	d, id, err := records.decodeReadmissionBody(raw, scope, issuer)
	if err != nil {
		return none, nil, nil, err
	}
	return d, scope, id, nil
}

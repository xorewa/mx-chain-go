package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
)

// sourceGrantObservation is an authenticated observation of the retained
// source permission, not a value settlement result. OPEN remains pending,
// CONSUMED proves only source consumption, and CLOSED_UNUSED proves closure
// of this exact grant. In particular a CONSUMED observation never means
// settled, refunded or terminal GAS. The source owner's atomic native ATES
// and grant writes are prerequisites to using this observation.
type sourceGrantObservation struct {
	status, reason string
	effect, origin []byte
}

// readSourceGrantOutcome reuses the native metachain S/H/M/B reader for the
// exact existing grant key and immutable projection. The GAS owner supplies
// expected (its frozen, already admitted projection) and sourceShard (its
// resolved source-holder locus), never values chosen by a reporting caller.
// A native proof of the durable record is required even after E; there is no
// age check here and no terminal decision from absence, missing proof or ACK.
// No new wire encoding, authorization, state write or product ingress.
func (h *ConvergenceHost) readSourceGrantOutcome(sourceShard uint32, expected sourceGrantProjection, evidence []byte) (*sourceGrantObservation, error) {
	if h == nil || h.args.Records == nil || sourceShard == core.MetachainShardId ||
		len(evidence) == 0 || len(evidence) > h.args.EvidenceBytes {
		return nil, errSourceGrant
	}
	codec := h.args.Records
	key, projection, err := encodeSourceGrantProjection(codec, expected)
	if err != nil {
		return nil, err
	}
	origin, value, err := h.ReadFinalItem(sourceShard, key, bytes.Clone(evidence))
	if err != nil {
		return nil, err
	}
	status, reason, effect, err := decodeSourceGrantRecord(codec, projection, value)
	if err != nil {
		return nil, err
	}
	return &sourceGrantObservation{status: status, reason: reason, effect: effect, origin: bytes.Clone(origin)}, nil
}

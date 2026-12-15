package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// ErrDRWAProfileParams denotes unavailable or invalid pinned profile data.
var ErrDRWAProfileParams = errors.New("DRWA profile params unavailable or invalid")

// DRWAHolderWriterP2C01Bounds is the five measured byte dimensions in owner
// entry 257. It applies only to the initial synthetic P2/C01 writer shape.
type DRWAHolderWriterP2C01Bounds struct {
	AuthorityRequestBytes, CertificatePreimageBytes, WrappedProofBytes uint64
	DecisionBodyBytes, PendingFinalEnvelopeBytes                       uint64
}

// DRWAProfileParams is immutable, typed data from one exact pinned profile.
// It is not an active-profile pointer or an admission decision. An absent
// field stays absent. No runtime default or inferred bound is supplied.
type DRWAProfileParams struct {
	digest                           [32]byte
	minTimelock, maxLifetime         map[string]uint64
	maxShardActionProjectionLifetime *uint64
	holder                           *DRWAHolderWriterP2C01Bounds
	position                         *DRWAP1PositionBounds
}

// DecodeDRWAProfileParams interprets the experimental params section of the
// existing SHA-256 pinned startup profile. No new protocol encoding is
// allocated. Other section-14 fields are not interpreted by this reader.
func DecodeDRWAProfileParams(profile []byte, digest [32]byte) (*DRWAProfileParams, error) {
	if digest == ([32]byte{}) || sha256.Sum256(profile) != digest {
		return nil, ErrDRWAProfileParams
	}
	outer, err := drwaParamsObject(profile, "params")
	if err != nil {
		return nil, err
	}
	raw, present := outer["params"]
	if !present {
		return nil, nil
	}
	fields, err := drwaParamsObject(raw, "min_timelock", "max_governed_action_lifetime", "max_shard_action_projection_lifetime", "holder_writer_p2_c01", "p1_position_bounds")
	if err != nil {
		return nil, err
	}
	p := &DRWAProfileParams{digest: digest}
	if raw, present = fields["min_timelock"]; present {
		p.minTimelock, err = drwaClassDurations(raw)
		if err != nil {
			return nil, err
		}
	}
	if raw, present = fields["max_governed_action_lifetime"]; present {
		p.maxLifetime, err = drwaClassDurations(raw)
		if err != nil {
			return nil, err
		}
	}
	if raw, present = fields["max_shard_action_projection_lifetime"]; present {
		var lifetime uint64
		if json.Unmarshal(raw, &lifetime) != nil || lifetime == 0 {
			return nil, ErrDRWAProfileParams
		}
		p.maxShardActionProjectionLifetime = &lifetime
	}
	for class, minimum := range p.minTimelock {
		if maximum, ok := p.maxLifetime[class]; ok && maximum <= minimum {
			return nil, ErrDRWAProfileParams
		}
	}
	if raw, present = fields["holder_writer_p2_c01"]; present {
		p.holder, err = drwaHolderWriterBounds(raw)
		if err != nil {
			return nil, err
		}
	}
	if raw, present = fields["p1_position_bounds"]; present {
		bounds, decodeErr := decodeDRWAP1PositionBounds(raw)
		if decodeErr != nil {
			return nil, decodeErr
		}
		p.position = &bounds
	}
	return p, nil
}

// drwaParamsObject retains exact field names and refuses duplicate decoded
// keys, case aliases of consumed fields, non-objects and trailing data.
func drwaParamsObject(raw []byte, known ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrDRWAProfileParams
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		t, e := d.Token()
		key, ok := t.(string)
		if e != nil || !ok {
			return nil, ErrDRWAProfileParams
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, ErrDRWAProfileParams
		}
		for _, name := range known {
			if key != name && strings.EqualFold(key, name) {
				return nil, ErrDRWAProfileParams
			}
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, ErrDRWAProfileParams
		}
		fields[key] = value
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrDRWAProfileParams
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrDRWAProfileParams
	}
	return fields, nil
}

func drwaClassDurations(raw []byte) (map[string]uint64, error) {
	fields, err := drwaParamsObject(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint64, len(fields))
	for name, value := range fields {
		var duration uint64
		if name == "" || strings.TrimSpace(name) != name || json.Unmarshal(value, &duration) != nil || duration == 0 {
			return nil, ErrDRWAProfileParams
		}
		out[name] = duration
	}
	return out, nil
}

func drwaHolderWriterBounds(raw []byte) (*DRWAHolderWriterP2C01Bounds, error) {
	names := []string{"authority_request_bytes", "certificate_preimage_bytes", "wrapped_proof_bytes", "decision_body_bytes", "pending_final_envelope_bytes"}
	fields, err := drwaParamsObject(raw, names...)
	if err != nil || len(fields) != len(names) {
		return nil, ErrDRWAProfileParams
	}
	var b DRWAHolderWriterP2C01Bounds
	for i, target := range []*uint64{&b.AuthorityRequestBytes, &b.CertificatePreimageBytes, &b.WrappedProofBytes, &b.DecisionBodyBytes, &b.PendingFinalEnvelopeBytes} {
		if json.Unmarshal(fields[names[i]], target) != nil || *target == 0 {
			return nil, ErrDRWAProfileParams
		}
	}
	return &b, nil
}

// MatchesProfileDigest checks exact immutable content identity.
func (p *DRWAProfileParams) MatchesProfileDigest(digest [32]byte) bool {
	return p != nil && p.digest != ([32]byte{}) && p.digest == digest
}

// MinTimelockMS reads one supplied class value in milliseconds.
func (p *DRWAProfileParams) MinTimelockMS(class string) (uint64, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p.minTimelock[class]
	return v, ok
}

// MaxLifetimeMS reads one independently supplied class maximum.
func (p *DRWAProfileParams) MaxLifetimeMS(class string) (uint64, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p.maxLifetime[class]
	return v, ok
}

// MaxShardActionProjectionLifetimeMS reads the independently supplied F06
// network ceiling. Absence never becomes a default or a GAS class maximum.
func (p *DRWAProfileParams) MaxShardActionProjectionLifetimeMS() (uint64, bool) {
	if p == nil || p.maxShardActionProjectionLifetime == nil {
		return 0, false
	}
	return *p.maxShardActionProjectionLifetime, true
}

// HolderWriterP2C01 reads a detached copy of the specifically scoped bounds.
func (p *DRWAProfileParams) HolderWriterP2C01() (DRWAHolderWriterP2C01Bounds, bool) {
	if p == nil || p.holder == nil {
		return DRWAHolderWriterP2C01Bounds{}, false
	}
	return *p.holder, true
}

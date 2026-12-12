package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// d01EnrollmentApplicationPhase is the HELD typed context for the initial
// programme-scope enrollment application, not a registered G3 family/phase,
// allocated transition ID, wire representation or progress record. The
// existing enrollment class supplies family separation; the scope, logical
// record key and original execution supply reusable instance material.
// No token identifier or later CEB is involved (Part A 1035–1054, 5432–5452,
// 10482–10486; O52). The later canonical promotion result must still be
// verified by the selected reader; it does not replace the original execution.
type d01EnrollmentApplicationPhase struct {
	scope, recordKey, original, target, dependencies, requiredSet []byte
	requiredShards                                                []uint32
	// The retained D01 record digest names the enrollment in the S03
	// currentization request; target instead authenticates the full final envelope.
	enrollmentHash []byte
}

// enrollmentApplicationPhase assembles the exact context after the native
// proof and dependency readers. It validates the structural relationship
// again before returning any binding. This does not authenticate a caller's
// manifest or install an instance. Persistence and the G3 ACK/carrier gate
// remain separate, as does native shard R1 proof availability.
func (p *d01EnrollmentProducer) enrollmentApplicationPhase(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) (*d01EnrollmentApplicationPhase, error) {
	if p == nil || p.gate == nil || p.gate.codec == nil || p.bodies == nil ||
		check.IfNil(p.gate.codec.hasher) || x == nil {
		return nil, errD01Enrollment
	}
	c := p.gate.codec
	if len(x.scope) == 0 || len(x.scope) > c.maxBytes ||
		!bytes.Equal(x.key, p.enrollmentKey(x.scope)) ||
		len(x.finalizedAt) != c.hasher.Size() ||
		len(x.shards) == 0 || len(x.shards) > maxCarrierLegs {
		return nil, errD01Enrollment
	}
	fields, err := p.d01FinalFields(x.key, x.envelope)
	if err != nil || !bytes.Equal(fields[4], x.original) ||
		!bytes.Equal(c.hasher.Compute(string(x.envelope)), x.target) {
		return nil, errD01Enrollment
	}
	body, enrollmentHash, err := p.decodeD01EnrollmentRecord(x.scope, fields[3])
	if err != nil {
		return nil, errD01Enrollment
	}
	for i, ref := range [2]LocalDependencyReference{programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca)} {
		actual := x.authorities[i]
		if !bytes.Equal(ref.Kind, actual.Kind) || !bytes.Equal(ref.ID, actual.ID) ||
			!bytes.Equal(ref.Version, actual.Version) || !bytes.Equal(ref.Hash, actual.Hash) {
			return nil, errD01Enrollment
		}
	}
	ids := make([][]byte, len(x.shards))
	for i, shard := range x.shards {
		if shard != uint32(i) {
			return nil, errD01Enrollment
		}
		ids[i] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set, err := c.frame(ids...)
	if err != nil || !bytes.Equal(c.hasher.Compute(string(set)), x.requiredSet) {
		return nil, errD01Enrollment
	}
	dependencies, err := x.withManifest(c, m)
	if err != nil {
		return nil, err
	}
	return &d01EnrollmentApplicationPhase{
		scope: bytes.Clone(x.scope), recordKey: bytes.Clone(x.key), original: bytes.Clone(x.original),
		target: bytes.Clone(x.target), dependencies: bytes.Clone(dependencies), requiredSet: bytes.Clone(x.requiredSet),
		requiredShards: append([]uint32(nil), x.shards...), enrollmentHash: bytes.Clone(enrollmentHash),
	}, nil
}

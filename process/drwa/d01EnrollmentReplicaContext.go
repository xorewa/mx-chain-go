package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/sharding"
)

// d01EnrollmentReplicaCoordinates is HELD in-memory preparation for the
// separately reviewed G3 binding. It is not a new transition ID, wire schema,
// installed replica owner, ACK, or proof of a complete dependency manifest.
// The promotion-result identity must not replace the original execution
// identity embedded in the exact immutable enrollment envelope.
type d01EnrollmentReplicaCoordinates struct {
	scope, key, original, finalizedAt, envelope, target []byte
	shards                                              []uint32
	consumerIdentity                                    []byte
	consumer                                            uint32
	authorities                                         [2]LocalDependencyReference
	requiredSet                                         []byte
}

// readD01EnrollmentReplicaCoordinates uses the existing authenticated native
// item reader, exact D01 record decoder and configured shard roster. It reads
// only the original class's physical final key; a direct historical or pending
// record cannot stand in for it. Part A 1035–1054, 5432–5452, 10482–10486.
// No producer is installed by this preparation; d01NativeFinalityConfigured
// remains false. The native proof reader's selected mode is not bypassed.
func (p *d01EnrollmentProducer) readD01EnrollmentReplicaCoordinates(host *ConvergenceHost,
	coordinator sharding.Coordinator, scope, evidence []byte, shardProofSizes common.FieldsSizeChecker) (*d01EnrollmentReplicaCoordinates, error) {
	if p == nil || p.gate == nil || p.gate.codec == nil || p.gate.codec.state == nil || p.bodies == nil || host == nil ||
		host.args.Records == nil || host.args.Records.state == nil || host.evidence == nil ||
		host.args.Accounts != p.gate.codec.state.accounts || host.args.Records.state.accounts != host.args.Accounts ||
		host.args.Records.hasher != p.gate.codec.hasher || host.args.Records.marshaller != p.gate.codec.marshaller ||
		host.args.Records.maxBytes != p.gate.codec.maxBytes ||
		host.args.Reader == nil || check.IfNil(host.args.Block) || check.IfNil(coordinator) {
		return nil, errD01Enrollment
	}
	c := p.gate.codec
	parts, err := c.unframeBatch(true, scope, 3)
	if err != nil || !bytes.Equal(parts[0], p.domain) || len(parts[1]) == 0 || !d01SyntheticProgramme(parts[2]) {
		return nil, errD01Enrollment
	}
	count, consumer := coordinator.NumberOfShards(), coordinator.SelfId()
	if count == 0 || count > maxCarrierLegs || (consumer != core.MetachainShardId && consumer >= count) ||
		(host.link != nil && host.link.shards != count) {
		return nil, errD01Enrollment
	}
	shards := make([]uint32, count)
	ids := make([][]byte, count)
	for i := range shards {
		shards[i] = uint32(i)
		ids[i] = binary.BigEndian.AppendUint32(nil, shards[i])
	}
	set, err := c.frame(ids...)
	if err != nil {
		return nil, err
	}
	key := p.enrollmentKey(scope)
	physical, err := (&pendingFinalRecords{codec: c}).key("final", key)
	if err != nil {
		return nil, err
	}
	w, err := host.witness(evidence)
	if err != nil {
		return nil, err
	}
	committed, header, _, err := host.args.Block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	w.Consumer = header
	if host.cache != nil {
		// Bind the proof cache to this evidence, as readFinalItem does.
		host.cache.nodes = make(map[string][]byte)
	}
	finalizedAt := c.hasher.Compute(string(w.Account.ExecutedHeader))
	var encoded []byte
	if consumer == core.MetachainShardId {
		// R1 is the metachain's own rooted read, never an optional
		// alternate to a direct-reference read.
		if host.link == nil {
			return nil, ErrInvalidAccountWitness
		}
		link := *host.link
		link.limit, link.requireActivation = host.args.EvidenceBytes, true
		encoded, err = host.args.Reader.readR1Item(committed, consumer, core.MetachainShardId, finalizedAt, physical, w, link)
	} else {
		// A shard reads the native metachain result of an actual
		// class producer via B's authenticated references. This held
		// read authenticates only the bytes, not a new receipt or
		// any earlier R1 evaluation. No shard-side R1 or fallback.
		if host.link != nil {
			return nil, ErrInvalidAccountWitness
		}
		encoded, err = host.args.Reader.readMetaToShard(committed, consumer, count, finalizedAt, physical, w,
			host.args.EvidenceBytes, shardProofSizes)
	}
	if err != nil {
		return nil, err
	}
	fields, err := p.d01FinalFields(key, encoded)
	if err != nil {
		return nil, err
	}
	body, _, err := p.decodeD01EnrollmentRecord(scope, fields[3])
	if err != nil {
		return nil, err
	}
	return &d01EnrollmentReplicaCoordinates{
		scope: bytes.Clone(scope), key: bytes.Clone(key), original: bytes.Clone(fields[4]),
		finalizedAt: bytes.Clone(finalizedAt), envelope: bytes.Clone(encoded), target: c.hasher.Compute(string(encoded)),
		shards: shards, requiredSet: c.hasher.Compute(string(set)),
		consumer: consumer, consumerIdentity: bytes.Clone(committed),
		authorities: [2]LocalDependencyReference{programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca)},
	}, nil
}

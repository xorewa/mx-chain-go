package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
)

// EXPERIMENTAL, non-admitting material for §4.10 step 9. The native
// execution result, not this body, must bind the block and resulting root:
// embedding the root of the same journal in its own record is circular.
// No protected storage key, transport, trigger, funder or runtime digest
// is assigned here (owner 204/205). The producer reads the native owners.
const terminalAttestationMaterialTag = "DRWA/TERMINAL_ATTESTATION_MATERIAL/experimental1"

// terminalAttestationMaterial is a detached commitment and its native
// preimages. The body commits exact local record bytes via their hashes;
// the preimages are needed by the terminal consumer's quantity check.
type terminalAttestationMaterial struct {
	body, hash                             []byte
	recovery, supplyRecord, positionRecord []byte
}

// nativeTerminalAttestationMaterial reads the exact local state. The caller
// must be the original classified retirement operation, with the canonical
// head and store exclusively owned; this read does not establish authority
// or mutate state and cannot publish a terminal attestation by itself.
func nativeTerminalAttestationMaterial(roots *rootLeafRecords, effects *OpenEffects, recovery terminalRecoverySource,
	head terminalReadbackHead, shard uint32) (terminalAttestationMaterial, error) {
	local, err := readLocalTerminalRecords(roots, effects, recovery, head, shard)
	if err != nil {
		return terminalAttestationMaterial{}, err
	}
	return encodeTerminalAttestationMaterial(roots.codec, head, shard, local)
}

func terminalMaterialHash(c *registrationRecords, raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	return c.hasher.Compute(string(raw))
}

func encodeTerminalAttestationMaterial(c *registrationRecords, head terminalReadbackHead, shard uint32,
	local terminalLocalRecords) (terminalAttestationMaterial, error) {
	var none terminalAttestationMaterial
	if c == nil || check.IfNil(c.hasher) || check.IfNil(c.marshaller) || !terminalHeadValid(head, head.binding.Token) ||
		(shard >= head.executionShards && shard != core.MetachainShardId) || local.openCount != 0 ||
		!bytes.Equal(local.openRoot, common.EmptyTrieHash) || len(local.recovery) == 0 ||
		(len(local.supplyRecord) != 0) != (shard == head.binding.OriginShard) ||
		(len(local.positionRecord) != 0) != (shard != core.MetachainShardId && head.profile == syntheticPreserveAndClose) {
		return none, errTerminalEvidenceReadback
	}
	binding, err := head.binding.encode(c)
	if err != nil {
		return none, err
	}
	// Limit hashing and allocation by the existing admitted native record
	// width. The material is not an alternative resource budget.
	for _, raw := range [][]byte{local.recovery, local.supplyRecord, local.positionRecord} {
		if len(raw) > c.maxBytes {
			return none, errTerminalEvidenceReadback
		}
	}
	body, err := c.frameBatch(true, []byte(terminalAttestationMaterialTag), binding, head.semanticsHash,
		binary.BigEndian.AppendUint32(nil, shard), []byte(head.family.String()), []byte(head.profile), head.origin,
		certificateNumber(local.openCount), local.openRoot, terminalMaterialHash(c, local.recovery),
		terminalMaterialHash(c, local.supplyRecord), terminalMaterialHash(c, local.positionRecord))
	if err != nil {
		return none, err
	}
	return terminalAttestationMaterial{body: body, hash: c.hasher.Compute(string(body)), recovery: bytes.Clone(local.recovery),
		supplyRecord: bytes.Clone(local.supplyRecord), positionRecord: bytes.Clone(local.positionRecord)}, nil
}

// terminalCanonicalAttestation identifies the material already committed by
// the verified original result owner (SP2-22/23). Its block/root cannot be
// picked by the receipt submitter. This is a receiving interface, not an
// authentication mechanism or an instruction to treat a hash as finality.
type terminalCanonicalAttestation struct {
	body, blockHash, stateRoot []byte
}

// readTerminalAttestationMaterial joins the authenticated result's exact body
// to the native preimages. Caller must obtain result from the canonical
// reader, never synthesize it from material. The result carries no authority
// to originate a terminal transition.
func readTerminalAttestationMaterial(roots *rootLeafRecords, head terminalReadbackHead, shard uint32,
	result terminalCanonicalAttestation, local terminalLocalRecords) (terminalShardReadback, error) {
	var none terminalShardReadback
	if roots == nil || len(result.blockHash) != common.HashSize || len(result.stateRoot) != common.HashSize {
		return none, errTerminalEvidenceReadback
	}
	material, err := encodeTerminalAttestationMaterial(roots.codec, head, shard, local)
	if err != nil || !bytes.Equal(result.body, material.body) {
		return none, errTerminalEvidenceReadback
	}
	a := terminalShardReadback{binding: SupplyEvidenceBinding{
		Token: bytes.Clone(head.binding.Token), CEBEpoch: head.binding.CEBEpoch, CEBHash: bytes.Clone(head.binding.CEBHash),
		Action: bytes.Clone(head.binding.Action), Closure: head.binding.Closure, OriginShard: head.binding.OriginShard,
	}, semanticsHash: bytes.Clone(head.semanticsHash), shard: shard, attestationHash: material.hash,
		blockHash: bytes.Clone(result.blockHash), stateRoot: bytes.Clone(result.stateRoot), openRoot: bytes.Clone(local.openRoot),
		openCount: local.openCount, recovery: material.recovery, supplyRecord: material.supplyRecord, positionRecord: material.positionRecord}
	return a, nil
}

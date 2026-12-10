package drwa

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errTerminalEvidenceReadback = errors.New("DRWA terminal evidence incomplete or inconsistent")

// This is the logical post-seal receiving interface of §4.10 steps 9–10,
// not a wire schema. All fields must originate from the canonical owning
// lifecycle/retirement and configured geometry readers. No factory supplies
// this interface until those producers and the terminal commit are qualified.
type terminalReadbackHead struct {
	binding                        SupplyEvidenceBinding
	semanticsHash, origin          []byte
	family                         core.ESDTType
	profile, lifecycle, activation string
	executionShards                uint32
	// Established by the respective canonical owners, not by the requester:
	sealedConverged, adminComplete, retirementSingleton, noRecoveryFence bool
}

type terminalShardReadback struct {
	binding                                                        SupplyEvidenceBinding
	semanticsHash, attestationHash, blockHash, stateRoot, openRoot []byte
	shard                                                          uint32
	openCount                                                      uint64
	// Exact current canonical recovery attestation from the P11 producer.
	recovery []byte
	// Exact authenticated native record bytes, origin only / preserve only.
	supplyRecord, positionRecord []byte
}

// ReadVerifiedTerminalShard must authenticate the canonical block and root,
// attestation and its contained record bytes, including P11's ATTESTED head.
// No caller data, live remote read, or unsigned attestation is a supplier.
type terminalReadbackSource interface {
	ReadCurrentTerminalHead(token []byte) (terminalReadbackHead, error)
	ReadVerifiedTerminalShard(binding SupplyEvidenceBinding, shard uint32) (terminalShardReadback, error)
	IsInterfaceNil() bool
}

// The exact authenticated references, not a second physical attestation.
type terminalAttestationReference struct {
	shard                                               uint32
	attestationHash, blockHash, stateRoot, positionHash []byte
}

type terminalEvidenceReadback struct {
	binding                                      SupplyEvidenceBinding
	semanticsHash                                []byte
	attestations                                 []terminalAttestationReference
	supplyHash                                   []byte
	cumulativeIssued, liveSupply, frozenQuantity *big.Int
}

func terminalBindingEqual(a, b SupplyEvidenceBinding) bool {
	return bytes.Equal(a.Token, b.Token) && a.CEBEpoch == b.CEBEpoch &&
		bytes.Equal(a.CEBHash, b.CEBHash) && bytes.Equal(a.Action, b.Action) &&
		a.Closure == b.Closure && a.OriginShard == b.OriginShard
}

func terminalHeadValid(h terminalReadbackHead, token []byte) bool {
	return vmcommon.ValidateToken(token) && bytes.Equal(h.binding.Token, token) && h.binding.CEBEpoch != 0 &&
		len(h.binding.CEBHash) == common.HashSize && len(h.binding.Action) != 0 && h.binding.Closure != 0 &&
		len(h.semanticsHash) == common.HashSize && len(h.origin) == len(core.SystemAccountAddress) &&
		h.executionShards > 0 && h.executionShards <= maxCarrierLegs && h.binding.OriginShard < h.executionShards &&
		(h.family == core.Fungible || nonceFamily(h.family)) &&
		(h.profile == syntheticBurnAndRetire || h.profile == syntheticPreserveAndClose) &&
		h.lifecycle == "WIND_DOWN_SEALED" && h.activation == "WindDownDeny" && h.sealedConverged && h.adminComplete &&
		h.retirementSingleton && h.noRecoveryFence
}

func terminalHeadEqual(a, b terminalReadbackHead) bool {
	return terminalBindingEqual(a.binding, b.binding) && bytes.Equal(a.semanticsHash, b.semanticsHash) &&
		bytes.Equal(a.origin, b.origin) && a.family == b.family && a.profile == b.profile &&
		a.executionShards == b.executionShards
}

func terminalShardMatches(h terminalReadbackHead, a terminalShardReadback, shard uint32) bool {
	return a.shard == shard && terminalBindingEqual(h.binding, a.binding) && bytes.Equal(h.semanticsHash, a.semanticsHash) &&
		len(a.attestationHash) == common.HashSize && len(a.blockHash) == common.HashSize && len(a.stateRoot) == common.HashSize &&
		a.openCount == 0 && bytes.Equal(a.openRoot, common.EmptyTrieHash) && len(a.recovery) != 0 &&
		(len(a.supplyRecord) != 0) == (shard == h.binding.OriginShard) &&
		(len(a.positionRecord) != 0) == (shard != core.MetachainShardId && h.profile == syntheticPreserveAndClose)
}

func accumulateTerminalShard(r *rootLeafRecords, h terminalReadbackHead, a terminalShardReadback, out *terminalEvidenceReadback) error {
	ref := terminalAttestationReference{shard: a.shard, attestationHash: bytes.Clone(a.attestationHash),
		blockHash: bytes.Clone(a.blockHash), stateRoot: bytes.Clone(a.stateRoot)}
	if len(a.supplyRecord) != 0 {
		s, err := r.decodeSupplyRecord(a.supplyRecord)
		if err != nil || !bytes.Equal(s.token, h.binding.Token) || s.family != h.family ||
			!bytes.Equal(s.origin, h.origin) || s.originShard != h.binding.OriginShard {
			return errTerminalEvidenceReadback
		}
		out.supplyHash = r.codec.hasher.Compute(string(a.supplyRecord))
		out.cumulativeIssued, out.liveSupply = s.accounting.cumulativeIssued, s.accounting.liveSupply
	}
	if len(a.positionRecord) != 0 {
		p, err := r.decodePositionRecord(a.positionRecord)
		if err != nil || !bytes.Equal(p.token, h.binding.Token) || p.family != h.family {
			return errTerminalEvidenceReadback
		}
		ref.positionHash = r.codec.hasher.Compute(string(a.positionRecord))
		out.frozenQuantity.Add(out.frozenQuantity, p.quantity)
		if !supplyIntegerFits(out.frozenQuantity, r.maxAmountBytes) {
			return errTerminalEvidenceReadback
		}
	}
	out.attestations = append(out.attestations, ref)
	return nil
}

// readTerminalEvidence performs the logical conservation check over the exact
// configured shard set and metachain, using the existing native record codecs.
// It does not establish canonicality, seal admission, execution authority or
// permanent Terminal Evidence. The eventual commit must do this read again
// in its own atomic journal and recheck the other owning predicates.
func readTerminalEvidence(r *rootLeafRecords, source terminalReadbackSource, token []byte) (terminalEvidenceReadback, error) {
	var none terminalEvidenceReadback
	if r == nil || r.codec == nil || check.IfNil(r.codec.hasher) || check.IfNil(source) {
		return none, errTerminalEvidenceReadback
	}
	h, err := source.ReadCurrentTerminalHead(token)
	if err != nil || !terminalHeadValid(h, token) {
		return none, errTerminalEvidenceReadback
	}
	// Preserve the first canonical head as a detached comparison baseline.
	h.binding.Token, h.binding.CEBHash, h.binding.Action = bytes.Clone(h.binding.Token), bytes.Clone(h.binding.CEBHash), bytes.Clone(h.binding.Action)
	h.semanticsHash, h.origin = bytes.Clone(h.semanticsHash), bytes.Clone(h.origin)
	out := terminalEvidenceReadback{binding: h.binding, semanticsHash: h.semanticsHash, frozenQuantity: new(big.Int)}
	for index := uint32(0); ; index++ {
		shard := index
		if index == h.executionShards {
			shard = core.MetachainShardId
		}
		a, err := source.ReadVerifiedTerminalShard(h.binding, shard)
		if err != nil || !terminalShardMatches(h, a, shard) {
			return none, errTerminalEvidenceReadback
		}
		if err = accumulateTerminalShard(r, h, a, &out); err != nil {
			return none, err
		}
		if shard == core.MetachainShardId {
			break
		}
	}
	if out.liveSupply == nil || (h.profile == syntheticBurnAndRetire && out.liveSupply.Sign() != 0) ||
		(h.profile == syntheticPreserveAndClose && out.frozenQuantity.Cmp(out.liveSupply) != 0) {
		return none, errTerminalEvidenceReadback
	}
	current, err := source.ReadCurrentTerminalHead(token)
	if err != nil || !terminalHeadValid(current, token) || !terminalHeadEqual(h, current) {
		return none, errTerminalEvidenceReadback
	}
	return out, nil
}

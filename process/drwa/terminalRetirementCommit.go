package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental retained state for §4.10 step 10. This is private component
// engineering, not an admitted ingress, allocator, runtime digest or new
// class permission (owner 204/205). No factory installs this owner.
const terminalRetirementEvidencePrefix = core.ProtectedKeyPrefix + "DRWA@terminalRetirementEvidence@"
const terminalRetirementEvidenceTag = "DRWA/TERMINAL_RETIREMENT_EVIDENCE/experimental1"

// Owner services supply the verified current retained retirement plan and
// each authenticated shard/meta result. AuthorizeRetirementCommit binds
// the exact immutable GAS, epoch/closure/semantics and complete evidence to
// the actual scoped U-CLASS(RETIRE,commit) authority, plane and applicable
// recovery/funding/admission contracts. There is no permissive implementation.
type terminalRetirementCommitSource interface {
	terminalReadbackSource
	AuthorizeRetirementCommit(*HeaderTimeContext, []byte, []byte, []byte, []byte) error
}

type terminalRetirementCommitOwner struct {
	gas             *governedActionRecords
	roots           *rootLeafRecords
	effects         *OpenEffects
	recovery        terminalRecoverySource
	source          terminalRetirementCommitSource
	executionShards uint32
}

// The retained record uses the original activation/lifecycle/GAS owners,
// never a second retirement registry. It is bounded by the existing record
// codec. All quantity and source commitments have already been verified
// by readTerminalEvidence against the exact configured set.
func encodeTerminalRetirementEvidence(c *registrationRecords, h terminalReadbackHead, e terminalEvidenceReadback) ([]byte, error) {
	if !terminalHeadValid(h, h.binding.Token) || !terminalBindingEqual(h.binding, e.binding) ||
		!bytes.Equal(h.semanticsHash, e.semanticsHash) || len(e.supplyHash) != common.HashSize ||
		len(h.binding.Action) != common.HashSize || len(e.attestations) != int(h.executionShards)+1 || e.cumulativeIssued == nil || e.liveSupply == nil || e.frozenQuantity == nil ||
		e.cumulativeIssued.Sign() < 0 || e.liveSupply.Sign() < 0 || e.frozenQuantity.Sign() < 0 ||
		e.cumulativeIssued.Cmp(e.liveSupply) < 0 ||
		(h.profile == syntheticBurnAndRetire && (e.liveSupply.Sign() != 0 || e.frozenQuantity.Sign() != 0)) ||
		(h.profile == syntheticPreserveAndClose && e.frozenQuantity.Cmp(e.liveSupply) != 0) {
		return nil, errTerminalEvidenceReadback
	}
	refs := make([][]byte, 0, len(e.attestations))
	for i, a := range e.attestations {
		want := uint32(i)
		if i == int(h.executionShards) {
			want = core.MetachainShardId
		}
		position := h.profile == syntheticPreserveAndClose && want != core.MetachainShardId
		if a.shard != want || len(a.attestationHash) != common.HashSize || len(a.blockHash) != common.HashSize ||
			len(a.stateRoot) != common.HashSize || (position && len(a.positionHash) != common.HashSize) || (!position && len(a.positionHash) != 0) {
			return nil, errTerminalEvidenceReadback
		}
		f, err := c.frameBatch(true, binary.BigEndian.AppendUint32(nil, a.shard), a.attestationHash, a.blockHash, a.stateRoot, a.positionHash)
		if err != nil {
			return nil, err
		}
		refs = append(refs, f)
	}
	list, err := c.frameBatch(true, refs...)
	if err != nil {
		return nil, err
	}
	return c.frameBatch(true, []byte(terminalRetirementEvidenceTag), h.binding.Token, h.binding.Action,
		certificateNumber(h.binding.CEBEpoch), h.binding.CEBHash, certificateNumber(h.binding.Closure),
		binary.BigEndian.AppendUint32(nil, h.binding.OriginShard), h.semanticsHash, []byte(h.profile),
		e.supplyHash, e.cumulativeIssued.Bytes(), e.liveSupply.Bytes(), e.frozenQuantity.Bytes(), list)
}

func terminalRetirementEvidenceKey(token []byte) []byte {
	return append([]byte(terminalRetirementEvidencePrefix), token...)
}

// The class-specific terminal GAS decode is available only when the private
// owner is installed, and the exact permanent evidence/activation/LRC and
// active-set records already coexist. A lone EXECUTED enum is never valid.
// A failed read of this node's state is returned (lane I item 3): the caller
// keeps its class, so a missing trie node is never the record's refusal.
func (o *terminalRetirementCommitOwner) terminalRetirementRetained(r *governedActionRecord) (bool, error) {
	g := o.gas
	c := g.codec
	token := r.proposal.token
	raw, err := g.read(terminalRetirementEvidenceKey(token))
	if err != nil {
		return false, err
	}
	f, err := c.unframeBatch(true, raw, 14)
	if err != nil || !bytes.Equal(f[0], []byte(terminalRetirementEvidenceTag)) || !bytes.Equal(f[1], token) ||
		!bytes.Equal(f[2], r.id) || len(f[3]) != 8 || len(f[4]) != common.HashSize || len(f[5]) != 8 ||
		len(f[6]) != 4 || len(f[7]) != common.HashSize || len(f[9]) != common.HashSize {
		return false, nil
	}
	epoch := binary.BigEndian.Uint64(f[3])
	if epoch == 0 || binary.BigEndian.Uint64(f[5]) == 0 {
		return false, nil
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return false, err
	}
	m, _, err := account.RetrieveValue(append([]byte(registryMemberKeyPrefix), token...))
	if err != nil {
		return false, err
	}
	if !bytes.Equal(m, []byte{1}) {
		return false, nil
	}
	// Each helper's error is returned, never compared as content (Round 57,
	// Y02 High): a read fault keeps its class through the caller, and a
	// content refusal of a helper (ErrLifecycleSeal) is deterministic there.
	actual, phase, _, err := lifecycleSealRead(c, account, token)
	if err != nil {
		return false, err
	}
	if actual != epoch || phase != "RETIRED" {
		return false, nil
	}
	hash, err := lifecycleSealCEB(c, account, token, epoch)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(hash, f[4]) {
		return false, nil
	}
	activation, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return false, err
	}
	act, err := c.decodeActivationParent(activation, token)
	if err != nil {
		return false, keepNodeLocalFault(err, nil)
	}
	if len(act) != 4 || string(act[2]) != "RetiredDeny" || !bytes.Equal(act[3], c.hasher.Compute(string(raw))) {
		return false, nil
	}
	// No new token action remains in the canonical active set.
	occupancy, err := g.liveTokenActions(token)
	if err != nil {
		return false, err
	}
	if occupancy.total != 0 {
		return false, nil
	}
	return true, nil
}

// Preflight the original native state and prepare exactly five co-owned
// writes. Never mutate any protected record while gathering evidence; the
// owner rechecks the actual CEB, lifecycle, activation and singleton in this
// journal. The registry member is deliberately NOT written or removed.
func (o *terminalRetirementCommitOwner) prepareTerminalRetirement(ctx *HeaderTimeContext, token, id, cert []byte) ([]governedActionWrite, error) {
	g := o.gas
	c := g.codec
	r, err := g.readRetirementSingleton(token, id)
	if err != nil {
		return nil, err
	}
	h, err := o.source.ReadCurrentTerminalHead(bytes.Clone(token))
	if err != nil || !terminalHeadValid(h, token) || !bytes.Equal(h.binding.Action, id) || h.executionShards != o.executionShards {
		return nil, errTerminalEvidenceReadback
	}
	// Detach the canonical head before independent observation callbacks.
	h.binding = cloneSupplyEvidenceBinding(h.binding)
	h.semanticsHash, h.origin = bytes.Clone(h.semanticsHash), bytes.Clone(h.origin)
	_, err = readLocalTerminalRecords(o.roots, o.effects, o.recovery, h, core.MetachainShardId)
	if err != nil {
		return nil, err
	}
	e, err := readTerminalEvidence(o.roots, o.source, token)
	if err != nil {
		return nil, err
	}
	current, err := o.source.ReadCurrentTerminalHead(bytes.Clone(token))
	if err != nil || !terminalHeadValid(current, token) || !terminalHeadEqual(h, current) {
		return nil, errTerminalEvidenceReadback
	}
	evidence, err := encodeTerminalRetirementEvidence(c, h, e)
	if err != nil {
		return nil, err
	}
	existing, err := g.read(terminalRetirementEvidenceKey(token))
	if err != nil || len(existing) != 0 {
		return nil, keepNodeLocalFault(err, errTerminalEvidenceReadback)
	}
	key, err := g.key("action", g.domain, id)
	if err != nil {
		return nil, err
	}
	_, activeKey, _, err := g.active(r)
	if err != nil || len(activeKey) == 0 {
		return nil, keepNodeLocalFault(err, errTerminalEvidenceReadback)
	}
	activationKey := append([]byte(registrationActivationPrefix), token...)
	activation, err := g.read(activationKey)
	if err != nil {
		return nil, err
	}
	act, err := c.decodeActivationParent(activation, token)
	if err != nil {
		return nil, activationParentFault(err, errTerminalEvidenceReadback)
	}
	if string(act[2]) != "WindDownDeny" {
		return nil, errTerminalEvidenceReadback
	}
	retired, err := c.frame(token, act[1], []byte("RetiredDeny"), c.hasher.Compute(string(evidence)))
	if err != nil {
		return nil, err
	}
	lifecycleKey, err := lifecycleSealKey(c, token)
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecycleSealRecord(c, token, h.binding.CEBEpoch, "RETIRED")
	if err != nil {
		return nil, err
	}
	r.status = "EXECUTED"
	encoded, err := g.encode(r)
	if err != nil {
		return nil, err
	}
	empty, err := g.aggregate(nil)
	if err != nil {
		return nil, err
	}
	if err = o.source.AuthorizeRetirementCommit(ctx, bytes.Clone(r.envelope), bytes.Clone(r.digest), bytes.Clone(evidence), bytes.Clone(cert)); err != nil {
		return nil, err
	}
	return []governedActionWrite{{terminalRetirementEvidenceKey(token), evidence}, {activationKey, retired},
		{lifecycleKey, lifecycle}, {key, encoded}, {activeKey, empty}}, nil
}

// stageOwnedTerminalRetirement borrows the actual owner's original
// metachain journal. All writes are applied once through existing GAS
// native account persistence; an error is sticky to the original rollback
// owner. It publishes no output or independent commit.
func stageOwnedTerminalRetirement(op *rollbackOperation, o *terminalRetirementCommitOwner, ctx *HeaderTimeContext,
	token, id, cert []byte) error {
	if op == nil || op.owner == nil || o == nil || o.gas == nil || o.gas.retirement != o || o.gas.boundary != op.owner || o.gas.codec == nil || o.gas.codec.state == nil ||
		o.roots == nil || o.roots.codec == nil || o.roots.codec.state == nil || o.gas.codec.state.accounts != o.roots.codec.state.accounts || o.executionShards == 0 ||
		check.IfNil(o.source) || check.IfNil(o.recovery) || len(cert) == 0 || len(cert) > o.gas.codec.maxBytes {
		return errTerminalEvidenceReadback
	}
	g := o.gas
	return op.withWrite(op.owner, g.codec.state.accounts, func() error {
		_, err := withHeaderTime(g.timeSource, ctx, func() (*vmcommon.VMOutput, error) {
			if _, e := governedTimeAt(ctx, core.MetachainShardId); e != nil {
				return nil, e
			}
			token, id, cert = bytes.Clone(token), bytes.Clone(id), bytes.Clone(cert)
			var writes []governedActionWrite
			e := verifyReadOnlyNativeState(op.owner.stores, func() error {
				var err error
				writes, err = o.prepareTerminalRetirement(ctx, token, id, cert)
				return err
			}, errTerminalEvidenceReadback)
			if e != nil {
				return nil, e
			}
			_, release, e := g.lease(ctx)
			if e != nil {
				return nil, e
			}
			defer release()
			return nil, g.save(writes...)
		})
		return err
	})
}

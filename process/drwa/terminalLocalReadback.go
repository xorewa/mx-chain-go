package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
)

// The native P11 reader is the recovery supplier. This interface adds only
// normal nil detection, not a second recovery evidence or policy format.
type terminalRecoverySource interface {
	ProgrammeRecoveryTerminalAttestation
	IsInterfaceNil() bool
}

// terminalLocalRecords contains the local facts to be committed by a future
// terminal attestation owner. Unlike terminalShardReadback it contains no
// block/root or attestation hash: local records are NOT canonical result
// evidence until that owner commits and authenticates them.
type terminalLocalRecords struct {
	openCount                                        uint64
	openRoot, recovery, supplyRecord, positionRecord []byte
}

// readLocalTerminalRecords reads the existing native record owners on the
// same store: lifecycle, CEB, activation, OpenEffects, P11 recovery and the
// relevant supply/position records. The caller remains responsible for the
// original native operation boundary and the authenticated retirement head,
// then for attesting these exact bytes in the canonical result. No writes.
func readLocalTerminalRecords(roots *rootLeafRecords, effects *OpenEffects, recovery terminalRecoverySource,
	head terminalReadbackHead, shard uint32) (terminalLocalRecords, error) {
	var none terminalLocalRecords
	if roots == nil || roots.codec == nil || roots.codec.state == nil ||
		effects == nil || effects.codec == nil || effects.codec.state == nil ||
		roots.codec.state.accounts != effects.codec.state.accounts || check.IfNil(recovery) ||
		!terminalHeadValid(head, head.binding.Token) ||
		(shard >= head.executionShards && shard != core.MetachainShardId) {
		return none, errTerminalEvidenceReadback
	}
	c := roots.codec
	token := head.binding.Token
	var out terminalLocalRecords
	err := verifyRegistrationState([]state.AccountsAdapter{c.state.accounts}, func() error {
		account, e := c.state.systemAccount()
		if e != nil {
			return e
		}
		memberKey := append([]byte(registryMemberKeyPrefix), token...)
		if shard != core.MetachainShardId {
			memberKey = shardMemberKey(token)
		}
		member, _, e := account.RetrieveValue(memberKey)
		if e != nil {
			return keepNodeLocalFault(e, errTerminalEvidenceReadback)
		} else if !bytes.Equal(member, []byte{1}) {
			return errTerminalEvidenceReadback
		}
		epoch, phase, _, e := lifecycleSealRead(c, account, token)
		if e != nil || epoch != head.binding.CEBEpoch || phase != head.lifecycle {
			return keepNodeLocalFault(e, errTerminalEvidenceReadback)
		}
		if e = readTerminalCurrentCEB(c, account, head); e != nil {
			return e
		}
		hash := head.binding.CEBHash
		raw, _, e := account.RetrieveValue(append([]byte(registrationActivationPrefix), token...))
		if e != nil {
			return e
		}
		activation, e := c.decodeActivationParent(raw, token)
		if e != nil {
			return activationParentFault(e, errTerminalEvidenceReadback)
		}
		if !bytes.Equal(activation[0], token) || len(activation[1]) != c.hasher.Size() ||
			string(activation[2]) != head.activation {
			return errTerminalEvidenceReadback
		}
		out.openCount, out.openRoot, e = effects.Read(token)
		if e != nil || out.openCount != 0 || !bytes.Equal(out.openRoot, common.EmptyTrieHash) {
			return keepNodeLocalFault(e, errTerminalEvidenceReadback)
		}
		out.recovery, e = recovery.ReadRecoveryTerminalAttestation(token, epoch, hash)
		if e != nil || len(out.recovery) == 0 {
			return keepNodeLocalFault(e, errTerminalEvidenceReadback)
		}
		out.recovery = bytes.Clone(out.recovery)
		if shard == head.binding.OriginShard {
			out.supplyRecord, e = readTerminalLocalRecord(roots, account, supplyStatePrefix, token)
			if e != nil {
				return e
			}
		}
		if shard != core.MetachainShardId && head.profile == syntheticPreserveAndClose {
			out.positionRecord, e = readTerminalLocalRecord(roots, account, positionTrackingPrefix, token)
			if e != nil {
				return e
			}
		}
		// Reuse the same native record identity/quantity validation as the
		// final readback, without implying any canonical attestation.
		observed := terminalEvidenceReadback{frozenQuantity: new(big.Int)}
		if e = accumulateTerminalShard(roots, head, terminalShardReadback{
			shard: shard, supplyRecord: out.supplyRecord, positionRecord: out.positionRecord,
		}, &observed); e != nil {
			return e
		}
		if head.profile == syntheticBurnAndRetire && observed.liveSupply != nil && observed.liveSupply.Sign() != 0 {
			return errTerminalEvidenceReadback
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	return out, nil
}

func readTerminalLocalRecord(roots *rootLeafRecords, account state.UserAccountHandler, prefix string, token []byte) ([]byte, error) {
	key, err := roots.outerKey(prefix, token)
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, keepNodeLocalFault(err, errTerminalEvidenceReadback)
	} else if len(raw) == 0 {
		return nil, errTerminalEvidenceReadback
	}
	return bytes.Clone(raw), nil
}

// Read the current retained CEB body, not merely its pointer. In particular,
// the terminal profile and immutable semantics must agree with the exact
// native CEB, rather than with an unconstrained logical head supplied by an
// independent caller. No policy/format is allocated here.
func readTerminalCurrentCEB(c *registrationRecords, account state.UserAccountHandler, head terminalReadbackHead) error {
	b := head.binding
	hash, e := lifecycleSealCEB(c, account, b.Token, b.CEBEpoch)
	if e != nil || !bytes.Equal(hash, b.CEBHash) {
		return keepNodeLocalFault(e, errTerminalEvidenceReadback)
	}
	key, e := c.frame(b.Token, binary.BigEndian.AppendUint64(nil, b.CEBEpoch))
	if e != nil {
		return e
	}
	raw, _, e := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), key...))
	if e != nil {
		return keepNodeLocalFault(e, errTerminalEvidenceReadback)
	} else if len(raw) == 0 || len(raw) > c.maxBytes || !bytes.Equal(c.hasher.Compute(string(raw)), hash) {
		return errTerminalEvidenceReadback
	}
	ceb, e := decodeCEB(c, raw)
	if e != nil || !bytes.Equal(ceb.token, b.Token) || ceb.epoch != b.CEBEpoch ||
		!bytes.Equal(ceb.terminalSemanticsHash, head.semanticsHash) || string(ceb.closurePlan) != head.profile ||
		!bytes.Equal(ceb.supplyOrigin, head.origin) || ceb.supplyOriginShard != b.OriginShard ||
		core.ESDTType(ceb.tokenType) != head.family || ceb.terminalBurnWithoutOriginSignature != (head.profile == syntheticBurnAndRetire) {
		return errTerminalEvidenceReadback
	}
	return nil
}

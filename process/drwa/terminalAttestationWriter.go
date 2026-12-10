package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EXPERIMENTAL protected item for the original native result owner. Not an
// admitted wire format, runtime digest, trigger or factory route. The result
// owner's authenticated block/root is deliberately external to the item.
const terminalAttestationItemPrefix = core.ProtectedKeyPrefix + "DRWA@terminalAttestationMaterial@"

type terminalAttestationWriterSource interface {
	ReadCurrentTerminalHead([]byte) (terminalReadbackHead, error)
	// The original classified producer, exact configured locus, closure,
	// canonical CEB, authorization, funding and resource admission are verified
	// together by their owners. There is no permissive default implementation.
	AuthorizeTerminalAttestation(*HeaderTimeContext, SupplyEvidenceBinding, uint32, []byte, []byte, []byte) error
	IsInterfaceNil() bool
}

func terminalAttestationItemKey(c *registrationRecords, b SupplyEvidenceBinding, shard uint32) ([]byte, error) {
	binding, e := b.encode(c)
	if e != nil {
		return nil, e
	}
	raw, e := c.frameBatch(true, []byte(terminalAttestationMaterialTag), binding, binary.BigEndian.AppendUint32(nil, shard))
	if e != nil {
		return nil, e
	}
	return append([]byte(terminalAttestationItemPrefix), c.hasher.Compute(string(raw))...), nil
}

// stageOwnedTerminalAttestation takes its material from the same original
// journal owner as the local native records. It writes the exact item once,
// never fabricates finality or performs a separate commit. CEB successor
// changes the binding/key; an old item cannot stand in for the new one.
func stageOwnedTerminalAttestation(op *rollbackOperation, roots *rootLeafRecords, effects *OpenEffects, recovery terminalRecoverySource,
	clock HeaderTimeSource, ctx *HeaderTimeContext, source terminalAttestationWriterSource, token, cert []byte) error {
	if op == nil || op.owner == nil || roots == nil || roots.codec == nil || roots.codec.state == nil ||
		check.IfNil(clock) || clock.GetAccountsAdapter() != roots.codec.state.accounts || check.IfNil(source) ||
		!vmcommon.ValidateToken(token) || len(cert) == 0 || len(cert) > roots.codec.maxBytes {
		return errTerminalEvidenceReadback
	}
	c := roots.codec
	return op.withWrite(op.owner, c.state.accounts, func() error {
		_, err := withHeaderTime(clock, ctx, func() (*vmcommon.VMOutput, error) {
			token, cert = bytes.Clone(token), bytes.Clone(cert)
			_, shard := ctx.HeaderIdentity()
			if _, e := ctx.Milliseconds(); e != nil {
				return nil, e
			}
			var key, body []byte
			e := verifyReadOnlyNativeState(op.owner.stores, func() error {
				h, e := source.ReadCurrentTerminalHead(bytes.Clone(token))
				if e != nil || !terminalHeadValid(h, token) || len(h.binding.Action) != common.HashSize || (shard >= h.executionShards && shard != core.MetachainShardId) {
					return errTerminalEvidenceReadback
				}
				h.binding = cloneSupplyEvidenceBinding(h.binding)
				h.semanticsHash, h.origin = bytes.Clone(h.semanticsHash), bytes.Clone(h.origin)
				m, e := nativeTerminalAttestationMaterial(roots, effects, recovery, h, shard)
				if e != nil {
					return e
				}
				key, e = terminalAttestationItemKey(c, h.binding, shard)
				if e != nil {
					return e
				}
				body = m.body
				if e = source.AuthorizeTerminalAttestation(ctx, cloneSupplyEvidenceBinding(h.binding), shard, bytes.Clone(key), bytes.Clone(body), bytes.Clone(cert)); e != nil {
					return e
				}
				current, e := source.ReadCurrentTerminalHead(bytes.Clone(token))
				if e != nil || !terminalHeadValid(current, token) || !terminalHeadEqual(h, current) {
					return errTerminalEvidenceReadback
				}
				return nil
			}, errTerminalEvidenceReadback)
			if e != nil {
				return nil, e
			}
			_, _, release, e := ctx.Lease()
			if e != nil {
				return nil, e
			}
			defer release()
			account, e := c.state.systemAccount()
			if e != nil {
				return nil, e
			}
			old, _, e := account.RetrieveValue(key)
			if e != nil {
				return nil, e
			}
			if len(old) != 0 {
				if !bytes.Equal(old, body) {
					return nil, errTerminalEvidenceReadback
				}
				return nil, nil
			}
			if e = account.SaveKeyValue(key, body); e != nil {
				return nil, e
			}
			return nil, c.state.accounts.SaveAccount(account)
		})
		return err
	})
}

// The original canonical result owner (SP2-22/23) authenticates the item,
// source block and state root. Returning raw local bytes is not an
// implementation of this interface.
type terminalAttestationItemReader interface {
	ReadVerifiedTerminalAttestationItem(uint32, []byte, []byte) (terminalCanonicalAttestation, error)
	IsInterfaceNil() bool
}

// readVerifiedTerminalAttestation joins the verified item's exact identity
// with its disclosed native preimages. The witness is bounded by its actual
// canonical result owner, and may not select an alternate key or source.
func readVerifiedTerminalAttestation(roots *rootLeafRecords, reader terminalAttestationItemReader, h terminalReadbackHead,
	shard uint32, witness []byte, local terminalLocalRecords) (terminalShardReadback, error) {
	var none terminalShardReadback
	if roots == nil || roots.codec == nil || check.IfNil(reader) || len(witness) == 0 || !terminalHeadValid(h, h.binding.Token) ||
		len(h.binding.Action) != common.HashSize || (shard >= h.executionShards && shard != core.MetachainShardId) {
		return none, errTerminalEvidenceReadback
	}
	key, e := terminalAttestationItemKey(roots.codec, h.binding, shard)
	if e != nil {
		return none, e
	}
	result, e := reader.ReadVerifiedTerminalAttestationItem(shard, key, bytes.Clone(witness))
	if e != nil {
		return none, e
	}
	return readTerminalAttestationMaterial(roots, h, shard, result, local)
}

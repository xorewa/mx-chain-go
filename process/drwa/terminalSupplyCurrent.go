package drwa

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// localTerminalSupplyMatch is only an observation of the original local
// SP2-78 item and current SupplyState. It conveys neither canonical result
// finality nor a guarantee against subsequent writes. The owning last-use/
// seal operation must obtain both from its independent producers.
type localTerminalSupplyMatch struct {
	binding                      SupplyEvidenceBinding
	supplyHash                   []byte
	cumulativeIssued, liveSupply *big.Int
}

// readCurrentLocalTerminalSupply re-reads the native CEB, lifecycle, activation,
// origin supply and exact previously committed closure item under one read-only
// account boundary. A prior closure item cannot be treated as current after
// the owning supply record changes. This is not an attestation writer.
func readCurrentLocalTerminalSupply(w *SupplyEvidenceWriter, h terminalReadbackHead) (localTerminalSupplyMatch, error) {
	var none localTerminalSupplyMatch
	if w == nil || w.records == nil || w.records.state == nil || w.leaves == nil || w.leaves.codec == nil ||
		w.leaves.codec.state == nil || w.records.state.accounts != w.leaves.codec.state.accounts ||
		w.shard != h.binding.OriginShard || w.shard == core.MetachainShardId || w.shard >= h.executionShards ||
		!vmcommon.ValidateToken(h.binding.Token) || len(h.binding.Action) != common.HashSize ||
		h.lifecycle != "WIND_DOWN" || h.activation != "WindDownDeny" ||
		(h.profile != syntheticBurnAndRetire && h.profile != syntheticPreserveAndClose) {
		return none, errSupplyEvidence
	}
	c := w.records
	b := h.binding
	identity, err := b.encode(c)
	if err != nil {
		return none, err
	}
	var out localTerminalSupplyMatch
	err = verifyRegistrationState([]state.AccountsAdapter{c.state.accounts}, func() error {
		account, e := c.state.systemAccount()
		if e != nil {
			return e
		}
		member, _, e := account.RetrieveValue(shardMemberKey(b.Token))
		if e != nil {
			return keepNodeLocalFault(e, errSupplyEvidence)
		} else if !bytes.Equal(member, []byte{1}) {
			return errSupplyEvidence
		}
		epoch, phase, _, e := lifecycleSealRead(c, account, b.Token)
		if e != nil || epoch != b.CEBEpoch || phase != h.lifecycle {
			return keepNodeLocalFault(e, errSupplyEvidence)
		}
		if e = readTerminalCurrentCEB(c, account, h); e != nil {
			return e
		}
		value, _, e := account.RetrieveValue(append([]byte(registrationActivationPrefix), b.Token...))
		if e != nil {
			return e
		}
		act, e := c.decodeActivationParent(value, b.Token)
		if e != nil {
			return activationParentFault(e, errSupplyEvidence)
		}
		if string(act[2]) != h.activation {
			return errSupplyEvidence
		}
		raw, e := readTerminalLocalRecord(w.leaves, account, supplyStatePrefix, b.Token)
		if e != nil {
			return e
		}
		supply, e := w.leaves.decodeSupplyRecord(raw)
		if e != nil || !bytes.Equal(supply.token, b.Token) || supply.family != h.family ||
			!bytes.Equal(supply.origin, h.origin) || supply.originShard != w.shard {
			return errSupplyEvidence
		}
		digest := c.hasher.Compute(string(raw))
		key, expected, e := supplyEvidenceItem(c, identity, supply.accounting.cumulativeIssued, digest)
		if e != nil {
			return e
		}
		retained, _, e := account.RetrieveValue(key)
		if e != nil {
			return keepNodeLocalFault(e, errSupplyEvidence)
		} else if !bytes.Equal(retained, expected) {
			return errSupplyEvidence
		}
		out = localTerminalSupplyMatch{binding: cloneSupplyEvidenceBinding(b), supplyHash: bytes.Clone(digest),
			cumulativeIssued: supply.accounting.cumulativeIssued, liveSupply: supply.accounting.liveSupply}
		return nil
	})
	if err != nil {
		return none, errors.Join(errSupplyEvidence, err)
	}
	return out, nil
}

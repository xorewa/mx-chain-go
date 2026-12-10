package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
)

// terminalR1ItemReader consumes the original SP2-22/23 R1 host. Unlike
// the general item accessor, terminal readback needs the authenticated
// block identity and execution root as well as the body, for both shard
// and metachain producers. It does not add a proof rule, lookup or legacy
// alternative. No factory installs this adapter or grants new admission.
type terminalR1ItemReader struct{ host *ConvergenceHost }

func (r *terminalR1ItemReader) IsInterfaceNil() bool { return r == nil }
func (r *terminalR1ItemReader) ReadVerifiedTerminalAttestationItem(shard uint32, key, evidence []byte) (terminalCanonicalAttestation, error) {
	var none terminalCanonicalAttestation
	if r == nil || r.host == nil || r.host.link == nil || r.host.args.Reader == nil || r.host.args.Reader.accounts == nil ||
		r.host.args.Records == nil || check.IfNil(r.host.args.Block) || len(key) != len(terminalAttestationItemPrefix)+common.HashSize ||
		!bytes.HasPrefix(key, []byte(terminalAttestationItemPrefix)) {
		return none, errTerminalEvidenceReadback
	}
	h := r.host
	w, e := h.witness(bytes.Clone(evidence))
	if e != nil {
		return none, e
	}
	origin := h.args.Records.hasher.Compute(string(w.Account.ExecutedHeader))
	committed, consumer, _, e := h.args.Block.ExecutingBlock()
	if e != nil {
		return none, e
	}
	w.Consumer = consumer
	if h.cache != nil {
		h.cache.nodes = make(map[string][]byte)
	}
	link := *h.link
	link.limit = h.args.EvidenceBytes
	projection, e := h.args.Reader.readBoundedContext(committed, core.MetachainShardId, shard, origin, w, link)
	if e != nil {
		return none, e
	}
	// The original reader returns value and root from the same authenticated
	// objects. Never re-decode the raw witness or select a root separately.
	accounts := h.args.Reader.accounts
	accounts.mut.Lock()
	defer accounts.mut.Unlock()
	body, root, _, e := accounts.readWith(accounts.fromAuthenticated(shard, projection.carryingHeader, projection.executedHeader, origin),
		core.SystemAccountAddress, bytes.Clone(key), w.Account, h.args.EvidenceBytes)
	if e != nil {
		return none, e
	}
	return terminalCanonicalAttestation{body: bytes.Clone(body), blockHash: bytes.Clone(origin), stateRoot: bytes.Clone(root)}, nil
}

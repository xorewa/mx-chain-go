package drwa

import vmcommon "github.com/multiversx/mx-chain-vm-common-go"

// observeAdministrativeTransferSource resolves the exact retained GAS and
// canonical source fact together. This is the read-only A01/F06 handoff to
// the later native outcome owner. CONSUMED is not settlement; CLOSED_UNUSED
// is not a refund; OPEN remains pending. No destination-age deadline or new
// source permission is derived, and no new wire or runtime entry is added.
func (g *governedActionRecords) observeAdministrativeTransferSource(context *HeaderTimeContext,
	reader *ConvergenceHost, id, evidence []byte) (*sourceGrantObservation, error) {
	if g == nil || reader == nil || reader.args.Accounts != g.codec.state.accounts {
		return nil, errAdministrativeTransfer
	}
	host, ok := g.host.(administrativeTransferArmHost)
	if !ok {
		return nil, errAdministrativeTransfer
	}
	var observation *sourceGrantObservation
	err := executeWithHeaderTime(g.boundary, g.timeSource, context, func() (*vmcommon.VMOutput, error) {
		journalLengths := make([]int, len(g.boundary.stores))
		for i, store := range g.boundary.stores {
			journalLengths[i] = store.JournalLen()
		}
		r, key, value, err := g.load(id)
		if err != nil {
			return nil, err
		}
		if r.expiry <= r.started || r.status != "IN_PROGRESS" && (r.status != "EXPIRED" || r.reason != "EXPIRED") {
			return nil, errAdministrativeTransfer
		}
		_, fact, err := readAdministrativeTransferSource(r, host, reader, evidence)
		if err != nil {
			return nil, err
		}
		_, release, err := g.lease(context)
		if err != nil {
			return nil, err
		}
		defer release()
		if err = g.unchanged(governedActionWrite{key, value}); err != nil {
			return nil, err
		}
		for i, store := range g.boundary.stores {
			if journalLengths[i] != store.JournalLen() {
				return nil, errAdministrativeTransfer
			}
		}
		observation = fact
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return observation, nil
}

// The metachain outcome reader and the unused terminalizer share this exact
// P09 consumer. Only its existing canonical final-item service may supply
// an outcome; an expired GAS cannot be reconciled against a contradictory
// source fact.
func readAdministrativeTransferSource(r *governedActionRecord, host administrativeTransferArmHost,
	reader *ConvergenceHost, evidence []byte) (sourceGrantProjection, *sourceGrantObservation, error) {
	p, shard, err := administrativeTransferProjection(r, host)
	if err != nil {
		return sourceGrantProjection{}, nil, err
	}
	fact, err := reader.readSourceGrantOutcome(shard, p, evidence)
	if err != nil {
		return sourceGrantProjection{}, nil, err
	}
	if r.status == "EXPIRED" && (fact.status != "CLOSED_UNUSED" || fact.reason != "EXPIRED") {
		return sourceGrantProjection{}, nil, errAdministrativeTransfer
	}
	return p, fact, nil
}

package drwa

import "bytes"

// checkSyntheticControllerSupplyCorrespondence compares a supplied controller
// snapshot and its independently supplied assessment coordinate to the exact
// local native observation. It is a read-only component, not an authenticated
// source, a controller transaction, a last-use proof, or supply authorization.
// The caller must obtain view and observed from the owning current/local-state
// reader and obtain expected from the competent external records owner.
// In particular, an external supplyVersion is NOT a native action nonce:
// its authenticated mapping and the actual all-path inventory remain external.
func checkSyntheticControllerSupplyCorrespondence(current *currentLocalDependencies, records *rootLeafRecords,
	header *HeaderTimeContext, view lifecycleReadView, observed []byte, expected syntheticHoldingsCoordinate,
	snapshot syntheticProgrammeControlSnapshot, limits syntheticControllerLimits) error {
	if current == nil || current.codec == nil || records == nil || records.codec != current.codec ||
		snapshot.programme != expected.programme || snapshot.version != expected.recordVersion ||
		validateSyntheticControl(snapshot, limits) != nil {
		return errSupplyAccounting
	}
	at, err := governedTimeAt(header, view.supplyOriginShard)
	if err != nil || at != expected.at {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	if _, err = readCurrentSyntheticSupplyProfileAtView(current, view.token, view.cebEpoch, view.cebHash,
		expected.programme, expected.policyVersion, &view); err != nil {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	key, err := records.outerKey(supplyStatePrefix, view.token)
	if err != nil {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	raw, err := current.read(key)
	if err != nil || !bytes.Equal(raw, observed) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	supply, err := boundSupplyRecord(records, view, raw)
	if err != nil {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	found := false
	for _, h := range snapshot.holdings {
		if h.policyVersion != expected.policyVersion || h.supplyVersion != expected.supplyVersion ||
			h.at != expected.at || h.canonicalSupply.Cmp(supply.accounting.liveSupply) != 0 {
			return errSupplyAccounting
		}
		found = found || h.subject == expected.subject
	}
	if !found {
		return errSupplyAccounting
	}
	return nil
}

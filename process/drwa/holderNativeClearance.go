package drwa

import "bytes"

// verifyCurrentNativeHolderClearance supplies only D1 for the original
// native caller's expected current CEB and local holder. The same registered
// F07 decision/profile pair, current competent enrollment, applied plane,
// selected native prior and canonical origin proof remain mandatory. No
// eligibility-pair assumption, supply applicability mask or new policy
// owner is introduced. The original supply or transfer owner still decides
// and checks all of its other factors.
func (a *HolderDecisionAdmission) verifyCurrentNativeHolderClearance(header *HeaderTimeContext,
	token, holder []byte, epoch uint64, cebHash []byte) error {
	if a == nil || a.codec == nil || header == nil || epoch == 0 ||
		len(cebHash) != a.codec.hasher.Size() || a.NativeHolderPolicy() == nil {
		return ErrHolderDecisionAdmission
	}
	in := a.inputs()
	if in.finality == nil {
		return ErrHolderDecisionAdmission
	}
	// The component reader is also exercised by labelled qualification
	// classes. Only the exact installed native pair may supply D1 to an
	// original production caller.
	decision, ok := in.finality.args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
	profile, profileOK := in.finality.args.Classes[holderProfileKeyPrefix].(*registeredHolderProfileClass)
	if !ok || !profileOK || decision == nil || profile == nil || decision.writer == nil ||
		decision.writer.admission != a || profile.writer != decision.writer ||
		decision.writer.decision != decision || decision.writer.profile != profile {
		return ErrHolderDecisionAdmission
	}
	token, holder, cebHash = bytes.Clone(token), bytes.Clone(holder), bytes.Clone(cebHash)
	record, err := a.readCurrentFinalDecision(in.finality, header, HolderFinancialCrimeDecision, token, holder, epoch)
	if err != nil {
		return err
	}
	if !bytes.Equal(record.finalCEBHash, cebHash) {
		return ErrHolderDecisionAdmission
	}
	at, err := header.Milliseconds()
	if err != nil {
		return err
	}
	// readCurrentFinalDecision has already independently checked the exact
	// current profile/control epoch, native decision identity, authority,
	// canonical lineage and inclusive expiry. Reuse the ordinary D1
	// predicate for the positive-use bit as well, never an external flag.
	expected := holderFactorIdentity{token: token, holder: holder, cebEpoch: epoch, holderControlEpoch: record.identity.holderControlEpoch}
	return checkGatedDirectFinancialCrime(expected, uint64(at), &record.financialCrime)
}

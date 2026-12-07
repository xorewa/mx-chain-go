package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-43: the same destination reader must establish fresh local facts on
// each read. f4DestinationFactors is the test-scoped canonical policy/head
// supplier, not a native holder publication or transfer/refund producer.
// No transfer is issued: the real local CEB/header predicate is exercised
// with changing facts and a prepared/then-current target.
func TestQualR41HolderDestinationCurrentSequence(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	header := w.n.context
	at, err := header.Milliseconds()
	require.NoError(t, err)
	token := []byte(sp238SToken)
	identity := holderFactorIdentity{token: token, holder: w.holder, cebEpoch: 1, holderControlEpoch: 1}
	facts := &f4DestinationFactors{marked: true, epoch: 1,
		eligibility: holderEligibilityFact{identity: identity, canonicalFinal: true, mayHold: true, mayReceive: true, validUntil: uint64(at)},
		crime:       holderFinancialCrimeFact{identity: identity, canonicalFinal: true, cleared: true, clearanceValidUntil: uint64(at)}}
	read := func(ceb *sp238CEB, want bool) {
		t.Helper()
		root, journal := w.n.root(), w.n.store.JournalLen()
		e := w.n.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, checkOwnedDestinationHolderFactors(op, w.n.reader, header, token, ceb.body.epoch, ceb.hash, ceb.commitment(t), w.holder, facts)
		})
		if want {
			require.NoError(t, e)
		} else {
			require.Error(t, e)
		}
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
	}
	read(w.ceb, true)
	facts.eligibility.mayReceive = false
	read(w.ceb, false)
	facts.eligibility.mayReceive = true
	facts.crime.cleared = false
	read(w.ceb, false)
	facts.crime.cleared = true
	read(w.ceb, true)
	target := w.targetCEB()
	w.prepare(target)
	read(target, false)
	w.currentize(target)
	w.lifecycle(2, "OPEN")
	read(target, false) // old locally held decision facts do not qualify current epoch
	facts.eligibility.identity.cebEpoch = 2
	facts.crime.identity.cebEpoch = 2
	read(target, true)
	read(w.ceb, false)
}

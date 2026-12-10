package processing

import "testing"

// The existing matrix is also called by the installed-meta VM test. Give
// its real transaction-processor phase a separate selectable qualification
// root so the receipts cannot mistake direct VM calls for actual ingress.
func TestQualR41SP223OrdinaryPublicOperationsThroughTransactionProcessor(t *testing.T) {
	qualSP225OrdinaryMatrixAsTransactions(t)
}

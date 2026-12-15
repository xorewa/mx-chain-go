package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: probes whether the existing funding record can carry a source
// transaction's prepaid gas across emergency-head finality. This is not an
// admitted payer, tariff or ingress and does not credit U08.
func TestX46EmergencyPrecommitCarrierFundingProbe(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	r := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, r.bindHistory())
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Subject: []byte("RWA-abcdef"), Scope: EmergencyTokenScope}
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	c, _, err := w.o.proposal(w.proposal(s, EmergencyInitialize, 0))
	require.NoError(t, err)
	leg, err := r.candidateLeg(&c)
	require.NoError(t, err)
	precommit, err := w.funding.Accept(emergencyHeadCarrierClass, leg.effect, 3, 1000)
	require.NoError(t, err)
	require.Equal(t, uint64(63), precommit.Total)
	require.NoError(t, w.stage(w.proposal(s, EmergencyInitialize, 0)))
	w.finalize(b)

	// Accept retained price and outcome state, but the gas was not carried
	// through finality as a native result. The current dispatcher cannot use
	// the record as funds: Accept's exact replay guard refuses it even with a
	// fresh 1000-gas payer, and zero gas cannot fund any output transfer.
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	stored, err := w.funding.Read(emergencyHeadCarrierClass, leg.effect)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, CarrierOpen, stored.Phase)
	_, err = r.dispatch(s, 0)
	require.Error(t, err)
	_, err = r.dispatch(s, 1000)
	require.Error(t, err)
}

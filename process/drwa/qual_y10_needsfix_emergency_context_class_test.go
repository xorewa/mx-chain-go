package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10EmergencyContextFault struct {
	EmergencyHeadPolicy
	fault error
	calls int
}

func (p *y10EmergencyContextFault) CurrentEmergencyContext(EmergencyHeadSubject) (EmergencyHeadContext, error) {
	p.calls++
	return EmergencyHeadContext{}, p.fault
}
func (p *y10EmergencyContextFault) IsInterfaceNil() bool { return p == nil }

func TestY10EmergencyPromotionKeepsCurrentContextFault(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	o := w.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	candidate, _, err := o.proposal(w.proposal(subject, EmergencyInitialize, 0))
	require.NoError(t, err)
	key, err := o.key(subject)
	require.NoError(t, err)
	body, err := o.encodeCandidate(candidate)
	require.NoError(t, err)
	root, journal := w.n.root(), w.n.store.JournalLen()
	cause := errors.New("test current emergency context unavailable")
	policy := &y10EmergencyContextFault{EmergencyHeadPolicy: o.args.Policy,
		fault: vm.DRWALocalRecordFault("current emergency context", cause)}
	o.args.Policy = policy
	refusal := o.VerifyPromotion(key, candidate.head.Version, nil, body)
	require.Equal(t, 1, policy.calls, "the native policy context source was read")
	require.ErrorIs(t, refusal, cause)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

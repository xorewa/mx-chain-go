package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y04EmergencyPolicyFault struct {
	EmergencyHeadPolicy
	at, calls int
	err       error
}

func (p *y04EmergencyPolicyFault) ReadEmergencyProfile(id []byte) (EmergencyHeadProfile, error) {
	p.calls++
	if p.calls == p.at {
		return EmergencyHeadProfile{}, p.err
	}
	return p.EmergencyHeadPolicy.ReadEmergencyProfile(id)
}

func TestY04EmergencySelectedReadersKeepProfileCause(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	o := w.o
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	proposal := w.proposal(s, EmergencyInitialize, 0)
	candidate, _, err := o.proposal(proposal)
	require.NoError(t, err)
	rawCandidate, err := o.encodeCandidate(candidate)
	require.NoError(t, err)
	rawHead, err := o.encodeHead(candidate.head)
	require.NoError(t, err)
	root, journal := w.n.root(), w.n.store.JournalLen()
	cause := errors.New("selected emergency profile read unavailable")
	local := vm.DRWALocalRecordFault("profile", cause)
	original := o.args.Policy
	defer func() { o.args.Policy = original }()
	for _, mode := range []struct {
		name  string
		fault error
		class vm.DRWAErrorClass
	}{
		{"node-local", vm.DRWALocalRecordFault("profile", cause), vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending(cause), vm.DRWAPending},
	} {
		for _, tc := range []struct {
			name string
			at   int
			read func() error
		}{
			{"head", 1, func() error { _, e := o.decodeHead(rawHead); return e }},
			{"candidate second profile read", 2, func() error { _, e := o.decodeCandidate(rawCandidate); return e }},
		} {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				o.args.Policy = &y04EmergencyPolicyFault{EmergencyHeadPolicy: original, at: tc.at, err: mode.fault}
				e := tc.read()
				require.ErrorIs(t, e, ErrEmergencyHead)
				require.ErrorIs(t, e, cause)
				require.Equal(t, mode.class, vm.ClassOfDRWAError(e))
				require.True(t, vm.IsDRWAHookFailure(e))
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
			})
		}
	}
	t.Run("deterministic policy content returns exact sentinel", func(t *testing.T) {
		denial := errors.New("selected emergency profile denied")
		o.args.Policy = &y04EmergencyPolicyFault{EmergencyHeadPolicy: original, at: 1, err: denial}
		_, e := o.decodeHead(rawHead)
		require.Same(t, ErrEmergencyHead, e)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
		require.False(t, vm.IsDRWAHookFailure(e))
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
	})
	// A shard replica's installed readiness gate is the first consumer of
	// the metachain's encoded head. Construct the actual cross-shard SCR.
	replica := f1EmergencyNew(t, 0, nil, all)
	replica.o.args.ReplicaAuthority = &emergencyCanonicalSource{}
	_, err = replica.o.decodeHead(rawHead)
	require.NoError(t, err, "replica accepts the canonical metachain head")
	localRoot, localJournal := replica.n.root(), replica.n.store.JournalLen()
	body, err := replica.o.codec.frame(rawHead, []byte(EmergencyInitialize), make([]byte, 8), []byte{1})
	require.NoError(t, err)
	effect := replica.o.codec.hasher.Compute(string(body))
	delivery := append(bytes.Clone(effect), byte(replica.o.args.Coordinator.SelfId()))
	parts := [][]byte{[]byte(emergencyHeadCarrierFunction), []byte(hex.EncodeToString(body)),
		[]byte(hex.EncodeToString(make([]byte, 8))), []byte(hex.EncodeToString(delivery)),
		[]byte(hex.EncodeToString(effect)), nil}
	scr := &smartContractResult.SmartContractResult{Data: bytes.Join(parts, []byte{'@'}), CallType: vmData.AsynchronousCall,
		Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress), RcvAddr: registryDeltaSystemAddress(0),
		OriginalTxHash: replica.o.codec.hasher.Compute("Y04 selected emergency SCR"), GasLimit: 4096, GasPrice: 1}
	r, err := NewEmergencySCRReadiness(replica.o, &x46EmergencySourceProof{}, 4096)
	require.NoError(t, err)
	replica.o.args.Policy = &y04EmergencyPolicyFault{EmergencyHeadPolicy: replica.o.args.Policy, at: 1, err: local}
	selected, ready, err := r.Ready(scr)
	require.True(t, selected)
	require.False(t, ready)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.True(t, vm.IsDRWAHookFailure(err))
	require.Equal(t, localRoot, replica.n.root())
	require.Equal(t, localJournal, replica.n.store.JournalLen())
}

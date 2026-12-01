package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type f2CovMarshalFault struct {
	marshal.Marshalizer
	calls, failAt int
	err           error
}

func (m *f2CovMarshalFault) Marshal(value interface{}) ([]byte, error) {
	m.calls++
	if m.calls == m.failAt {
		return nil, m.err
	}
	return m.Marshalizer.Marshal(value)
}

func TestQualF2CurrentEpochPropagatesRootReadFailure(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	sentinel := errors.New("root read failed")
	fault := &rootReadFault{AccountsAdapter: store, failure: sentinel}
	gate, _ := sp226Gate(t, fault)
	n := &sp226Node{t: t, store: store, gate: gate}
	hash := n.deliver(1)
	root, journal := n.root(), store.JournalLen()
	fault.calls = 0
	got, commitment, err := gate.VerifyCurrentEpoch([]byte(sp226Token), 1)
	require.NoError(t, err)
	require.Equal(t, hash, got)
	require.Equal(t, sp226Commitment(sp226References()), commitment)
	count := fault.calls
	require.Positive(t, count)
	for at := 1; at <= count; at++ {
		fault.calls, fault.at = 0, at
		got, commitment, err = gate.VerifyCurrentEpoch([]byte(sp226Token), 1)
		require.ErrorIs(t, err, sentinel, "root read %d", at)
		require.Nil(t, got)
		require.Nil(t, commitment)
		require.Equal(t, root, n.root())
		require.Equal(t, journal, store.JournalLen())
	}
}

func TestQualF2CurrentEpochPropagatesTokenFramingFailure(t *testing.T) {
	n := sp226NodeNew(t)
	n.deliver(1)
	sentinel := errors.New("token framing failed")
	m := &f2CovMarshalFault{Marshalizer: &marshal.GogoProtoMarshalizer{}, failAt: 1, err: sentinel}
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.store, Marshaller: m, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.SetDecoder(n.decoder))
	root, journal := n.root(), n.store.JournalLen()
	h, c, err := gate.VerifyCurrentEpoch([]byte(sp226Token), 1)
	require.ErrorIs(t, err, sentinel)
	require.Nil(t, h)
	require.Nil(t, c)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}

func TestQualF2SetupInitializationWithoutReaderIsIneligible(t *testing.T) {
	for _, reader := range []*setupInitialization{nil, {}} {
		require.ErrorIs(t, reader.eligible(1), errSetupInitialization)
	}
}

func TestQualF2SetupLocalReaderRefusesRecordLimitWithoutReferenceCapacity(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	args := n.withSetup().args
	args.RecordBytes, args.AmountBytes = 1, 1
	setup, err := NewSetupShard(args)
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(n.hook))
	root, journal := n.root(), n.store.JournalLen()
	boundary, reader, local, err := setup.localState(&setupShardHost{setup: setup})
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, boundary)
	require.Nil(t, reader)
	require.Nil(t, local)
	require.ErrorIs(t, setup.ready([]byte(sp238SToken), 1, ceb.hash, ceb.commitment(t), sp238SReady(t, ceb)), errCurrentLocalDependency)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}

func TestQualF2BootstrapAdmissionRefusesEachNativeMarshalFailure(t *testing.T) {
	o := sp238OriginNew(t)
	args := o.origin.args.Phase.args
	fault := &f2CovMarshalFault{Marshalizer: args.Marshaller, err: errors.New("native framing failed")}
	args.Marshaller = fault
	phase, err := NewBootstrapReadinessOrigin(args)
	require.NoError(t, err)
	originArgs := o.origin.args
	originArgs.Phase = phase
	origin, err := NewBootstrapStateOrigin(originArgs)
	require.NoError(t, err)
	token := o.b.call.token
	root, journal := qualSP224State(t, o.meta.store)

	leg, err := origin.admit(&vmcommon.VMOutput{}, token, false)
	require.NoError(t, err)
	require.Equal(t, o.effect(), leg.effect)
	require.NotEmpty(t, leg.data)
	count := fault.calls
	require.Positive(t, count)
	for at := 1; at <= count; at++ {
		fault.calls, fault.failAt = 0, at
		output := vmcommon.VMOutput{}
		leg, err := origin.admit(&output, bytes.Clone(token), false)
		require.Error(t, err, "marshal call %d", at)
		require.Nil(t, leg, "marshal call %d", at)
		require.Empty(t, output.OutputAccounts)
		require.Equal(t, journal, o.meta.store.JournalLen())
		after, err := o.meta.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
	}
}

func TestQualF2ShardReadinessRefusesEachNativeMarshalFailure(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	args := n.withSetup().args
	fault := &f2CovMarshalFault{Marshalizer: args.Marshaller, err: errors.New("native framing failed")}
	args.Marshaller = fault
	setup, err := NewSetupShard(args)
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(n.hook))
	token := []byte(sp238SToken)
	binding, dependencies := sp238SReady(t, ceb), ceb.commitment(t)
	root, journal := n.root(), n.store.JournalLen()
	run := func() error { return setup.ready(token, 1, ceb.hash, dependencies, binding) }
	require.NoError(t, run())
	require.Equal(t, sp238SSupplyRecord(ceb), n.value(sp238SOuterKey(supplyStatePrefix, sp238SToken)))
	require.Equal(t, sp238SPositionRecord(ceb), n.value(sp238SOuterKey(positionTrackingPrefix, sp238SToken)))
	count := fault.calls
	require.Positive(t, count)
	require.NoError(t, n.store.RevertToSnapshot(journal))
	require.Equal(t, root, n.root())

	for at := 1; at <= count; at++ {
		fault.calls, fault.failAt = 0, at
		err := run()
		require.Error(t, err, "marshal call %d", at)
		require.Equal(t, journal, n.store.JournalLen(), "marshal call %d", at)
		require.Equal(t, root, n.root(), "marshal call %d", at)
		require.Empty(t, n.value(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)))
	}
	fault.calls, fault.failAt = 0, 0
	require.NoError(t, run())
	require.Equal(t, sp238SSupplyRecord(ceb), n.value(sp238SOuterKey(supplyStatePrefix, sp238SToken)))
}

func TestQualF2ShardReadinessDoesNotInitializeAtALaterEpoch(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	root, journal := n.root(), n.store.JournalLen()
	err := setup.ready([]byte(sp238SToken), 2, ceb.hash, ceb.commitment(t), sp238SReady(t, ceb))
	require.ErrorIs(t, err, errSetupInitialization)
	require.Equal(t, journal, n.store.JournalLen())
	require.Equal(t, root, n.root())
	require.Empty(t, n.value(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)))
}

func TestQualF2ShardReadinessRefusesAfterSetupHasEnded(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	setup := n.withSetup()
	token, binding, dependency := []byte(sp238SToken), sp238SReady(t, ceb), ceb.commitment(t)
	require.NoError(t, setup.ready(token, 1, ceb.hash, dependency, binding))
	// A persisted initialized token later in the setup lifecycle, with
	// the same current CEB. The readiness reader itself must refuse it.
	n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
	root, journal := n.root(), n.store.JournalLen()
	require.ErrorIs(t, setup.ready(token, 1, ceb.hash, dependency, binding), ErrSetupShard)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}

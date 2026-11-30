package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/sharding"
)

// DEFECTS item 80, as refined by Claude A for the replication classes: a leg
// of the LifecycleSeal, BootstrapState and ActivationState classes carries its
// retained Destination entry as its LAST argument, eight bytes big-endian.
// The destination keeps min(limit, the carried gas) and is never refused for
// its budget (Part A L5456-5462: the budget is the origin's, and "A
// destination may not silently drop an ack because of insufficient DRWA work
// budget"). Every leg the origin funds carries at least its limit, so it pays
// its whole destination work. A leg that brings less is still applied and
// acknowledged at the shard; its callback then carries nothing and pays no
// outcome, and the origin's remedy is a redrive at the retained entries
// (L5461), which re-emits the leg byte for byte, limit included. A call whose
// last argument is no eight-byte entry is of another form and is refused with
// nothing written.

// sp280Limit is the last argument of a leg whose retained Destination entry
// is destination.
func sp280Limit(destination uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, destination)
}

// sp280Forms are the leg's data in three forms the destination refuses: the
// form before DEFECTS item 80 (no entry), and an entry of seven or of nine
// bytes in place of the eight-byte one.
func sp280Forms(t *testing.T, data []byte, destination uint64) map[string][]byte {
	t.Helper()
	suffix := "@" + hex.EncodeToString(sp280Limit(destination))
	require.True(t, strings.HasSuffix(string(data), suffix), "the leg's last argument is its Destination entry")
	old := strings.TrimSuffix(string(data), suffix)
	return map[string][]byte{
		"a leg without its Destination entry": []byte(old),
		"a Destination entry of seven bytes":  []byte(old + "@" + hex.EncodeToString(sp280Limit(destination)[1:])),
		"a Destination entry of nine bytes":   []byte(old + "@" + hex.EncodeToString(append([]byte{0}, sp280Limit(destination)...))),
	}
}

func TestQualSP238D80SealLegKeepsItsDestinationEntryAndAShortLegIsRedriven(t *testing.T) {
	const destination = uint64(40) // this world's LifecycleSeal price (sp237New)
	w := sp237New(t)
	ready, sealed := w.ready(), w.sealed()
	require.NoError(t, w.life.phases.create(ready))
	for _, s := range w.shards {
		w.produce(ready, s)
		require.NoError(t, w.acknowledge(ready, s))
	}
	require.NoError(t, w.life.phases.complete(ready))
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	require.NoError(t, w.life.phases.create(sealed))
	binding := w.binding(sealed)
	legs := w.replicate("SETUP_SEALED", binding)
	for shard, leg := range legs {
		require.Equal(t, "DRWALifecycleSeal@"+hexEncode([]byte(sp237Token))+"@0000000000000001@"+hexEncode([]byte("SETUP_SEALED"))+
			"@"+hexEncode(binding)+"@"+hexEncode(sp280Limit(destination)), string(leg.Data), "shard %d", shard)
		require.GreaterOrEqual(t, leg.GasLimit, destination, "shard %d: an origin-funded leg carries at least its limit", shard)
	}

	// The origin's own leg, fully funded: the shard keeps exactly its limit.
	output, err := w.deliver(w.shards[0], legs[0])
	require.NoError(t, err)
	require.Equal(t, legs[0].GasLimit-destination, output.GasRemaining)

	// Another form: refused, nothing written.
	s := w.shards[1]
	for label, data := range sp280Forms(t, legs[1].Data, destination) {
		leg := legs[1]
		leg.Data = data
		s.sp237Refused(label, sp232Input(t, registryDeltaSystemAddress(1), leg, "seal result hash"))
	}
	require.Equal(t, sp237Record(sp237Token, 1, "SETUP"), s.sp237Held(sp237Token))

	// A leg one unit short of its limit: applied and acknowledged at the
	// shard, never refused for its budget; it keeps all it brings.
	short := legs[1]
	short.GasLimit = destination - 1
	output, err = w.deliver(s, short)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, output.GasRemaining)
	require.Equal(t, sp237Record(sp237Token, 1, "SETUP_SEALED"), s.sp237Held(sp237Token))
	require.NoError(t, w.acknowledge(sealed, s), "the shard's acknowledgement item is credited by canonical evidence")
	// Its callback carries nothing and pays no outcome.
	w.denied("the callback of a short leg", func() error {
		_, _, e := w.origin.Outcome(sp237Callback(1, output))
		return e
	})
	// The origin's remedy: the leg is redriven at the retained entries, byte
	// for byte, its limit included.
	redriven := &vmcommon.VMOutput{}
	_, err = w.origin.Redrive(redriven, []byte(sp237Token), 1, "SETUP_SEALED", binding, 1, 1<<20)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, legs[1].Data, again[0].Data)
	require.Equal(t, legs[1].GasLimit, again[0].GasLimit)
	// On the shard the redriven leg is a repeat that keeps exactly its limit;
	// its callback gives the leg its one outcome.
	output, err = w.deliver(s, again[0])
	require.NoError(t, err)
	require.Equal(t, again[0].GasLimit-destination, output.GasRemaining)
	_, result, err := w.origin.Outcome(sp237Callback(1, output))
	require.NoError(t, err)
	require.True(t, result.Applied)
}

func TestQualSP238D80ActivationStateLegKeepsItsDestinationEntryAndAShortLegIsRedriven(t *testing.T) {
	destination := sp232Price().Destination
	r := sp238ReplicatedNew(t, true)
	token, e := r.e.token, r.e
	replicaKey := append([]byte(registrationActivationPrefix), token...)
	output := &vmcommon.VMOutput{}
	_, err := r.origin.Replicate(output, token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, err = e.r.w.store.Commit()
	require.NoError(t, err)
	call := func(shard uint32, leg vmcommon.OutputTransfer) *vmcommon.ContractCallInput {
		_, arguments := sp238Arguments(t, leg)
		input := r.call(shard, arguments...)
		input.GasProvided = leg.GasLimit
		return input
	}
	for shard, leg := range legs {
		_, arguments := sp238Arguments(t, leg)
		require.Equal(t, sp280Limit(destination), arguments[len(arguments)-1], "shard %d: the last argument", shard)
		require.GreaterOrEqual(t, leg.GasLimit, destination, "shard %d: an origin-funded leg carries at least its limit", shard)
	}

	// The origin's own leg, fully funded: the shard keeps exactly its limit.
	result, err := r.owners[0].Function().ProcessBuiltinFunction(nil, nil, call(0, legs[0]))
	require.NoError(t, err)
	require.Equal(t, legs[0].GasLimit-destination, result.GasRemaining)

	// Another form: refused before anything is written.
	store := r.chain.shards[1].store
	for label, data := range sp280Forms(t, legs[1].Data, destination) {
		leg := legs[1]
		leg.Data = data
		root, journal := qualSP224State(t, store)
		refused, refusedErr := r.owners[1].Function().ProcessBuiltinFunction(nil, nil, call(1, leg))
		require.ErrorIs(t, refusedErr, ErrActivationState, label)
		require.Nil(t, refused, label)
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, afterJournal, label)
	}
	require.Empty(t, r.shardValue(1, replicaKey))

	// A leg one unit short of its limit: applied, never refused for its
	// budget; it keeps all it brings.
	short := call(1, legs[1])
	short.GasProvided = destination - 1
	result, err = r.owners[1].Function().ProcessBuiltinFunction(nil, nil, short)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	require.Zero(t, result.GasRemaining)
	_, err = store.Commit()
	require.NoError(t, err)
	require.Equal(t, e.value(replicaKey), r.shardValue(1, replicaKey), "the Activation record replica")
	// The shard holds exactly the view its readiness acknowledgement requires:
	// the product's current-lifecycle reader, built as the setup owner builds
	// it (SetupShard.localState) and asked as SetupShard.ready asks it, bound to
	// the CEB's dependency commitment, gives Active, SETUP, the current CEB of
	// epoch 1 with its dependencies held. SETUP_READY_ACK is written only from
	// that view (setupShard.go, "view.lifecycle != SETUP || view.activation !=
	// Active"), and the metachain credits it by canonical-final evidence (Lane
	// S's processor test, step 4): the leg's application is acknowledged
	// through the setup phase, whatever its callback carried.
	view, err := sp280ReadinessView(t, store, 1, token, e.ceb.hash, e.ceb.references)
	require.NoError(t, err, "the shard's current CEB and its dependencies are held and bound")
	require.Equal(t, "Active", view.activation, "the Activation record replica")
	require.Equal(t, "SETUP", view.lifecycle, "the first lifecycle record")
	require.Equal(t, token, view.token)
	require.Equal(t, e.ceb.hash, view.cebHash, "the current CEB")
	require.EqualValues(t, 1, view.cebEpoch)
	// A shard whose leg has not arrived (shard 2) has no such view.
	_, err = sp280ReadinessView(t, r.chain.shards[2].store, 2, token, e.ceb.hash, e.ceb.references)
	require.ErrorIs(t, err, errCurrentLocalDependency, "shard 2 holds no current CEB: nothing of the replicated activation")
	// Its callback carries nothing and pays no outcome.
	callback := sp238Callback(ActivationStateFunctionName, token, 1, result.GasRemaining)
	root, journal := qualSP224State(t, e.r.w.store)
	_, _, _, err = r.origin.Outcome(callback)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	require.NoError(t, e.r.w.store.RevertToSnapshot(journal))
	after, _ := qualSP224State(t, e.r.w.store)
	require.Equal(t, root, after, "no outcome written")
	// The origin's remedy: the leg is redriven at the retained entries, byte
	// for byte, its limit included.
	redriven := &vmcommon.VMOutput{}
	_, err = r.origin.Redrive(redriven, token, 1, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, legs[1].Data, again[0].Data)
	require.Equal(t, legs[1].GasLimit, again[0].GasLimit)
	_, err = e.r.w.store.Commit()
	require.NoError(t, err)
	// On the shard the redriven leg is a repeat that keeps exactly its limit;
	// its callback gives the leg its one outcome.
	result, err = r.owners[1].Function().ProcessBuiltinFunction(nil, nil, call(1, again[0]))
	require.NoError(t, err)
	require.Equal(t, again[0].GasLimit-destination, result.GasRemaining)
	_, _, outcome, err := r.origin.Outcome(sp238Callback(ActivationStateFunctionName, token, 1, result.GasRemaining))
	require.NoError(t, err)
	require.True(t, outcome.Applied)
}

// sp280Apply gives one emitted bootstrap-state leg to its shard's owner with
// the gas the leg carries, and returns the owner's answer.
func (c *sp238Chain) sp280Apply(shard uint32, leg vmcommon.OutputTransfer) (*vmcommon.VMOutput, error) {
	fields := strings.Split(string(leg.Data), "@")
	arguments := make([][]byte, len(fields)-1)
	for i, field := range fields[1:] {
		var err error
		if arguments[i], err = hex.DecodeString(field); err != nil {
			return nil, err
		}
	}
	return c.owners[shard].Function().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: leg.GasLimit, CallType: vmData.AsynchronousCall,
		Arguments: arguments}, RecipientAddr: registryDeltaSystemAddress(shard), Function: fields[0]})
}

func TestQualSP238D80BootstrapStateLegKeepsItsDestinationEntryAndAShortLegIsRedriven(t *testing.T) {
	destination := sp238BootstrapPrice.Destination
	c := sp238ChainNew(t)
	total := sp279Total(sp238BootstrapPrice, 3)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.ready()
	output := &vmcommon.VMOutput{}
	_, err = c.origin.Replicate(output, c.token, total)
	require.NoError(t, err)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
	for shard, leg := range legs {
		require.GreaterOrEqual(t, leg.GasLimit, destination, "shard %d: an origin-funded leg carries at least its limit", shard)
		s := c.shards[shard]
		if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
			// As the bootstrap chain test: this world's shards did not apply
			// the registry delta of the token; the member item is planted as
			// that delta leaves it.
			qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		}
	}

	// The origin's own leg, fully funded: the shard keeps exactly its limit.
	answer, err := c.sp280Apply(0, legs[0])
	require.NoError(t, err)
	require.Equal(t, legs[0].GasLimit-destination, answer.GasRemaining)

	// Another form: refused before anything is written.
	s := c.shards[1]
	for label, data := range sp280Forms(t, legs[1].Data, destination) {
		leg := legs[1]
		leg.Data = data
		root, journal := qualSP224State(t, s.store)
		refused, refusedErr := c.sp280Apply(1, leg)
		require.ErrorIs(t, refusedErr, ErrBootstrapState, label)
		require.Nil(t, refused, label)
		after, afterJournal := qualSP224State(t, s.store)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, afterJournal, label)
	}

	// A leg one unit short of its limit: applied and acknowledged at the
	// shard, never refused for its budget; it keeps all it brings.
	short := legs[1]
	short.GasLimit = destination - 1
	answer, err = c.sp280Apply(1, short)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, answer.ReturnCode)
	require.Zero(t, answer.GasRemaining)
	s.settle()
	require.NoError(t, c.present(1), "the shard's acknowledgement items are credited by canonical evidence")
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	// Its callback carries nothing and pays no outcome.
	root, journal := qualSP224State(t, c.meta.store)
	_, _, _, err = c.origin.Outcome(sp238Callback(BootstrapStateFunctionName, c.token, 1, answer.GasRemaining))
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	require.NoError(t, c.meta.store.RevertToSnapshot(journal))
	after, _ := qualSP224State(t, c.meta.store)
	require.Equal(t, root, after, "no outcome written")
	// The origin's remedy: the leg is redriven at the retained entries, byte
	// for byte, its limit included.
	redriven := &vmcommon.VMOutput{}
	_, err = c.origin.Redrive(redriven, c.token, 1, total)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, legs[1].Data, again[0].Data)
	require.Equal(t, legs[1].GasLimit, again[0].GasLimit)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	// On the shard the redriven leg is a repeat that keeps exactly its limit;
	// its callback gives the leg its one outcome.
	answer, err = c.sp280Apply(1, again[0])
	require.NoError(t, err)
	require.Equal(t, again[0].GasLimit-destination, answer.GasRemaining)
	_, _, outcome, err := c.origin.Outcome(sp238Callback(BootstrapStateFunctionName, c.token, 1, answer.GasRemaining))
	require.NoError(t, err)
	require.True(t, outcome.Applied)
}

// sp280ReadinessView reads the view SETUP_READY_ACK is written from on the
// execution shard whose store is store: the product's current-lifecycle
// reader over that store, as SetupShard.localState builds it (the setup
// owner's current host; the record bound 4,096 and the field bound half of
// it; a containment of the store), asked under an evaluated header of that
// shard through withBoundCurrentAndApply with the dependency commitment of
// references, as SetupShard.ready asks it.
func sp280ReadinessView(t *testing.T, store *qualNativeStore, shard uint32, token, cebHash []byte,
	references []LocalDependencyReference) (*lifecycleReadView, error) {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, store, shard, true)
	context, _ := qualT42Install(t, hook, shard, 1)
	codec, err := newRegistrationRecords(store, m, h, 4096)
	require.NoError(t, err)
	host, err := newSetupCurrentHost(codec, hook, coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(store, m, h, 4096, 4096/2, host)
	require.NoError(t, err)
	reader, err := newCurrentLifecycleReader(current, boundary, hook, coordinator)
	require.NoError(t, err)
	dependencies, err := LocalDependencyCommitment(h, references)
	require.NoError(t, err)
	var seen *lifecycleReadView
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return reader.withBoundCurrentAndApply(context, token, 1, cebHash, dependencies, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
			seen = &view
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}, nil)
	})
	if err != nil {
		return nil, err
	}
	require.NotNil(t, seen)
	return seen, nil
}

package processing

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// What the product's own operations leave for the setup half to start from
// (SP2-38, the setup half; after DEFECTS item 32). The world is Lane H's: a
// metachain node and three shard nodes built by the production factory
// functions, a token registered, activated and its activation replicated by
// the product's operations (qualSP238HActivationNew, activateAndReplicate).
// This test plants nothing and runs no setup operation. It asserts the state
// the setup half's readers find, where the tests of process/drwa start from
// state written by the test:
//
//   - the plane record on the metachain, in the form the seal's and the
//     open's reader requires;
//   - the token's open-effect accumulator on the metachain, and that a shard
//     has none before its readiness call;
//   - on every shard, the records the readiness call reads, and that the
//     shard's own dependency gate resolves the current CEB with them.
//
// The setup flow itself is the next test.
func TestQualSP238SWhatTheProductLeavesForTheSetupHalf(t *testing.T) {
	a := qualSP238HActivationNew(t)
	a.activateAndReplicate()
	reached, w, token, hash := a.reached, a.reached.lease, a.token, a.hash
	frame, epoch := drwaBuilders.Frame, drwaBuilders.U64(1)
	marshaller := w.node.pcf.coreData.InternalMarshalizer()
	value := func(store *state.AccountsDB, name string, suffix []byte) []byte {
		account, err := store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		raw, _, err := account.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+name), suffix...))
		require.NoError(t, err)
		return raw
	}
	meta := w.node.user

	// The plane record. The reader of the seal and the open (setupPlane)
	// takes the plane as NORMAL exactly when the record has 46 bytes
	// beginning "NORMAL" and eight zero bytes; the condition is restated
	// here, the reader is not exported. The worlds of process/drwa plant a
	// record of this form with 32 arbitrary last bytes.
	plane := value(meta, "DRWA@plane@state", nil)
	require.Len(t, plane, 46, "the factory-built metachain has the plane record")
	require.Equal(t, append([]byte("NORMAL"), make([]byte, 8)...), plane[:14])
	for shard, s := range reached.shards {
		require.Empty(t, value(s.store, "DRWA@plane@state", nil), "shard %d holds no plane record; no setup reader on a shard asks for one", shard)
	}

	// The metachain's open-effect accumulator of the token: there from the
	// product's registration, empty, and read as such by the open's source.
	empty := frame([]byte("DRWA/OPEN_EFFECTS/experimental1"), token, make([]byte, 8), make([]byte, 32))
	require.Equal(t, empty, value(meta, "DRWA@openEffects@", frame(token)))
	count, root, err := w.owners.DRWAOpenEffects().Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
	count, root, err = w.owners.DRWAOpenEffects().OpenEffects(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)

	// Every shard, after the product's replication.
	activation := value(meta, "DRWA@registration@activation@", token)
	fields := &batch.Batch{}
	require.NoError(t, marshaller.Unmarshal(fields, activation))
	require.Len(t, fields.Data, 4, "the Activation record has the four fields the setup readers decode")
	require.Equal(t, token, fields.Data[0])
	require.Equal(t, "Active", string(fields.Data[2]))
	var commitment []byte
	for shard, s := range reached.shards {
		// The five kinds of record, in the forms the shard worlds of
		// process/drwa plant: the membership item, the Activation replica,
		// the lifecycle record SETUP, the pointer and the body.
		require.Equal(t, []byte{1}, value(s.store, "DRWA@membership@", token), "shard %d", shard)
		require.Equal(t, activation, value(s.store, "DRWA@registration@activation@", token), "shard %d", shard)
		require.Equal(t, frame(token, epoch, []byte("SETUP")), value(s.store, "DRWA@lifecycle@", frame(token)), "shard %d", shard)
		require.Equal(t, frame(epoch, hash(a.genesis)), value(s.store, "DRWA@currentCEB@", frame(token)), "shard %d", shard)
		require.Equal(t, a.genesis, value(s.store, "DRWA@CEB@", frame(token, epoch)), "shard %d", shard)
		// Nothing of the setup half yet: the readiness call creates both.
		require.Empty(t, value(s.store, "DRWA@openEffects@", frame(token)), "shard %d: no accumulator before readiness", shard)
		require.Empty(t, value(s.store, "DRWA@setupInitialized@", frame(token)), "shard %d", shard)

		// The shard's own gate — the one the factory gave its seal and its
		// setup owner — resolves the current CEB with every dependency
		// material the replication stored. This is the read that is refused
		// on the metachain (DEFECTS 32).
		function, getErr := s.builtIns.Get(drwa.LifecycleSealFunctionName)
		require.NoError(t, getErr)
		seal := drwa.LifecycleSealOf(function)
		require.NotNil(t, seal)
		cebHash, dependencies, gateErr := seal.Dependencies().VerifyCurrentEpoch(token, 1)
		require.NoError(t, gateErr, "shard %d", shard)
		require.Equal(t, hash(a.genesis), cebHash, "shard %d", shard)
		require.Len(t, dependencies, len(cebHash), "shard %d", shard)
		if shard == 0 {
			commitment = dependencies
		}
		require.Equal(t, commitment, dependencies, "shard %d: the same dependency commitment on every shard", shard)

		// The setup owner on this state. The seal's gate: not ready, the
		// shard has not initialized. The readiness call's own first checks —
		// membership, the lifecycle record SETUP of this epoch — pass on the
		// product's records: a call with a binding that does not decode is
		// refused by the binding's decoder, which runs after them, and not
		// as the phase's own refusal.
		setup := s.pcf.drwaSetupShard
		require.ErrorIs(t, setup.VerifySetupReadiness(token, 1), drwa.ErrSetupShard, "shard %d", shard)
		produceErr := setup.Produce(token, 1, "SETUP_READY_ACK", []byte("not a binding"))
		require.Error(t, produceErr, "shard %d", shard)
		require.NotErrorIs(t, produceErr, drwa.ErrSetupShard, "shard %d: refused at the binding, after the local records", shard)
		other := bytes.Clone(token)
		other[0] ^= 1
		require.ErrorIs(t, setup.Produce(other, 1, "SETUP_READY_ACK", []byte("not a binding")), drwa.ErrSetupShard, "shard %d: a token the shard does not hold stops before the binding", shard)
		require.Empty(t, value(s.store, "DRWA@setupInitialized@", frame(token)), "shard %d: nothing written", shard)
	}
}

// The factory-built path continued into SETUP (SP2-38, the setup half). The
// world is Lane H's: a metachain node and three shard nodes built by the
// production factory functions, a token registered and activated on them by
// the product's own operations and its activation replicated to every shard
// (qualSP238HActivationNew, activateAndReplicate). From there, with nothing
// planted by this test:
//
//  1. DRWAOpenSetupPhase through the metachain's system VM opens the
//     readiness phase and releases one DRWASetupPhase call per shard;
//  2. each shard's installed hook executes its call in an evaluated shard
//     block: the shard initializes, commits to its initialized state and
//     acknowledges;
//  3. each shard's callback through the metachain's system VM gives its leg
//     its outcome on the production funding owner;
//  4. with the shards' blocks made final, DRWAAcknowledgePhase carries the
//     evidence of each shard's two items and the shard is credited;
//  5. the readiness phase's record on the metachain holds all three shards.
//
// What is the test's and not a network's: the calls are carried from the
// metachain's output to the shards' hooks and the callbacks composed by this
// test; finality is the constructed one of Lane H's world. The metachain
// holds the CEB's dependency materials because the product's replication
// drivers retain them (the correction of DEFECTS 32); before it the first
// step was refused. The seal and the open are not continued here.
func TestQualSP238SSetupReadinessOnTheFactoryBuiltWorld(t *testing.T) {
	qualSP238SFactoryReadiness(t)
}

// qualSP238SFactory is the factory-built world in the setup half: Lane H's
// activation world, and the end of the evaluation of the consuming header
// currently on the metachain's hook.
type qualSP238SFactory struct {
	t   *testing.T
	a   *qualSP238HActivation
	end func()
	// final is the constructed finality the metachain last consumed.
	final *qualSP238HFinal
	admin *qualSP238SAdminStub
}

// qualSP238SFactoryReadiness runs the steps above and returns the world with
// the readiness phase full: the activation world and the metachain's consuming
// header in evaluation.
func qualSP238SFactoryReadiness(t *testing.T) *qualSP238SFactory {
	t.Helper()
	a := qualSP238HActivationNew(t)
	a.activateAndReplicate()
	reached, w, token, hash := a.reached, a.reached.lease, a.token, a.hash
	frame, epoch := drwaBuilders.Frame, drwaBuilders.U64(1)
	marshaller := w.node.pcf.coreData.InternalMarshalizer()
	value := func(store *state.AccountsDB, key []byte) []byte {
		account, err := store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		raw, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, err)
		return raw
	}
	cebHash := hash(a.genesis)
	action := hash(frame([]byte("SETUP_LIFECYCLE"), token, epoch, cebHash))
	phaseKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergence@"),
		frame([]byte("SETUP_LIFECYCLE"), action, []byte("SETUP_READY_ACK"), frame(token, epoch, cebHash))...)
	phase := func() (status string, bitmap []byte, binding []byte) {
		raw := value(w.node.user, phaseKey)
		if len(raw) == 0 {
			return "", nil, nil
		}
		fields := &batch.Batch{}
		require.NoError(t, marshaller.Unmarshal(fields, raw))
		require.Len(t, fields.Data, 5)
		return string(fields.Data[1]), fields.Data[2], fields.Data[0]
	}
	status, _, _ := phase()
	require.Empty(t, status, "no readiness phase before the driver call")

	// SYNTHETIC in-process world only: the factory's actual readiness owner
	// observes the locally applied initialization, not the progress of a peer.
	// No authentic finality or operational qualification is inferred.
	checkLocalReadiness := func(applied uint32) {
		t.Helper()
		for shard := uint32(0); shard < 3; shard++ {
			s := reached.shards[shard]
			require.NotNil(t, s.pcf.drwaSetupShard)
			root, err := s.store.RootHash()
			require.NoError(t, err)
			journal := s.store.JournalLen()
			err = s.pcf.drwaSetupShard.VerifySetupReadiness(token, 1)
			if shard < applied {
				require.NoError(t, err, "initialized shard %d", shard)
			} else {
				require.ErrorIs(t, err, drwa.ErrSetupShard, "awaiting local setup on shard %d", shard)
			}
			after, err := s.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after, "readiness read leaves shard %d root unchanged", shard)
			require.Equal(t, journal, s.store.JournalLen(), "readiness read leaves shard %d journal unchanged", shard)
		}
	}
	checkLocalReadiness(0)

	// 1. The driver call.
	open := qualSP225ESDTCall("DRWAOpenSetupPhase", token, []byte("SETUP_READY_ACK"))
	open.CurrentTxHash, open.GasProvided = hash([]byte("open the readiness phase")), 1<<30
	opened := reached.run(open)
	require.Equal(t, vmcommon.Ok, opened.ReturnCode, opened.ReturnMessage)
	status, bitmap, binding := phase()
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{0}, bitmap)
	again := reached.run(open)
	require.Equal(t, vmcommon.UserError, again.ReturnCode, "the phase is opened once")
	checkLocalReadiness(0)

	// 2. The shards.
	ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), hash(binding)...)
	stateKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@setupReadinessState@"), hash(binding)...)
	accumulatorKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@openEffects@"), frame(token)...)
	for shard := uint32(0); shard < 3; shard++ {
		s := reached.shards[shard]
		calls := qualSP222Released(t, opened, uint8(shard))
		require.Len(t, calls, 1, "shard %d", shard)
		require.Equal(t, drwa.SetupPhaseFunctionName, calls[0].Function)
		// The retained destination work last (DEFECTS 80; format only): the
		// world's schedule gives SetupPhaseDestination 60,000.
		require.Equal(t, [][]byte{token, epoch, []byte("SETUP_READY_ACK"), binding, binary.BigEndian.AppendUint64(nil, 60000)}, calls[0].Arguments,
			"shard %d: the call carries the phase's binding and the retained destination work", shard)
		require.Empty(t, value(s.store, ackKey), "shard %d", shard)
		_, end, err := qualSP224Evaluate(t, s.hook, qualSP224Header(shard, 12, 470, 1235999))
		require.NoError(t, err)
		// The readiness call reads the token through the shared
		// current-lifecycle reader, which requires that this node's
		// coordinator computes the CEB's supply origin to the shard the CEB
		// declares (coordinator.ComputeId(supply origin) == supply origin
		// shard). The world's coordinators do, for the world's supply origin.
		// The negative, on each shard: SET for this one call, the coordinator
		// computes another shard for that address; the call is refused and
		// the shard writes nothing.
		coordinator := s.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
		world := coordinator.ComputeIdCalled
		coordinator.ComputeIdCalled = func(address []byte) uint32 {
			if bytes.Equal(address, a.ceb.SupplyOrigin) {
				return (a.ceb.SupplyOriginShard + 1) % 3
			}
			return world(address)
		}
		elsewhere := *calls[0]
		elsewhere.CurrentTxHash = []byte("setup readiness, the origin computed elsewhere")
		result, refusal := s.hook.ProcessBuiltInFunction(&elsewhere)
		require.True(t, refusal != nil || result.ReturnCode != vmcommon.Ok, "shard %d: refused when the supply origin is computed to another shard", shard)
		coordinator.ComputeIdCalled = world
		require.Empty(t, value(s.store, ackKey), "shard %d: nothing written by the refused call", shard)
		require.Empty(t, value(s.store, stateKey), "shard %d", shard)
		require.Empty(t, value(s.store, accumulatorKey), "shard %d", shard)
		reached.apply(shard, calls[0], "setup readiness")
		end()
		require.Equal(t, hash(frame(binding, drwaBuilders.U32(shard))), value(s.store, ackKey), "shard %d: the acknowledgement item", shard)
		require.NotEmpty(t, value(s.store, stateKey), "shard %d: the readiness state commitment", shard)
		require.Equal(t, frame([]byte("DRWA/OPEN_EFFECTS/experimental1"), token, make([]byte, 8), make([]byte, 32)), value(s.store, accumulatorKey),
			"shard %d: the accumulator exists from the shard's initialization", shard)
		checkLocalReadiness(shard + 1)
	}

	// 3. The callbacks, as the metachain receives them.
	callback := func(shard uint8, gas uint64) *vmcommon.ContractCallInput {
		caller := bytes.Clone(core.SystemAccountAddress)
		caller[len(caller)-1] = shard
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: gas,
			CallType:      vmData.AsynchronousCallBack,
			Arguments:     [][]byte{{byte(vmcommon.Ok)}, []byte(drwa.SetupPhaseFunctionName), token, epoch, []byte("SETUP_READY_ACK")},
			CurrentTxHash: hash([]byte("setup callback"))}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	}
	for shard := uint8(0); shard < 3; shard++ {
		first := reached.run(callback(shard, 60000))
		require.Equal(t, vmcommon.Ok, first.ReturnCode, "shard %d: %s", shard, first.ReturnMessage)
		require.Equal(t, uint64(9000), first.GasRemaining, "shard %d: the completion (51000 of the test's schedule) is paid from the callback's gas", shard)
	}
	_, bitmap, _ = phase()
	require.Equal(t, []byte{0}, bitmap, "an outcome is no acknowledgement")
	checkLocalReadiness(3)

	// 4. Finality of the shards' blocks, constructed, and the presentations,
	// in the new consuming block: the world's own evaluation is ended and
	// the consuming header evaluated on the metachain's hook.
	reached.endEvaluation()
	_, err := w.node.user.Commit()
	require.NoError(t, err)
	w.owners.EndBlock(true)
	final := qualSP238HFinalize(t, marshaller, reached.hash, reached.shards,
		qualSP238HChainStart{reached.final.consumer.GetNonce() + 1, reached.final.consumerHash})
	qualSP238HBeginFinal(t, w.owners, w.node.user, final)
	_, endEvaluation, err := qualSP224Evaluate(t, w.node.hook, final.consumer)
	require.NoError(t, err)
	present := func(shard uint32, state []byte) *vmcommon.VMOutput {
		arguments := [][]byte{[]byte(drwa.ConvergenceFamilySetup), []byte("SETUP_READY_ACK"), token, drwaBuilders.U32(shard),
			reached.hash(final.executed[shard]), final.evidence(int(shard), reached.shards[shard].store, ackKey)}
		if state != nil {
			arguments = append(arguments, state)
		}
		call := qualSP225ESDTCall(drwa.PhaseAcknowledgeFunctionName, arguments...)
		call.CurrentTxHash, call.GasProvided = hash([]byte("present setup readiness")), 1<<30
		return reached.run(call)
	}
	for shard := uint32(0); shard < 3; shard++ {
		own := final.evidence(int(shard), reached.shards[shard].store, stateKey)
		other := final.evidence(int((shard+1)%3), reached.shards[(shard+1)%3].store, stateKey)
		require.Equal(t, vmcommon.UserError, present(shard, nil).ReturnCode, "shard %d: the acknowledgement item alone", shard)
		require.Equal(t, vmcommon.UserError, present(shard, other).ReturnCode, "shard %d: another shard's state item", shard)
		credited := present(shard, own)
		require.Equal(t, vmcommon.Ok, credited.ReturnCode, "shard %d: %s", shard, credited.ReturnMessage)
		status, bitmap, _ = phase()
		require.Equal(t, "PENDING", status, "the phase completes only in the seal")
		require.Equal(t, byte(1)<<(shard+1)-1, bitmap[0], "shards 0..%d credited", shard)
	}
	// 5. Every shard is credited.
	_, bitmap, _ = phase()
	require.Equal(t, []byte{7}, bitmap)
	return &qualSP238SFactory{t: t, a: a, end: endEvaluation, final: final}
}

// qualSP238SAdminStub is a TEST answer to the seal's token-admin precondition
// (Part A L2480-2487). No product code provides one: it is built nowhere.
type qualSP238SAdminStub struct{ asked int }

func (s *qualSP238SAdminStub) IsInterfaceNil() bool { return s == nil }
func (s *qualSP238SAdminStub) VerifySetupAdminState([]byte, uint64, []byte) error {
	s.asked++
	return nil
}

// qualSP238SSetupCertificate is one Program Administration approval of a
// setup transition, in the form the setup operations verify (EXPERIMENTAL
// forms of the row): the use (26 the seal, 27 the open), the setup instance
// as action and owner, and the digest over domain, token, CEB epoch, CEB hash
// and the transition.
func qualSP238SSetupCertificate(a *qualSP238HActivation, use uint32, transition string, notBefore, until uint64) []byte {
	frame, u32, u64, hash := drwaBuilders.Frame, drwaBuilders.U32, drwaBuilders.U64, a.hash
	set, domain, epoch, cebHash := a.sets[1], a.reached.domain, u64(1), a.hash(a.genesis)
	meta := u32(0xFFFFFFFF)
	action := hash(frame([]byte("SETUP_LIFECYCLE"), a.token, epoch, cebHash))
	payload := hash(frame(domain, a.token, epoch, cebHash, []byte(transition)))
	kind := frame(u32(use), u32(1), []byte("approval"), u32(0), nil, meta, meta, action, action)
	body := frame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), domain, []byte("DRWA/SCOPED_AUTHORITY/experimental1"), u64(1),
		[]byte("Program Administration Authority"), set.Scope, frame(a.token), kind, payload, set.ID, set.Version, set.BodyHash, u64(0), nil,
		u64(notBefore), u64(until), nil)
	digest := hash(body)
	signers := []int{0, 2, 4}
	indices, signatures := make([][]byte, len(signers)), make([][]byte, len(signers))
	for i, member := range signers {
		indices[i], signatures[i] = u64(uint64(member)), stded.Sign(set.Keys[member], digest)
	}
	return frame(frame(set.ID, set.BodyHash, set.Version, u64(notBefore), u64(until), frame(indices...), frame(signatures...)))
}

// The seal on the factory-built world, after the readiness phase is full.
//
// On the nodes as the product builds them the seal is REFUSED: the valid
// call, signed by the issuer and carrying a valid Program Administration
// certificate, travels the lease route and ends as the operation's ordinary
// refusal — no fatal class, the lifecycle record unchanged — because no
// product code installs the token-admin precondition.
//
// Then, behind a named TEST stub of that precondition (qualSP238SAdminStub,
// through the operations' own setter), the same call seals.
//
// The lease route runs through processor version 2 constructed by the test
// world; what the product's own processor construction selects at the
// enforcement epoch is not shown here. The same holds for the open below.
func TestQualSP238SSealOnTheFactoryBuiltWorld(t *testing.T) {
	qualSP238SFactorySealed(t)
}

// qualSP238SFactorySealed runs the steps above and returns the world with
// the metachain's lifecycle record SETUP_SEALED behind the admin stub.
func qualSP238SFactorySealed(t *testing.T) *qualSP238SFactory {
	t.Helper()
	f := qualSP238SFactoryReadiness(t)
	a := f.a
	w, token := a.reached.lease, a.token
	frame, epoch := drwaBuilders.Frame, drwaBuilders.U64(1)
	lifecycle := func() []byte {
		account, err := w.node.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		raw, _, err := account.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), frame(token)...))
		require.NoError(t, err)
		return raw
	}
	seal := func() (int, error, []string) { return f.lease(vm.DRWASetupSealFunction, 26, "SETUP_SEALED") }
	fatal := f.fatal

	// The world's metachain coordinator computes the CEB's supply origin to
	// the shard the CEB declares, as the shared current-lifecycle reader
	// requires of the node the seal runs on.
	require.Equal(t, a.ceb.SupplyOriginShard, w.node.pcf.bootstrapComponents.ShardCoordinator().ComputeId(a.ceb.SupplyOrigin))
	// The world's smart-contract processor is version 2, constructed by the
	// world itself (no product code chooses the version here).
	require.Equal(t, "*processorV2.scProcessor", fmt.Sprintf("%T", w.contracts))

	// The product node: refused.
	last, err, outcome := seal()
	require.NoError(t, err)
	require.Equal(t, 0, last, "the transaction is processed")
	require.NoError(t, fatal())
	t.Logf("the seal on the product node: %q", outcome)
	require.Len(t, outcome, 1)
	require.True(t, strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome[0])
	require.Equal(t, frame(token, epoch, []byte("SETUP")), lifecycle())

	// STUB: the token-admin precondition answered by the test.
	admin := &qualSP238SAdminStub{}
	require.NoError(t, w.node.pcf.drwaSetupOperations.SetAdminStateVerifier(admin))
	last, err, outcome = seal()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.NoError(t, fatal())
	t.Logf("the seal behind the stub: %q", outcome)
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	require.NotZero(t, admin.asked, "the precondition was asked")
	require.Equal(t, frame(token, epoch, []byte("SETUP_SEALED")), lifecycle())
	f.admin = admin
	return f
}

// lease sends a setup transition of the issuer through the lease route: the
// signed original with its receipt in the pool, processed by the metachain's
// preprocessor.
func (f *qualSP238SFactory) lease(function string, use uint32, transition string) (int, error, []string) {
	a, t := f.a, f.t
	w := a.reached.lease
	call := function + "@" + hex.EncodeToString(a.token) + "@" + hex.EncodeToString(qualSP238SSetupCertificate(a, use, transition, 1234540, 1234620))
	tx, txHash, receipt := w.original(a.key, a.issuer, a.nonce, call)
	a.nonce++
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(a.shard, core.MetachainShardId), receipt)
	last, err := w.process(&block.MiniBlock{SenderShardID: a.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	return last, err, w.outcome()
}

func (f *qualSP238SFactory) fatal() error {
	return f.a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError()
}

func (f *qualSP238SFactory) value(store *state.AccountsDB, name string, suffix []byte) []byte {
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(f.t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+name), suffix...))
	require.NoError(f.t, err)
	return raw
}

// phase reads a setup phase's record on the metachain.
func (f *qualSP238SFactory) phase(name string) (status string, bitmap []byte, binding []byte) {
	a := f.a
	frame, epoch, cebHash := drwaBuilders.Frame, drwaBuilders.U64(1), a.hash(a.genesis)
	action := a.hash(frame([]byte("SETUP_LIFECYCLE"), a.token, epoch, cebHash))
	raw := f.value(a.reached.lease.node.user, "DRWA@convergence@", frame([]byte("SETUP_LIFECYCLE"), action, []byte(name), frame(a.token, epoch, cebHash)))
	if len(raw) == 0 {
		return "", nil, nil
	}
	fields := &batch.Batch{}
	require.NoError(f.t, a.reached.lease.node.pcf.coreData.InternalMarshalizer().Unmarshal(fields, raw))
	require.Len(f.t, fields.Data, 5)
	return string(fields.Data[1]), fields.Data[2], fields.Data[0]
}

// drive runs a driver call through the metachain's system VM.
func (f *qualSP238SFactory) drive(label, function string, arguments ...[]byte) *vmcommon.VMOutput {
	call := qualSP225ESDTCall(function, arguments...)
	call.CurrentTxHash, call.GasProvided = f.a.hash([]byte(label)), 1<<30
	return f.a.reached.run(call)
}

// callback is a shard's callback of a carrier call of the setup half, as the
// metachain receives it.
func (f *qualSP238SFactory) callback(shard uint8, carrier, phase string) *vmcommon.VMOutput {
	caller := bytes.Clone(core.SystemAccountAddress)
	caller[len(caller)-1] = shard
	return f.a.reached.run(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: 60000,
		CallType:      vmData.AsynchronousCallBack,
		Arguments:     [][]byte{{byte(vmcommon.Ok)}, []byte(carrier), f.a.token, drwaBuilders.U64(1), []byte(phase)},
		CurrentTxHash: f.a.hash([]byte("callback " + phase))}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"})
}

// finalize makes the shards' committed states final (CONSTRUCTED: Lane H's
// qualSP238HFinalize) and opens the new consuming block on the metachain:
// the block in execution and the header in evaluation.
func (f *qualSP238SFactory) finalize() {
	a, t := f.a, f.t
	w := a.reached.lease
	f.end()
	_, err := w.node.user.Commit()
	require.NoError(t, err)
	w.owners.EndBlock(true)
	prior := f.final
	if prior == nil {
		prior = a.reached.final
	}
	f.final = qualSP238HFinalize(t, w.node.pcf.coreData.InternalMarshalizer(), a.reached.hash, a.reached.shards,
		qualSP238HChainStart{prior.consumer.GetNonce() + 1, prior.consumerHash})
	qualSP238HBeginFinal(t, w.owners, w.node.user, f.final)
	_, f.end, err = qualSP224Evaluate(t, w.node.hook, f.final.consumer)
	require.NoError(t, err)
}

// present presents a shard's acknowledgement of a setup phase with the
// evidence of its acknowledgement item and, where the phase has one, of its
// second item, followed by whatever else the phase's check is shown (the
// seal: the two records the shard's item commits).
func (f *qualSP238SFactory) present(phase string, shard uint32, ackKey, stateKey []byte, shown ...[]byte) *vmcommon.VMOutput {
	a := f.a
	store := a.reached.shards[shard].store
	arguments := [][]byte{[]byte(drwa.ConvergenceFamilySetup), []byte(phase), a.token, drwaBuilders.U32(shard),
		a.reached.hash(f.final.executed[shard]), f.final.evidence(int(shard), store, ackKey)}
	if stateKey != nil {
		arguments = append(arguments, f.final.evidence(int(shard), store, stateKey))
	}
	arguments = append(arguments, shown...)
	return f.drive("present "+phase, drwa.PhaseAcknowledgeFunctionName, arguments...)
}

// qualSP238SEmergencyStub is a TEST answer to the open's condition on the
// token-scope Emergency Restriction head (Part A L2501-2502). No product code
// provides one: the emergency heads are tracker row SP2-54.
type qualSP238SEmergencyStub struct{ asked int }

func (s *qualSP238SEmergencyStub) IsInterfaceNil() bool { return s == nil }
func (s *qualSP238SEmergencyStub) VerifyTokenRestrictionInactive([]byte) error {
	s.asked++
	return nil
}

// qualSP238SFencesStub is a TEST answer to the open's condition "no
// prohibited owner/fence" (Part B L960; DEFECTS 55). No product code provides
// one: the records it would read have no writer, and the factory installs no
// source.
type qualSP238SFencesStub struct{ asked int }

func (s *qualSP238SFencesStub) IsInterfaceNil() bool { return s == nil }
func (s *qualSP238SFencesStub) VerifyNoProhibitedOwnerOrFence([]byte, uint64, []byte) error {
	s.asked++
	return nil
}

// From the seal to OPEN on the factory-built world.
//
//  1. The seal's replication: DRWARedriveLifecycleSeal through the system VM
//     releases each shard's DRWALifecycleSeal call; the shard's installed
//     hook applies it in an evaluated block (its gate asks the shard's setup
//     readiness, which the readiness phase established): the shard's record
//     is SETUP_SEALED, and in the same journal the shard commits to the
//     SupplyState and PositionTrackingState it holds (its seal state item).
//     Callbacks; finality (constructed); the seal's phase credited by
//     DRWAAcknowledgePhase only from the evidence of the shard's two items
//     and the records the second commits: the presentation without them is
//     refused.
//  2. Quiescence. On the shard as the product builds it the quiescence call
//     is REFUSED: no product code gives a shard its open-effect source.
//     STUB: the accumulator owner over the shard's own store, installed by
//     the test through the setup owner's setter; then each shard commits to
//     its empty accumulator and acknowledges; callbacks, finality, credited.
//  3. The open. On the node as the product builds it REFUSED: no source of
//     the token's emergency head. STUB: qualSP238SEmergencyStub; then the
//     issuer's call opens: the metachain's record is OPEN. The condition on
//     the SupplyState at the supply origin is answered by the product: the
//     installed source reads the seal's phase as step 1 credited it. (The
//     token-admin state at the open is answered by the seal's stub; the
//     token is burn-and-retire: no tracking state.)
//  4. OPEN replicated: each shard's record is OPEN.
//  5. After OPEN on every shard: an ordinary token's operations equal the
//     node without DRWA; the regulated token's holder operations are denied
//     as before OPEN (present behaviour, named).
func TestQualSP238SFromTheSealToOpenOnTheFactoryBuiltWorld(t *testing.T) {
	f := qualSP238SFactorySealed(t)
	a := f.a
	reached, w, token, hash := a.reached, a.reached.lease, a.token, a.hash
	frame, epoch, u32 := drwaBuilders.Frame, drwaBuilders.U64(1), drwaBuilders.U32
	lifecycle := func(store *state.AccountsDB) []byte { return f.value(store, "DRWA@lifecycle@", frame(token)) }
	record := func(phase string) []byte { return frame(token, epoch, []byte(phase)) }
	round := uint64(480)
	evaluate := func(shard uint32) func() {
		round++
		_, end, err := qualSP224Evaluate(t, reached.shards[shard].hook, qualSP224Header(shard, 12, round, 1236999+round))
		require.NoError(t, err)
		return end
	}
	replicate := func(label, phase string) {
		for shard := uint32(0); shard < 3; shard++ {
			s := reached.shards[shard]
			sent := f.drive(label, drwa.LifecycleSealRedriveFunctionName, token, u32(shard))
			require.Equal(t, vmcommon.Ok, sent.ReturnCode, "shard %d: %s", shard, sent.ReturnMessage)
			calls := qualSP222Released(t, sent, uint8(shard))
			require.Len(t, calls, 1, "shard %d", shard)
			require.Equal(t, drwa.LifecycleSealFunctionName, calls[0].Function)
			end := evaluate(shard)
			reached.apply(shard, calls[0], label)
			end()
			require.Equal(t, record(phase), lifecycle(s.store), "shard %d", shard)
			back := f.callback(uint8(shard), drwa.LifecycleSealFunctionName, phase)
			require.Equal(t, vmcommon.Ok, back.ReturnCode, "shard %d: %s", shard, back.ReturnMessage)
		}
	}
	hashOrNone := func(record []byte) []byte {
		if len(record) == 0 {
			return nil
		}
		return hash(record)
	}
	sealOrigin := uint32(3)
	for shard := uint32(0); shard < 3; shard++ {
		if len(f.value(reached.shards[shard].store, "DRWA@supply@", frame(token))) != 0 {
			require.Equal(t, uint32(3), sealOrigin, "one supply origin")
			sealOrigin = shard
		}
	}
	require.Less(t, sealOrigin, uint32(3), "the product's readiness initialized the SupplyState on one shard")

	credit := func(phase string, stateName string) {
		_, _, binding := f.phase(phase)
		ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), hash(binding)...)
		var stateKey []byte
		if stateName != "" {
			stateKey = append([]byte(core.ProtectedKeyPrefix+stateName), hash(binding)...)
		}
		f.finalize()
		for shard := uint32(0); shard < 3; shard++ {
			var shown [][]byte
			if phase == "SETUP_SEALED" {
				// The seal: the shard's seal state item (one per token) and
				// the two records it commits, read from the shard's store.
				store := reached.shards[shard].store
				stateKey = append([]byte(core.ProtectedKeyPrefix+"DRWA@setupSealState@"), frame(token)...)
				supply, positions := f.value(store, "DRWA@supply@", frame(token)), f.value(store, "DRWA@positions@", frame(token))
				require.Equal(t, shard == sealOrigin, len(supply) != 0, "shard %d: the SupplyState is on the supply-origin shard only", shard)
				require.Empty(t, positions, "shard %d: burn-and-retire has no tracking state", shard)
				require.Equal(t, hash(frame(binding, u32(shard), hashOrNone(supply), hashOrNone(positions))),
					f.value(store, "DRWA@setupSealState@", frame(token)), "shard %d: the item the shard wrote when it sealed", shard)
				shown = [][]byte{supply, positions}
				// The presentation as it was before the seal had a check:
				// the acknowledgement item alone. Refused, nobody credited.
				_, before, _ := f.phase(phase)
				alone := f.present(phase, shard, ackKey, nil)
				require.NotEqual(t, vmcommon.Ok, alone.ReturnCode, "shard %d: the seal's acknowledgement item alone", shard)
				_, after, _ := f.phase(phase)
				require.Equal(t, before, after, "shard %d", shard)
			}
			credited := f.present(phase, shard, ackKey, stateKey, shown...)
			require.Equal(t, vmcommon.Ok, credited.ReturnCode, "%s, shard %d: %s", phase, shard, credited.ReturnMessage)
			_, bitmap, _ := f.phase(phase)
			require.Equal(t, byte(1)<<(shard+1)-1, bitmap[0], "%s: shards 0..%d credited", phase, shard)
		}
	}

	// 1. The seal's replication and its phase.
	status, bitmap, _ := f.phase("SETUP_SEALED")
	require.Equal(t, "PENDING", status, "the seal opened its phase")
	require.Equal(t, []byte{0}, bitmap)
	replicate("replicate the seal", "SETUP_SEALED")
	credit("SETUP_SEALED", "")

	// 2. Quiescence.
	opened := f.drive("open quiescence", drwa.SetupPhaseOpenFunctionName, token, []byte("DRWAQuiescenceAck"))
	require.Equal(t, vmcommon.Ok, opened.ReturnCode, opened.ReturnMessage)
	_, _, quiescence := f.phase("DRWAQuiescenceAck")
	require.NotEmpty(t, quiescence)
	for shard := uint32(0); shard < 3; shard++ {
		s := reached.shards[shard]
		calls := qualSP222Released(t, opened, uint8(shard))
		require.Len(t, calls, 1, "shard %d", shard)
		// The shard as built: refused, nothing written.
		end := evaluate(shard)
		asBuilt := *calls[0]
		asBuilt.CurrentTxHash = []byte("quiescence on the shard as built")
		result, refusal := s.hook.ProcessBuiltInFunction(&asBuilt)
		require.True(t, refusal != nil || result.ReturnCode != vmcommon.Ok, "shard %d: no quiescence source on a product shard", shard)
		require.Empty(t, f.value(s.store, "DRWA@setupQuiescenceState@", hash(quiescence)), "shard %d", shard)
		// STUB: the shard's own accumulator owner as its quiescence source.
		effects, err := drwa.NewOpenEffects(drwa.ArgsOpenEffects{Accounts: s.store, Marshaller: s.pcf.coreData.InternalMarshalizer(),
			Hasher: s.pcf.coreData.Hasher(), RecordBytes: int(s.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes)})
		require.NoError(t, err)
		require.NoError(t, s.pcf.drwaSetupShard.SetQuiescenceSource(effects))
		reached.apply(shard, calls[0], "quiescence")
		end()
		require.NotEmpty(t, f.value(s.store, "DRWA@setupQuiescenceState@", hash(quiescence)), "shard %d", shard)
		back := f.callback(uint8(shard), drwa.SetupPhaseFunctionName, "DRWAQuiescenceAck")
		require.Equal(t, vmcommon.Ok, back.ReturnCode, "shard %d: %s", shard, back.ReturnMessage)
	}
	credit("DRWAQuiescenceAck", "DRWA@setupQuiescenceState@")

	// 3. The open.
	last, err, outcome := f.lease(vm.DRWASetupOpenFunction, 27, "OPEN")
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.NoError(t, f.fatal())
	require.Len(t, outcome, 1)
	require.True(t, strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome[0])
	require.Equal(t, record("SETUP_SEALED"), lifecycle(w.node.user))
	emergency := &qualSP238SEmergencyStub{}
	require.NoError(t, w.node.pcf.drwaSetupOperations.SetEmergencyHead(emergency))
	// With the emergency head alone the open is still refused: the factory
	// installs no source of "no prohibited owner/fence" (DEFECTS 55).
	last, err, outcome = f.lease(vm.DRWASetupOpenFunction, 27, "OPEN")
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.NoError(t, f.fatal())
	require.Len(t, outcome, 1)
	require.True(t, strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome[0])
	require.Equal(t, record("SETUP_SEALED"), lifecycle(w.node.user))
	fences := &qualSP238SFencesStub{}
	require.NoError(t, w.node.pcf.drwaSetupOperations.SetOpenFenceVerifier(fences), "the installer gave the operations no owner/fence source")
	// With the emergency head answered the open is admitted on the node as
	// built: the SupplyState at the supply origin (Part A L2497-2499) is
	// answered by the installed source, the setup origin, from the seal's
	// phase credited above over each shard's attested records - a second
	// source cannot be given. The token-admin state at the open is answered
	// by the stub the seal was given; the token is burn-and-retire, so no
	// tracking state is asked.
	require.ErrorIs(t, w.node.pcf.drwaSetupOperations.SetSupplyStateVerifier(w.node.pcf.drwaSetupOrigin), drwa.ErrSetupTransition,
		"the installer gave the operations their supply-state source")
	require.ErrorIs(t, w.node.pcf.drwaSetupOperations.SetPositionTrackingVerifier(w.node.pcf.drwaSetupOrigin), drwa.ErrSetupTransition,
		"and their tracking-state source")
	last, err, outcome = f.lease(vm.DRWASetupOpenFunction, 27, "OPEN")
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.NoError(t, f.fatal())
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	require.NotZero(t, emergency.asked)
	require.NotZero(t, fences.asked, "the owner/fence predicate was asked")
	require.Equal(t, record("OPEN"), lifecycle(w.node.user))

	// 4. OPEN on every shard.
	replicate("replicate OPEN", "OPEN")

	// 5. After OPEN, on every shard, in an evaluated block of the enforced
	// epoch: what a holder's token operation does as the product builds it.
	for shard := uint32(0); shard < 3; shard++ {
		s := reached.shards[shard]
		end := evaluate(shard)
		// (a) An ordinary token (INV-0): the same calls, in the same order,
		// on a node built without the DRWA deployment over the same account
		// state of the two holders give the same complete output and error,
		// and the effect happened. The roots are not compared: this shard's
		// system account holds the DRWA records of the path, the other
		// node's does not.
		native := qualSP225ShardNode(t, false, nil)
		for _, route := range []string{"transfer", "multi_transfer", "local_mint", "local_burn"} {
			expected, nativeErr := native.hook.ProcessBuiltInFunction(native.routes(qualSP225Ordinary)[route])
			actual, enabledErr := s.hook.ProcessBuiltInFunction(s.routes(qualSP225Ordinary)[route])
			require.Equal(t, nativeErr, enabledErr, "shard %d, %s", shard, route)
			require.NoError(t, enabledErr, "shard %d, %s", shard, route)
			require.Equal(t, expected, actual, "shard %d, %s", shard, route)
		}
		require.EqualValues(t, 80, s.balance(t, s.sender, qualSP225Ordinary), "shard %d: two transfers of 10, a mint and a burn of 10", shard)
		require.EqualValues(t, 20, s.balance(t, s.another, qualSP225Ordinary), "shard %d", shard)
		require.Equal(t, native.balance(t, native.sender, qualSP225Ordinary), s.balance(t, s.sender, qualSP225Ordinary), "shard %d", shard)
		require.Equal(t, native.balance(t, native.another, qualSP225Ordinary), s.balance(t, s.another, qualSP225Ordinary), "shard %d", shard)

		// (b) The regulated token of the path, OPEN on this shard. PRESENT
		// BEHAVIOUR, not a requirement: every holder operation on a regulated
		// token is denied before any effect (drwa.ErrRegulatedTokenOperation,
		// not the fatal class) — after OPEN exactly as before it; no product
		// code admits a regulated transfer yet (the transfer gate and the
		// position and supply actions are later tracker rows). The day one
		// is admitted this assertion moves.
		// SET: a holder's balance of the token, written by the test — the
		// path mints none.
		account, err := s.store.LoadAccount(s.sender)
		require.NoError(t, err)
		balance, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(100)})
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(qualSP225TokenKey(string(token)), balance))
		require.NoError(t, s.store.SaveAccount(account))
		_, err = s.store.Commit()
		require.NoError(t, err)
		for _, route := range []string{"transfer", "multi_transfer", "local_mint", "local_burn"} {
			output, denied := s.hook.ProcessBuiltInFunction(s.routes(string(token))[route])
			require.ErrorIs(t, denied, drwa.ErrRegulatedTokenOperation, "shard %d, %s", shard, route)
			require.NotErrorIs(t, denied, vm.ErrDRWAExecution, "shard %d, %s", shard, route)
			require.Nil(t, output, "shard %d, %s", shard, route)
			require.Zero(t, s.store.JournalLen(), "shard %d, %s", shard, route)
		}
		require.EqualValues(t, 100, s.balance(t, s.sender, string(token)), "shard %d", shard)
		require.Zero(t, s.balance(t, s.another, string(token)), "shard %d", shard)
		require.Equal(t, record("OPEN"), lifecycle(s.store), "shard %d", shard)
		end()
	}
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238HStage is the driven chain of this lane (the world of
// TestQualSP238ChainByDriverOperationsThroughTheProcessor) run up to one of
// its eight operations; before that operation the chain-global budget record
// is replaced by the caller's, and the operation's result is returned.
type sp238HStage struct {
	j          *sp238Joined
	activation *ActivationStateOrigin
	funding    *CarrierFunding
}

var sp238HStages = []string{"DRWAReplicateBootstrapState", "DRWARedriveBootstrapState", "the bootstrap state's callback", "DRWAAcknowledgePhase",
	"the activation", "DRWAReplicateActivationState", "DRWARedriveActivationState", "the activation state's callback"}

func sp238HStageNew(t *testing.T) *sp238HStage {
	t.Helper()
	return sp238HStageWith(t, &sp238ActivationPrices{})
}

// sp238HStageWith is the stage whose activation-state class has the given
// prices.
func sp238HStageWith(t *testing.T, prices CarrierPriceSource) *sp238HStage {
	t.Helper()
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	drivers, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
	for _, name := range PhaseDriverFunctionNames() {
		extensions.drivers[name] = drivers.Drive
	}
	extensions.outcomes[BootstrapStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := c.origin.Outcome(input)
		return result.Completion, outcomeErr
	}
	s := &sp238HStage{j: j}
	s.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: c.origin.args.Phase.codec.marshaller,
		Hasher: c.meta.hasher, Block: c.meta.block, Prices: prices, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	s.activation, err = NewActivationStateOrigin(j.phaseOver(t), s.funding)
	require.NoError(t, err)
	require.NoError(t, drivers.SetActivation(s.activation))
	// The retention of both producers, with the limits of the world's other
	// drivers' owners.
	require.NoError(t, c.origin.SetDependencyLimits(sp223Ample()))
	require.NoError(t, s.activation.SetDependencyLimits(sp223Ample()))
	extensions.outcomes[ActivationStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := s.activation.Outcome(input)
		return result.Completion, outcomeErr
	}
	w.candidate.extensions = extensions
	w.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	return s
}

func (s *sp238HStage) callback(t *testing.T, function string, effect []byte, shard uint32, gas uint64) (vmcommon.ReturnCode, error) {
	w := s.j.e.r.w
	data, err := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(),
		[]byte("@00@"+hexEncode([]byte(function))+"@"+hexEncode(s.j.e.token)),
		&vmcommon.AsyncArguments{CallID: append(bytes.Clone(effect), uint8(shard)), CallerCallID: effect}, w.parser.ParseArguments)
	require.NoError(t, err)
	return w.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: big.NewInt(0),
		SndAddr: registryDeltaSystemAddress(shard), RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack,
		GasPrice: w.tx.GasPrice, GasLimit: gas, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"), Data: data})
}

// run executes the chain up to stage and returns that operation's result;
// seed runs directly before the operation.
func (s *sp238HStage) run(t *testing.T, stage int, seed func()) (vmcommon.ReturnCode, error) {
	t.Helper()
	j := s.j
	c := j.chain
	token := j.e.token
	ok := func(code vmcommon.ReturnCode, err error) {
		t.Helper()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	drive := func(function string, arguments ...[]byte) (vmcommon.ReturnCode, error) {
		code, _, err := j.drive(t, 10_000_000, function, arguments...)
		return code, err
	}
	bootstrapEffect := sp238BootstrapEffect(c.binding)
	bootstrapGas := sp238BootstrapPrice.Success + sp238BootstrapPrice.Completion
	if stage == 0 {
		seed()
		return drive(BootstrapStateReplicateFunctionName, token)
	}
	ok(drive(BootstrapStateReplicateFunctionName, token))
	if stage == 1 {
		seed()
		return drive(BootstrapStateRedriveFunctionName, token, sp238Index(1))
	}
	own, err := c.origin.admit(&vmcommon.VMOutput{}, token, true)
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		// DEFECTS item 80: the leg's last argument is its retained Destination
		// entry, as the origin's emit appends it.
		data := append(bytes.Clone(own.data), []byte("@"+hexEncode(sp280Limit(sp238BootstrapPrice.Destination)))...)
		require.NoError(t, c.deliver(shard, vmcommon.OutputTransfer{Data: data, GasLimit: sp238BootstrapPrice.Destination}), "shard %d", shard)
		c.shards[shard].settle()
	}
	ok(s.callback(t, BootstrapStateFunctionName, bootstrapEffect, 1, bootstrapGas))
	ok(s.callback(t, BootstrapStateFunctionName, bootstrapEffect, 2, bootstrapGas))
	if stage == 2 {
		seed()
		return s.callback(t, BootstrapStateFunctionName, bootstrapEffect, 0, bootstrapGas)
	}
	ok(s.callback(t, BootstrapStateFunctionName, bootstrapEffect, 0, bootstrapGas))
	ok(drive(PhaseAcknowledgeFunctionName, j.presentation(t, 1)...))
	ok(drive(PhaseAcknowledgeFunctionName, j.presentation(t, 2)...))
	if stage == 3 {
		arguments := j.presentation(t, 0)
		seed()
		return drive(PhaseAcknowledgeFunctionName, arguments...)
	}
	ok(drive(PhaseAcknowledgeFunctionName, j.presentation(t, 0)...))
	if stage == 4 {
		seed()
		return j.e.r.run()
	}
	ok(j.e.r.run())
	materials := j.e.ceb.materials[len(j.e.ceb.body.authorities):]
	if stage == 5 {
		seed()
		return drive(ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...)
	}
	ok(drive(ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...))
	if stage == 6 {
		seed()
		return drive(ActivationStateRedriveFunctionName, append([][]byte{token, sp238Index(1)}, materials...)...)
	}
	activationEffect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), token, j.e.ceb.hash))
	seed()
	return s.callback(t, ActivationStateFunctionName, activationEffect, 0, sp232Price().Success+sp232Price().Completion)
}

// DEFECTS items 36 and 37 for this lane's operations, measured through
// their routes: each of the eight operations of the driven chain - the two
// replications, their redrives, their callbacks, the phase acknowledgement
// and the issuer's activation - run through the real processor with the
// chain-global budget record standing just below, at and above each of the
// three limits of each limit set the world's owners carry (the drivers'
// owners: ample; the registration's ingress: 1000 records, 1<<20 bytes, 100
// new records per epoch). Whatever the budget's state: no processor error,
// never the fatal class, the result Ok or a user error, and after a user
// error the budget record is exactly the one planted - the operation
// retained nothing. Every operation that retains a new record is refused at
// some budget state of the sweep and admitted at another; the others are
// admitted at every state.
//
// The world's owners do not all carry the same limits (the drivers' owners
// ample, the registration's ingress small), and all charge the one budget
// record: so for the activation every state near the ample limits is above
// the ingress's own and is a denial for that reason. A property of this
// world, not of a node, where one accessor gives every owner the same.
func TestQualSP238NoBudgetStateOfAnOperationEndsInTheFatalClass(t *testing.T) {
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	type state struct {
		label             string
		count, size, rate uint64
	}
	var states []state
	for _, limits := range []RegistrationResourceLimits{sp223Ample(), {Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}} {
		for _, left := range []uint64{0, 1, 2, 3, 4, 5, 6, 8} {
			states = append(states, state{fmt.Sprintf("%d records left of %d", left, limits.Records), limits.Records - left, 4096, 0})
			states = append(states, state{fmt.Sprintf("%d new records left of %d this epoch", left, limits.NewRecordsPerEpoch), 50, 4096, limits.NewRecordsPerEpoch - left})
		}
		for _, left := range []uint64{0, 64, 128, 256, 512, 1024, 2048, 4096} {
			states = append(states, state{fmt.Sprintf("%d bytes left of %d", left, limits.RetainedBytes), 50, limits.RetainedBytes - left, 0})
		}
	}
	// One state above every limit of the smaller set.
	states = append(states, state{"above the registration's limits", 1001, 1<<20 + 1, 101})
	for stage, name := range sp238HStages {
		refused, admitted := 0, 0
		for _, at := range states {
			label := name + ", " + at.label
			// DEFECTS item 79: one subtest per budget state, its world built
			// from the subtest's t, so that each world is released when its
			// subtest ends; the assertions and the end counts are the same.
			t.Run(label, func(t *testing.T) {
				s := sp238HStageNew(t)
				w := s.j.e.r.w
				planted := make([]byte, 32)
				binary.BigEndian.PutUint64(planted, at.count)
				binary.BigEndian.PutUint64(planted[8:], at.size)
				binary.BigEndian.PutUint64(planted[16:], uint64(w.header.GetEpoch()))
				binary.BigEndian.PutUint64(planted[24:], at.rate)
				sent := 0
				code, err := s.run(t, stage, func() {
					sp238Put(t, w.store, budgetKey, planted)
					sent = len(w.results())
				})
				require.NoError(t, err, label)
				require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
				require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
				if code == vmcommon.Ok {
					admitted++
					return
				}
				refused++
				require.Equal(t, planted, s.j.e.value(budgetKey), "%s: a refused operation retained nothing", label)
				for _, result := range w.results()[sent:] {
					require.False(t, bytes.Contains(result.GetData(), []byte("DRWA")), "%s: and sent nothing", label)
				}
			})
		}
		t.Logf("SP2-38_BUDGET_SWEEP %s: %d budget states, %d admitted, %d refused", name, len(states), admitted, refused)
		require.NotZero(t, admitted, name)
		// The operations that retain a new record are refused where the
		// budget has no room; the others - a redrive, a callback and the
		// acknowledgement rewrite an existing record at its size - retain
		// nothing new and no budget state refuses them.
		retains := stage == 0 || stage == 4 || stage == 5
		require.Equal(t, retains, refused != 0, "%s: %d refused", name, refused)
	}
}

// sp238HLegless prices the activation-state class with source work only: a
// leg of it would carry no gas.
type sp238HLegless struct{}

func (sp238HLegless) IsInterfaceNil() bool { return false }
func (sp238HLegless) CarrierPrice(class string) (CarrierPrice, error) {
	if class != ActivationStateCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return CarrierPrice{Source: 100}, nil
}

// The one refusal of a replication that comes AFTER its writes, through the
// route: a class priced with no gas for a leg ("a call without gas is applied
// and never answered"). It is a schedule entry, not transaction content. The
// read-only decisions admit it (the record and the gas of the fan-out are in
// order), the retention and the funding owner write, and the producer then
// refuses - a user error of the driver's transaction, and the native
// processor reverts what the call wrote: no retained material, the budget
// record as before, no funding record, nothing sent.
func TestQualSP238AReplicationRefusedAfterItsWritesIsRevertedByTheProcessor(t *testing.T) {
	s := sp238HStageWith(t, sp238HLegless{})
	j := s.j
	w := j.e.r.w
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	var before []byte
	sent := 0
	code, err := s.run(t, 5, func() {
		before = bytes.Clone(j.e.value(budgetKey))
		sent = len(w.results())
	})
	require.NoError(t, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, before, j.e.value(budgetKey), "the budget record is as before the call")
	for _, reference := range j.e.ceb.references[len(j.e.ceb.body.authorities):] {
		key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...)
		require.Empty(t, j.e.value(key), "%s: no retained material", reference.Kind)
	}
	effect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), j.e.token, j.e.ceb.hash))
	funded, err := s.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.Nil(t, funded, "no funding record")
	for _, result := range w.results()[sent:] {
		require.False(t, bytes.Contains(result.GetData(), []byte("DRWA")))
	}
	// That the refusal did come after the writes: the producer, called
	// directly, refuses with its own error and leaves them in the journal.
	materials := j.e.ceb.materials[len(j.e.ceb.body.authorities):]
	journal := w.store.JournalLen()
	_, err = s.activation.Replicate(&vmcommon.VMOutput{}, j.e.token, materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)
	require.Greater(t, w.store.JournalLen(), journal, "the retention and the funding owner had written")
	require.NoError(t, w.store.RevertToSnapshot(journal))
}

package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238SweepShapes are data a sender is free to write after a function's
// name ("%s"); an empty format stands for the name in lower case.
func sp238SweepShapes() map[string]string {
	long := strings.Repeat("ab", 3000)
	return map[string]string{
		"no arguments":                    "%s",
		"a trailing separator":            "%s@",
		"two empty arguments":             "%s@@",
		"three empty arguments":           "%s@@@",
		"one byte":                        "%s@00",
		"two bytes":                       "%s@00@01",
		"three bytes":                     "%s@00@01@02",
		"four arguments":                  "%s@00@01@02@03",
		"six arguments":                   "%s@00@01@02@03@04@05",
		"twelve arguments":                "%s@00@01@02@03@04@05@06@07@08@09@0a@0b",
		"an odd number of digits":         "%s@0",
		"an argument that is not hex":     "%s@zz@00@01",
		"an upper-case argument":          "%s@AB@CD@EF",
		"a long first argument":           "%s@" + long,
		"three long arguments":            "%s@" + long + "@" + long + "@" + long,
		"a second function in the data":   "%s@00@" + "445257414163746976617465",
		"a space after the function":      "%s @00@01@02",
		"the function name in lower case": "",
	}
}

// sp238Denied is owner decision 77's rule for one outcome: never the fatal
// class, never an execution failure, and — for content that is not the exact
// operation — never success.
func sp238Denied(t *testing.T, label string, code vmcommon.ReturnCode, err error) {
	t.Helper()
	assert.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
	assert.NotEqual(t, vmcommon.Ok, code, label)
	assert.NotEqual(t, vmcommon.ExecutionFailed, code, label)
	if err != nil {
		assert.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
	}
}

// Owner decision 77 (DEFECTS 24a), the standing sweep for DRWAActivateProgram
// with its entry REGISTERED: no content of a natively valid transaction of
// the issuer to the ESDT system contract may end in the fatal class
// (vm.ErrDRWAExecution), which fails its destination miniblock on every
// node. Each case runs through the real processor on a node whose token is
// registered, with its three shards credited — the state in which the exact
// activation would succeed — and must be a denial that leaves the token in
// BootstrapDeny with no genesis effect.
func TestQualSP238NoActivationContentEndsInTheFatalClass(t *testing.T) {
	check := func(label string, e *sp238Entry) {
		code, err := e.r.run()
		sp238Denied(t, label, code, err)
		require.Equal(t, qualRecordFrame(e.token, e.r.ctx.intentID, []byte("BootstrapDeny")),
			e.value(append([]byte(registrationActivationPrefix), e.token...)), label)
		require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), label)
		require.Empty(t, e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)), label)
	}
	for shape, format := range sp238SweepShapes() {
		for _, value := range []int64{0, 1, 1000} {
			data := strings.ToLower(vm.DRWAActivationFunction) + "@00@01@02"
			if format != "" {
				data = fmt.Sprintf(format, vm.DRWAActivationFunction)
			}
			check(fmt.Sprintf("%s / value %d", shape, value), sp238EntryNew(t, &sp238Entry{txValue: value,
				rawData: func(*sp238Entry, []byte) []byte { return []byte(data) }}))
		}
	}
	// The exact activation's own data with one part altered or added, and
	// the exact data with a value.
	part := func(index int, change func([]byte) []byte) func(*sp238Entry, []byte) []byte {
		return func(_ *sp238Entry, good []byte) []byte {
			fields := bytes.Split(good, []byte("@"))
			fields[index] = change(fields[index])
			return bytes.Join(fields, []byte("@"))
		}
	}
	flip := func(field []byte) []byte {
		out := bytes.Clone(field)
		if out[len(out)-1] == '0' {
			out[len(out)-1] = '1'
		} else {
			out[len(out)-1] = '0'
		}
		return out
	}
	half := func(field []byte) []byte { return field[:len(field)/2&^1] }
	for label, raw := range map[string]func(*sp238Entry, []byte) []byte{
		"the token's last digit changed":        part(1, flip),
		"the genesis body's last digit changed": part(2, flip),
		"the genesis body cut in half":          part(2, half),
		"the genesis body empty":                part(2, func([]byte) []byte { return nil }),
		"the certificates' last digit changed":  part(3, flip),
		"the certificates cut in half":          part(3, half),
		"the certificates empty":                part(3, func([]byte) []byte { return nil }),
		"the genesis body as the certificates": func(_ *sp238Entry, good []byte) []byte {
			f := bytes.Split(good, []byte("@"))
			f[3] = f[2]
			return bytes.Join(f, []byte("@"))
		},
		"the certificates as the genesis body": func(_ *sp238Entry, good []byte) []byte {
			f := bytes.Split(good, []byte("@"))
			f[2] = f[3]
			return bytes.Join(f, []byte("@"))
		},
		"an additional fifth argument": func(_ *sp238Entry, good []byte) []byte { return append(bytes.Clone(good), []byte("@00")...) },
		"a trailing separator":         func(_ *sp238Entry, good []byte) []byte { return append(bytes.Clone(good), '@') },
		"two arguments": func(_ *sp238Entry, good []byte) []byte {
			f := bytes.Split(good, []byte("@"))
			return bytes.Join(f[:3], []byte("@"))
		},
		// The superseded three-argument form of owner entry 62: the exact
		// token, genesis body and certificates without the materials frame
		// (owner entry 349 adopts the four-argument call).
		"the three-argument form without the materials frame": func(_ *sp238Entry, good []byte) []byte {
			f := bytes.Split(good, []byte("@"))
			return bytes.Join(f[:4], []byte("@"))
		},
	} {
		check(label, sp238EntryNew(t, &sp238Entry{rawData: raw}))
	}
	check("the exact activation with a value", sp238EntryNew(t, &sp238Entry{txValue: 1}))
	// The control: the exact activation without a value succeeds in this world.
	e := sp238EntryNew(t, &sp238Entry{})
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
}

// driveRaw sends a transaction of any account with exactly this data and
// value to the ESDT system contract through the world's real processor.
func (j *sp238Joined) driveRaw(t *testing.T, data string, value int64) (vmcommon.ReturnCode, error) {
	t.Helper()
	w := j.e.r.w
	tx := &nativeTx.Transaction{Nonce: w.tx.Nonce + 1, Value: big.NewInt(value), RcvAddr: bytes.Clone(core.ESDTSCAddress),
		SndAddr: bytes.Repeat([]byte{0x5d}, 32), GasPrice: w.tx.GasPrice, GasLimit: 10_000_000, Data: []byte(data), ChainID: w.tx.ChainID,
		Version: w.tx.Version}
	return w.processor.ExecuteSmartContractTransaction(tx, nil, w.target(t))
}

// Owner decision 77, the standing sweep for the driver operations of this
// lane (DRWAReplicateBootstrapState, DRWARedriveBootstrapState,
// DRWAAcknowledgePhase, DRWAReplicateActivationState,
// DRWARedriveActivationState), registered in the node's dispatch: no content
// of a transaction of any account may end in the fatal class. Each case runs
// through the real processor, on the epoch's processor version, on a node
// whose token is registered and whose shards' native state is ready — the
// state in which the exact replication would succeed — and must be a denial
// that credits no shard and sends nothing to a shard.
func TestQualSP238NoDriverContentEndsInTheFatalClass(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	w.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	drivers, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: c.origin.args.Phase.codec.marshaller, Hasher: c.meta.hasher,
		Block: c.meta.block, Prices: &sp238ActivationPrices{}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	activation, err := NewActivationStateOrigin(j.phaseOver(t), funding)
	require.NoError(t, err)
	require.NoError(t, drivers.SetActivation(activation))
	extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
	for _, name := range PhaseDriverFunctionNames() {
		extensions.drivers[name] = drivers.Drive
	}
	w.candidate.extensions = extensions

	token := hexEncode(j.e.token)
	shapes := sp238SweepShapes()
	// Content shaped like each operation, with parts that are not exact.
	shapes["the token alone, twice"] = "%s@" + token + "@" + token
	shapes["the token and a shard the network has not"] = "%s@" + token + "@00000003"
	shapes["the token and a short shard"] = "%s@" + token + "@00"
	shapes["the token and a material"] = "%s@" + token + "@" + hexEncode([]byte("material"))
	shapes["another token"] = "%s@" + hexEncode([]byte("OTHER-abcdef"))
	shapes["a phase's fields without evidence"] = "%s@" + hexEncode([]byte(ConvergenceFamilyBootstrap)) + "@" + hexEncode([]byte(bootstrapReadinessPhase)) +
		"@" + token + "@00000000@" + hexEncode(qualA38Hash([]byte("header"))) + "@" + hexEncode([]byte("evidence"))
	shapes["a phase's fields with five values of the wrong kind"] = shapes["a phase's fields without evidence"] + "@00@01@02@03@04"
	sent := len(w.results())
	for _, function := range PhaseDriverFunctionNames() {
		for shape, format := range shapes {
			for _, value := range []int64{0, 1, 1000} {
				data := strings.ToLower(function) + "@00@01@02"
				if format != "" {
					data = fmt.Sprintf(format, function)
				}
				label := fmt.Sprintf("%s / %s / value %d", function, shape, value)
				code, runErr := j.driveRaw(t, data, value)
				sp238Denied(t, label, code, runErr)
				// Nothing is sent to a shard: the only result a refused call
				// may hand on is the return of its own value to its sender.
				for _, result := range w.results()[sent:] {
					require.Equal(t, bytes.Repeat([]byte{0x5d}, 32), result.GetRcvAddr(), label)
					require.False(t, bytes.Contains(result.GetData(), []byte("DRWA")), label)
				}
				sent = len(w.results())
			}
		}
	}
	status, credited := c.status()
	require.Equal(t, "PENDING", status)
	require.Zero(t, credited)
	// The exact replication with a value is a denial; without one it succeeds
	// in this very world, after everything above.
	code, runErr := j.driveRaw(t, BootstrapStateReplicateFunctionName+"@"+token, 1)
	sp238Denied(t, "the exact replication with a value", code, runErr)
	code, results, runErr := j.drive(t, 10_000_000, BootstrapStateReplicateFunctionName, j.e.token)
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.Ok, code)
	require.Len(t, results, 3)
	for _, result := range results {
		require.True(t, bytes.HasPrefix(result.GetData(), []byte(BootstrapStateFunctionName+"@")))
	}
}

// A store fault at any read or account load during an activation through the
// real processor: the activation does not take place — the token is not
// Active and no genesis record exists once the processor's journal is
// reverted — and the same activation then succeeds. (A store fault is not a
// property of the transaction's content: owner decision 77 leaves it a hard
// error, so the code here may be an execution failure.)
func TestQualSP238ActivationUnderEveryStoreFault(t *testing.T) {
	failure := errors.New("selected store fault")
	probe := sp238EntryNew(t, &sp238Entry{})
	// The destination account is loaded by the test before the faults begin:
	// the processor's own reads and loads are the ones swept.
	destination := probe.r.w.target(t)
	fault, _ := sp238Faulted(probe.r.w.store.qualNativeStore, failure)
	code, err := probe.r.w.execute(destination)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	reads, loads := fault.reads, fault.loads
	t.Logf("SP2-38_FAULTS an activation through the processor: %d reads, %d account loads", reads, loads)
	require.Greater(t, reads, 20)
	// Every fault position has a world of its own, so the positions run as
	// parallel subtests; each makes its assertions in the original order on
	// its own test, and the counters show that every position ran once and
	// how many refused.
	visits := make([]atomic.Int32, reads+loads+1)
	outcomes := make([]atomic.Int32, reads+loads+1) // 1 refused, 2 not refused
	t.Run("positions", func(t *testing.T) {
		for n := 1; n <= reads+loads; n++ {
			t.Run(fmt.Sprintf("fault %d", n), func(t *testing.T) {
				t.Parallel()
				visits[n].Add(1)
				e := sp238EntryNew(t, &sp238Entry{})
				store := e.r.w.store
				_, journal := qualSP224State(t, store)
				destination := e.r.w.target(t)
				f, restore := sp238Faulted(store.qualNativeStore, failure)
				if n <= reads {
					f.failRead = n
				} else {
					f.failLoad = n - reads
				}
				code, err := e.r.w.execute(destination)
				restore()
				if code == vmcommon.Ok && err == nil {
					// The faulted read was one whose failure upstream's own code
					// does not propagate (it treats the item as absent): recorded.
					outcomes[n].Store(2)
					return
				}
				outcomes[n].Store(1)
				require.NoError(t, store.RevertToSnapshot(journal), "fault %d", n)
				require.Equal(t, qualRecordFrame(e.token, e.r.ctx.intentID, []byte("BootstrapDeny")),
					e.value(append([]byte(registrationActivationPrefix), e.token...)), "fault %d", n)
				require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), "fault %d", n)
			})
		}
	})
	refused := 0
	for n := 1; n <= reads+loads; n++ {
		require.Equal(t, int32(1), visits[n].Load(), "fault position %d", n)
		switch outcomes[n].Load() {
		case 1:
			refused++
		case 2:
			t.Logf("SP2-38_FAULTS fault %d of %d did not refuse the activation", n, reads+loads)
		default:
			require.Fail(t, "a fault position recorded no outcome", "fault %d", n)
		}
	}
	t.Logf("SP2-38_FAULTS refused %d of %d", refused, reads+loads)
	require.Greater(t, refused, reads/2)
}

// Owner decision 77, the gas dimension (the gas limit is transaction
// content): the driver operations that fund a carrier —
// DRWAReplicateBootstrapState, DRWARedriveBootstrapState,
// DRWAReplicateActivationState, DRWARedriveActivationState — with gas limits from
// nothing to more than enough, through the real processor. Below the
// boundary the call is a denial that sends nothing and leaves no funding
// record; at the boundary and above it succeeds. No gas limit gives the
// fatal class. The boundary is searched, not assumed.
func TestQualSP238NoGasLimitOfADriverEndsInTheFatalClass(t *testing.T) {
	build := func() *sp238Joined {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		w, c := j.e.r.w, j.chain
		w.confirmEpoch()
		require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
		drivers, err := NewPhaseDrivers(c.origin, c.presenter)
		require.NoError(t, err)
		require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
		extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
		for _, name := range PhaseDriverFunctionNames() {
			extensions.drivers[name] = drivers.Drive
		}
		w.candidate.extensions = extensions
		return j
	}
	replicate := func(gas uint64) (vmcommon.ReturnCode, int, error) {
		j := build()
		code, results, err := j.drive(t, gas, BootstrapStateReplicateFunctionName, j.e.token)
		carried := 0
		for _, result := range results {
			if bytes.HasPrefix(result.GetData(), []byte(BootstrapStateFunctionName+"@")) {
				carried++
			}
		}
		record, readErr := j.chain.funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(j.chain.binding))
		require.NoError(t, readErr)
		if code != vmcommon.Ok {
			require.Zero(t, carried, "gas %d: a refused replication sends nothing", gas)
			require.Nil(t, record, "gas %d: and leaves no funding record", gas)
		}
		return code, carried, err
	}
	outcome := func(gas uint64) bool {
		code, carried, err := replicate(gas)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "gas %d", gas)
		require.NotEqual(t, vmcommon.ExecutionFailed, code, "gas %d", gas)
		if err != nil {
			require.ErrorIs(t, err, process.ErrTransactionNotExecutable, "gas %d", gas)
		}
		if code == vmcommon.Ok {
			require.Equal(t, 3, carried, "gas %d", gas)
			return true
		}
		return false
	}
	low, high := uint64(0), uint64(10_000_000)
	require.False(t, outcome(low))
	require.True(t, outcome(high))
	for high-low > 1 {
		middle := low + (high-low)/2
		if outcome(middle) {
			high = middle
		} else {
			low = middle
		}
	}
	t.Logf("SP2-38_GAS the replication is funded from a gas limit of %d; %d is a denial", high, low)
	for _, gas := range []uint64{1, 2, 100, sp279Total(sp238BootstrapPrice, 3) - 1, sp279Total(sp238BootstrapPrice, 3), low - 1, low, high, high + 1} {
		require.Equal(t, gas >= high, outcome(gas), "gas %d against the boundary %d", gas, high)
	}

	// The redrive, in a world where the replication went out: every gas
	// limit below its own boundary is a denial that sends nothing.
	redrive := func(gas uint64) bool {
		j := build()
		code, _, err := j.drive(t, 10_000_000, BootstrapStateReplicateFunctionName, j.e.token)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		code, results, err := j.drive(t, gas, BootstrapStateRedriveFunctionName, j.e.token, sp238Index(2))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "redrive gas %d", gas)
		require.NotEqual(t, vmcommon.ExecutionFailed, code, "redrive gas %d", gas)
		if code != vmcommon.Ok {
			for _, result := range results {
				require.False(t, bytes.HasPrefix(result.GetData(), []byte(BootstrapStateFunctionName+"@")), "redrive gas %d", gas)
			}
			return false
		}
		return true
	}
	low, high = 0, 10_000_000
	require.False(t, redrive(low))
	require.True(t, redrive(high))
	for high-low > 1 {
		middle := low + (high-low)/2
		if redrive(middle) {
			high = middle
		} else {
			low = middle
		}
	}
	t.Logf("SP2-38_GAS the redrive of one shard is funded from a gas limit of %d; %d is a denial", high, low)

	// The activation's replication and its redrive, in a world whose token
	// was activated by its transaction through the processor.
	activated := func() (*sp238Joined, [][]byte, *CarrierFunding) {
		j := sp238JoinedNew(t, false)
		w, c := j.e.r.w, j.chain
		require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
		code, err := j.e.r.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		drivers, err := NewPhaseDrivers(c.origin, c.presenter)
		require.NoError(t, err)
		require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: c.origin.args.Phase.codec.marshaller,
			Hasher: c.meta.hasher, Block: c.meta.block, Prices: &sp238ActivationPrices{}, Limits: sp223Ample(), RecordBytes: 4096})
		require.NoError(t, err)
		origin, err := NewActivationStateOrigin(j.phaseOver(t), funding)
		require.NoError(t, err)
		require.NoError(t, drivers.SetActivation(origin))
		extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
		for _, name := range PhaseDriverFunctionNames() {
			extensions.drivers[name] = drivers.Drive
		}
		w.candidate.extensions = extensions
		return j, append([][]byte{j.e.token}, j.e.ceb.materials[len(j.e.ceb.body.authorities):]...), funding
	}
	carried := func(results []data.TransactionHandler) int {
		n := 0
		for _, result := range results {
			if bytes.HasPrefix(result.GetData(), []byte(ActivationStateFunctionName+"@")) {
				n++
			}
		}
		return n
	}
	fatal := func(label string, gas uint64, code vmcommon.ReturnCode, err error) {
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "%s gas %d", label, gas)
		require.NotEqual(t, vmcommon.ExecutionFailed, code, "%s gas %d", label, gas)
		require.NoError(t, err, "%s gas %d", label, gas)
	}
	replicateActivation := func(gas uint64) bool {
		j, arguments, funding := activated()
		effect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), j.e.token, j.e.ceb.hash))
		before, readErr := funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, readErr)
		require.NotNil(t, before)
		code, results, err := j.drive(t, gas, ActivationStateReplicateFunctionName, arguments...)
		fatal("activation replication", gas, code, err)
		record, readErr := funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, readErr)
		require.NotEqual(t, vmcommon.Ok, code)
		require.Zero(t, carried(results), "gas %d", gas)
		require.Equal(t, before, record, "the original's funding is unchanged")
		return false
	}
	redriveActivation := func(gas uint64) bool {
		j, arguments, _ := activated()
		again := append([][]byte{arguments[0], sp238Index(1)}, arguments[1:]...)
		code, results, err := j.drive(t, gas, ActivationStateRedriveFunctionName, again...)
		fatal("activation redrive", gas, code, err)
		if code != vmcommon.Ok {
			require.Zero(t, carried(results), "gas %d", gas)
			return false
		}
		require.Equal(t, 1, carried(results), "gas %d", gas)
		return true
	}
	require.False(t, replicateActivation(0))
	require.False(t, replicateActivation(10_000_000))
	for label, probe := range map[string]func(uint64) bool{"redrive of one shard": redriveActivation} {
		low, high = 0, 10_000_000
		require.False(t, probe(low), label)
		require.True(t, probe(high), label)
		for high-low > 1 {
			middle := low + (high-low)/2
			if probe(middle) {
				high = middle
			} else {
				low = middle
			}
		}
		t.Logf("SP2-38_GAS the activation's %s is funded from a gas limit of %d; %d is a denial", label, high, low)
	}
}

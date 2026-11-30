package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The work of the BootstrapState and ActivationState carrier classes,
// measured (owner decision entry 50, B1: provisional values for synthetic
// qualification come from the owning lane's own test runs, recorded with the
// measurement; Claude A's order of 30 November 2026). Method and pricing rule
// are those of TestQualSP237LifecycleSealCarrierWorkMeasured, unchanged: a
// meter (sp237Meter) installed INSIDE each native store, so that every owner
// over that store is counted, and SP2-37's rule applied to the counts.
// Re-measured on the composed round-4 tree (8fbdc1b410, with DEFECTS 56's
// Activation-record acceptance and DEFECTS 65's exact-call repeat check):
// the bootstrap source, completion and redrive and the activation repeat
// read more; the activation prices are unchanged.

// sp238CarrierPriced is SP2-37's rule (qual_sp237_h_work_measure_test.go),
// unchanged, as a function.
func sp238CarrierPriced(w sp237Work) uint64 {
	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
	)
	return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
		uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
}

func sp238CarrierAnswer(carried int) uint64 {
	const minGasLimit, gasPerDataByte = 50000, 1500
	return minGasLimit + gasPerDataByte*uint64(carried)
}

func sp238CarrierArguments(t *testing.T, data []byte) (string, [][]byte) {
	t.Helper()
	fields := strings.Split(string(data), "@")
	arguments := make([][]byte, len(fields)-1)
	for i, field := range fields[1:] {
		var err error
		arguments[i], err = hex.DecodeString(field)
		require.NoError(t, err)
	}
	return fields[0], arguments
}

// The BootstrapState carrier on the bootstrap chain world (three shards; the
// shards' native state ready; the phase created; record bound 4,096), each
// entry one step, pinned so that a change of the work shows. The refund
// carrier is computed, as SP2-37's is, for the longest refusal answer - here
// the longest over the seven named refused calls, measured on the shard
// before it applies (the return code and the error text), not a proof that no
// longer refusal text exists.
func TestQualSP238BootstrapStateCarrierWorkMeasured(t *testing.T) {
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	c.ready()
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	total := sp279Total(sp238BootstrapPrice, 3)
	meta, unmeter := sp238Metered(c.meta.store)
	defer unmeter()

	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		output := &vmcommon.VMOutput{}
		_, e := c.origin.Replicate(output, c.token, total)
		legs = sp232Transfers(output)
		return e
	})
	require.Len(t, legs, 3)
	record, err := c.origin.args.Funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
	require.NoError(t, err)
	require.NotNil(t, record, "the funding owner wrote through the metered store")

	s := c.shards[1]
	shard, unmeterShard := sp238Metered(s.store)
	defer unmeterShard()
	function, arguments := sp238CarrierArguments(t, legs[1].Data)
	call := func() (*vmcommon.VMOutput, error) {
		return c.owners[1].Function().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: legs[1].GasLimit, CallType: vmData.AsynchronousCall,
			Arguments: arguments}, RecipientAddr: registryDeltaSystemAddress(1), Function: function})
	}
	// The refused calls, on this shard BEFORE it applies (a refusal of the
	// applied state is another path): the refund carrier answers them.
	refusals := map[string]func(i *vmcommon.ContractCallInput){
		"a user as caller":        func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{9}, 32) },
		"a direct call":           func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"a value":                 func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"another shard's address": func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(2) },
		"one argument fewer":      func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:len(i.Arguments)-1] },
		"another token":           func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("OTHER-abcdef") },
		"a refused state":         func(i *vmcommon.ContractCallInput) { i.Arguments[5] = bytes.Repeat([]byte{0x23}, 32) },
	}
	longest, longestLabel := 0, ""
	for label, change := range refusals {
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: legs[1].GasLimit, CallType: vmData.AsynchronousCall, Arguments: append([][]byte(nil), arguments...)},
			RecipientAddr: registryDeltaSystemAddress(1), Function: function}
		change(input)
		root, journal := qualSP224State(t, s.store)
		_, e := c.owners[1].Function().ProcessBuiltinFunction(nil, nil, input)
		require.Error(t, e, label)
		require.NoError(t, s.store.RevertToSnapshot(journal))
		after, _ := qualSP224State(t, s.store)
		require.Equal(t, root, after, label)
		if n := 1 + len(e.Error()); n > longest {
			longest, longestLabel = n, label
		}
		t.Logf("SP2-38_STATE_WORK BootstrapState refusal %-24s answer %d bytes: %q", label, 1+len(e.Error()), e.Error())
	}
	t.Logf("SP2-38_STATE_WORK BootstrapState refund carrier: longest answer %d bytes (%s) priced %d", longest, longestLabel, sp238CarrierAnswer(longest))
	var answer *vmcommon.VMOutput
	destination := shard.measure(t, func() error { var e error; answer, e = call(); return e })
	repeat := shard.measure(t, func() error { _, e := call(); return e })
	carried := 1
	for _, a := range answer.ReturnData {
		carried += len(a)
	}
	callback := sp238Callback(BootstrapStateFunctionName, c.token, 1, sp238BootstrapPrice.Success+sp238BootstrapPrice.Completion)
	completion := meta.measure(t, func() error { _, _, _, e := c.origin.Outcome(callback); return e })
	redrive := meta.measure(t, func() error { _, e := c.origin.Redrive(&vmcommon.VMOutput{}, c.token, 2, total); return e })

	t.Logf("SP2-38_STATE_WORK BootstrapState source (3 legs) %+v priced %d; call data %d bytes per leg", source, sp238CarrierPriced(source), len(legs[1].Data))
	t.Logf("SP2-38_STATE_WORK BootstrapState destination     %+v priced %d", destination, sp238CarrierPriced(destination))
	t.Logf("SP2-38_STATE_WORK BootstrapState repeat          %+v priced %d", repeat, sp238CarrierPriced(repeat))
	t.Logf("SP2-38_STATE_WORK BootstrapState success carrier %d bytes priced %d", carried, sp238CarrierAnswer(carried))
	t.Logf("SP2-38_STATE_WORK BootstrapState completion      %+v priced %d", completion, sp238CarrierPriced(completion))
	t.Logf("SP2-38_STATE_WORK BootstrapState redrive         %+v priced %d", redrive, sp238CarrierPriced(redrive))

	require.Equal(t, sp237Work{Loads: 14, Saves: 1, Reads: 20, ReadBytes: 4127, Writes: 2, WrittenBytes: 319}, source, "source")
	require.Equal(t, sp237Work{Loads: 8, Saves: 4, Reads: 6, ReadBytes: 1087, Writes: 4, WrittenBytes: 1195}, destination, "destination")
	require.Equal(t, sp237Work{Loads: 5, Saves: 0, Reads: 4, ReadBytes: 1151, Writes: 0, WrittenBytes: 0}, repeat, "a repeated call writes nothing")
	require.Equal(t, sp237Work{Loads: 13, Saves: 1, Reads: 15, ReadBytes: 4455, Writes: 2, WrittenBytes: 319}, completion, "completion")
	require.Equal(t, sp237Work{Loads: 14, Saves: 1, Reads: 16, ReadBytes: 4651, Writes: 2, WrittenBytes: 319}, redrive, "redrive")
	require.Equal(t, 31, carried, "success carrier")
	require.Equal(t, 58, longest, "the longest refusal answer")
	// Provisional values, synthetic qualification only (owner decision entry
	// 50, B1), by SP2-37's rule unchanged; not production prices.
	proposed := CarrierPrice{Source: sp238CarrierPriced(source), Destination: sp238CarrierPriced(destination),
		Success: sp238CarrierAnswer(carried), Refund: sp238CarrierAnswer(longest), Completion: sp238CarrierPriced(completion)}
	require.Equal(t, CarrierPrice{Source: 5915350, Destination: 14199350, Success: 96500, Refund: 137000, Completion: 5431750}, proposed)
	_, err = carrierLegGas(proposed)
	require.NoError(t, err, "the proposed entries give a leg its gas without overflow")
	t.Logf("SP2-38_PRICE provisional BootstrapState %+v", proposed)
}

// The ActivationState carrier on the replicated-activation world (three
// shards; the token Active; the genesis CEB with its three materials; record
// bound 4,096), each entry one step, pinned. The destination reads the CEB
// body and its materials: a larger real CEB costs more than this world's.
// The refund carrier as for BootstrapState (seven named refused calls).
func TestQualSP238ActivationStateCarrierWorkMeasured(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	meta, unmeter := sp238Metered(r.e.r.w.store.qualNativeStore)
	defer unmeter()
	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		output := &vmcommon.VMOutput{}
		_, e := r.origin.Replicate(output, r.e.token, r.materials, sp238ActivationTotal)
		legs = sp232Transfers(output)
		return e
	})
	require.Len(t, legs, 3)

	s := r.chain.shards[1]
	shard, unmeterShard := sp238Metered(s.store)
	defer unmeterShard()
	_, arguments := sp238Arguments(t, legs[1])
	// The refused calls, on this shard BEFORE it applies.
	arefusals := map[string]func(i *vmcommon.ContractCallInput){
		"a user as caller":        func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{9}, 32) },
		"a direct call":           func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"a value":                 func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"another shard's address": func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(2) },
		"one argument fewer":      func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:len(i.Arguments)-1] },
		"another token":           func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("OTHER-abcdef") },
		"another material":        func(i *vmcommon.ContractCallInput) { i.Arguments[len(i.Arguments)-1] = []byte("another material") },
	}
	alongest, alongestLabel := 0, ""
	for label, change := range arefusals {
		input := r.call(1, append([][]byte(nil), arguments...)...)
		change(input)
		root, journal := qualSP224State(t, s.store)
		_, e := r.owners[1].Function().ProcessBuiltinFunction(nil, nil, input)
		require.Error(t, e, label)
		require.NoError(t, s.store.RevertToSnapshot(journal))
		after, _ := qualSP224State(t, s.store)
		require.Equal(t, root, after, label)
		if n := 1 + len(e.Error()); n > alongest {
			alongest, alongestLabel = n, label
		}
		t.Logf("SP2-38_STATE_WORK ActivationState refusal %-24s answer %d bytes: %q", label, 1+len(e.Error()), e.Error())
	}
	t.Logf("SP2-38_STATE_WORK ActivationState refund carrier: longest answer %d bytes (%s) priced %d", alongest, alongestLabel, sp238CarrierAnswer(alongest))
	var answer *vmcommon.VMOutput
	destination := shard.measure(t, func() error {
		var e error
		answer, e = r.owners[1].Function().ProcessBuiltinFunction(nil, nil, r.call(1, arguments...))
		return e
	})
	repeat := shard.measure(t, func() error {
		_, e := r.owners[1].Function().ProcessBuiltinFunction(nil, nil, r.call(1, arguments...))
		return e
	})
	carried := 1
	for _, a := range answer.ReturnData {
		carried += len(a)
	}
	callback := sp238Callback(ActivationStateFunctionName, r.e.token, 1, sp232Price().Success+sp232Price().Completion)
	completion := meta.measure(t, func() error { _, _, _, e := r.origin.Outcome(callback); return e })
	redrive := meta.measure(t, func() error {
		_, e := r.origin.Redrive(&vmcommon.VMOutput{}, r.e.token, 2, r.materials, sp238ActivationTotal)
		return e
	})

	t.Logf("SP2-38_STATE_WORK ActivationState source (3 legs) %+v priced %d; call data %d bytes per leg", source, sp238CarrierPriced(source), len(legs[1].Data))
	t.Logf("SP2-38_STATE_WORK ActivationState destination     %+v priced %d", destination, sp238CarrierPriced(destination))
	t.Logf("SP2-38_STATE_WORK ActivationState repeat          %+v priced %d", repeat, sp238CarrierPriced(repeat))
	t.Logf("SP2-38_STATE_WORK ActivationState success carrier %d bytes priced %d", carried, sp238CarrierAnswer(carried))
	t.Logf("SP2-38_STATE_WORK ActivationState completion      %+v priced %d", completion, sp238CarrierPriced(completion))
	t.Logf("SP2-38_STATE_WORK ActivationState redrive         %+v priced %d", redrive, sp238CarrierPriced(redrive))

	require.Equal(t, sp237Work{Loads: 5, Saves: 1, Reads: 13, ReadBytes: 3612, Writes: 2, WrittenBytes: 319}, source, "source")
	require.Equal(t, sp237Work{Loads: 68, Saves: 7, Reads: 65, ReadBytes: 15104, Writes: 7, WrittenBytes: 1317}, destination, "destination")
	require.Equal(t, sp237Work{Loads: 8, Saves: 0, Reads: 7, ReadBytes: 1002, Writes: 0, WrittenBytes: 0}, repeat, "a repeated call writes nothing")
	require.Equal(t, sp237Work{Loads: 2, Saves: 1, Reads: 4, ReadBytes: 1172, Writes: 2, WrittenBytes: 319}, completion, "completion")
	require.Equal(t, sp237Work{Loads: 4, Saves: 1, Reads: 8, ReadBytes: 3940, Writes: 2, WrittenBytes: 319}, redrive, "redrive")
	require.Equal(t, 32, carried, "success carrier")
	require.Equal(t, 98, alongest, "the longest refusal answer")
	proposed := CarrierPrice{Source: sp238CarrierPriced(source), Destination: sp238CarrierPriced(destination),
		Success: sp238CarrierAnswer(carried), Refund: sp238CarrierAnswer(alongest), Completion: sp238CarrierPriced(completion)}
	require.Equal(t, CarrierPrice{Source: 5189600, Destination: 22442200, Success: 98000, Refund: 197000, Completion: 4167600}, proposed)
	_, err := carrierLegGas(proposed)
	require.NoError(t, err, "the proposed entries give a leg its gas without overflow")
	t.Logf("SP2-38_PRICE provisional ActivationState %+v", proposed)
}

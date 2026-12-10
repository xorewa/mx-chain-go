package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-21 Q04-R2: parent/candidate parity of the ESDT system contract's
// callback entry. The parent (bfb06bbe) path is the same contract with an
// owner that does not classify its refusals: qualAR18ParentClassifier hides
// vm.DRWAForeignAcknowledgment from the real registration candidate, so
// acknowledgeDRWARegistryDelta runs exactly its parent statements (the AST
// test in vm/systemSmartContracts checks that its returns are the parent's).
// Every case runs through the real system VM and ESDT system contract in two
// fresh, identical worlds, hook disabled and enabled.

// qualAR18ParentClassifier keeps every method of the candidate except the two
// diagnostic ones, which it shadows with other signatures.
type qualAR18ParentClassifier struct{ *registrationCandidate }

func (qualAR18ParentClassifier) ForeignDRWARegistryAcknowledgment() {}
func (qualAR18ParentClassifier) DRWARefusalSentinel()               {}

type qualAR18ParityResult struct {
	serialized []byte
	code       vmcommon.ReturnCode
	gas        uint64
	logs       []*vmcommon.LogEntry
	err        string
	q04        int
}

type qualAR18ParityCase struct {
	name    string
	point   string // the foreign point, or "drwa" for a recorded refusal, or "taken"
	input   func(lawful *vmcommon.ContractCallInput) *vmcommon.ContractCallInput
	records bool
}

func qualAR18ParityCallback(caller []byte, arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0),
		GasProvided: 100000, CallType: vmData.AsynchronousCallBack, Arguments: arguments,
		CurrentTxHash: []byte("parity-current"), OriginalTxHash: []byte("parity-original"), PrevTxHash: []byte("parity-prev")},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
}

func qualAR18ParityRun(t *testing.T, diagnostics *qualAR18LogLines, runtime vmcommon.VMExecutionHandler, input *vmcommon.ContractCallInput) qualAR18ParityResult {
	t.Helper()
	before := len(diagnostics.with("drwa-q04"))
	output, err := runtime.RunSmartContractCall(input)
	result := qualAR18ParityResult{q04: len(diagnostics.with("drwa-q04")) - before}
	if err != nil {
		result.err = err.Error()
	}
	if output != nil {
		raw, marshalErr := json.Marshal(output)
		require.NoError(t, marshalErr)
		result.serialized, result.code, result.gas, result.logs = raw, output.ReturnCode, output.GasRemaining, output.Logs
	}
	return result
}

func qualAR18ParityObserve(t *testing.T) *qualAR18LogLines {
	t.Helper()
	diagnostics := &qualAR18LogLines{}
	require.NoError(t, logger.AddLogObserver(diagnostics, &logger.PlainFormatter{}))
	pattern := logger.GetLogLevelPattern()
	require.NoError(t, logger.SetLogLevel(pattern+",vm/systemsmartcontracts:DEBUG"))
	t.Cleanup(func() {
		require.NoError(t, logger.RemoveLogObserver(diagnostics))
		require.NoError(t, logger.SetLogLevel(pattern))
	})
	return diagnostics
}

// The metachain world of the setup half (real registration candidate with its
// effects owner and carrier readers installed), its driver transaction run.
func qualAR18ParitySetupWorld(t *testing.T, parent bool) (*sp238SProcessor, *vmcommon.ContractCallInput) {
	t.Helper()
	if parent {
		closingLeaseClassifierWrap = func(c *registrationCandidate) vm.DRWATokenClassifier { return qualAR18ParentClassifier{c} }
	}
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}})
	closingLeaseClassifierWrap = nil
	// The registry delta's funding and effects owner, as a metachain node has
	// them: the acknowledgement reader of the registration (SP2-38).
	p.r.compose()
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, reads := p.r.w.candidate.writer.effects.(registryAcknowledger)
	require.True(t, reads, "the registry acknowledgement reader is installed")
	legs := p.legs()
	leg := legs[1]
	parts := strings.Split(string(leg.Data), "@")
	require.Len(t, parts, 9)
	call := vmcommon.OutputTransfer{Data: []byte(strings.Join(parts[:6], "@")), GasLimit: leg.GasLimit, Value: leg.Value,
		CallType: leg.CallType, SenderAddress: leg.SndAddr}
	side := &sp238SSetupMeta{t: t, ceb: p.ceb}
	shard := side.shard(1, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), call) })
	lawful := qualAR18ParityCallback(registryDeltaSystemAddress(1), append([][]byte{{byte(vmcommon.Ok)}}, shard.outputs[0].ReturnData...)...)
	lawful.GasProvided = sp238SPrices[SetupPhaseCarrierClass].Success + sp238SPrices[SetupPhaseCarrierClass].Completion
	return p, lawful
}

func TestQualAR18Q04ParentCandidateParity(t *testing.T) {
	var parentOwner any = qualAR18ParentClassifier{}
	_, classifies := parentOwner.(vm.DRWAForeignAcknowledgment)
	require.False(t, classifies, "the parent stand-in does not classify")
	_, reads := parentOwner.(vm.DRWARegistryAcknowledger)
	require.True(t, reads)
	diagnostics := qualAR18ParityObserve(t)
	ordinal := make([]byte, 8)
	epoch := binary.BigEndian.AppendUint64(nil, 9)

	// World 1: the setup half's metachain. Foreign points at the registry
	// acknowledgement parser (shardRegistry.go:141, :145); recorded refusals of
	// a well-formed acknowledgement and of a carrier callback; a taken one.
	setupCases := []qualAR18ParityCase{
		{name: "ordinary ESDT callback, return code only", point: "shardRegistry.go:141",
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(bytes.Repeat([]byte{0x55}, 32), []byte{byte(vmcommon.Ok)})
			}},
		{name: "ordinary ESDT callback with return data", point: "shardRegistry.go:141",
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(bytes.Repeat([]byte{0x55}, 32), []byte{byte(vmcommon.Ok)}, []byte("ordinary-return"))
			}},
		{name: "registry shape from no shard's registry address", point: "shardRegistry.go:145",
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(registryDeltaSystemAddress(7), []byte{byte(vmcommon.Ok)}, []byte("TOKEN-abcdef"), ordinal)
			}},
		{name: "registry acknowledgement of a member not held", point: "drwa", records: true,
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(registryDeltaSystemAddress(1), []byte{byte(vmcommon.Ok)}, []byte("TOKEN-fedcba"), ordinal)
			}},
		{name: "setup carrier callback of a phase not held", point: "drwa", records: true,
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(registryDeltaSystemAddress(1), []byte{byte(vmcommon.Ok)}, []byte(SetupPhaseFunctionName),
					[]byte("TOKEN-zzzzzz"), epoch, []byte("SETUP_READY_ACK"))
			}},
		{name: "lawful setup carrier callback", point: "taken",
			input: func(lawful *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { return lawful }},
		{name: "the same lawful callback again", point: "taken",
			input: func(lawful *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { return lawful }},
	}
	results := map[bool][]qualAR18ParityResult{}
	for _, parent := range []bool{true, false} {
		p, lawful := qualAR18ParitySetupWorld(t, parent)
		for _, c := range setupCases {
			results[parent] = append(results[parent], qualAR18ParityRun(t, diagnostics, p.r.w.runtime, c.input(lawful)))
		}
	}
	qualAR18ParityCompare(t, setupCases, results)
	require.Equal(t, vmcommon.Ok, results[false][5].code, "the lawful callback is taken")

	// World 2: a candidate without an acknowledgement reader
	// (registrationCandidate.go:539-541), through the real contract.
	ownerCases := []qualAR18ParityCase{
		{name: "no acknowledgement reader: ordinary callback", point: "registrationCandidate.go:541",
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(bytes.Repeat([]byte{0x55}, 32), []byte{byte(vmcommon.Ok)})
			}},
		{name: "no acknowledgement reader: registry-shaped callback", point: "registrationCandidate.go:541",
			input: func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
				return qualAR18ParityCallback(registryDeltaSystemAddress(1), []byte{byte(vmcommon.Ok)}, []byte("TOKEN-abcdef"), ordinal)
			}},
	}
	results = map[bool][]qualAR18ParityResult{}
	for _, parent := range []bool{true, false} {
		r, store, _ := qualRegistrationCandidate(t, false, false)
		_, reads := r.writer.effects.(registryAcknowledger)
		require.False(t, reads, "no acknowledgement reader")
		var classifier vm.DRWATokenClassifier = r
		if parent {
			classifier = qualAR18ParentClassifier{r}
		}
		runtime := qualSystemSCNative(t, store, classifier).runtime
		for _, c := range ownerCases {
			results[parent] = append(results[parent], qualAR18ParityRun(t, diagnostics, runtime, c.input(nil)))
		}
	}
	qualAR18ParityCompare(t, ownerCases, results)

	// The non-owner store point (registrationCandidate.go:530-531) cannot be
	// reached through the contract: its context validates the classifier
	// against the store it executes on at construction
	// (vm/systemSmartContracts/eei.go:104) and refuses, identically for the
	// parent stand-in and the candidate. Its classification is covered by
	// TestQualAR18Q04ForeignAcknowledgmentClassification.
	r, _, _ := qualRegistrationCandidate(t, false, false)
	other := qualRegistrationStore(t, 0)
	parentErr := qualAR18ParentClassifier{r}.ValidateAccounts(other, other)
	candidateErr := r.ValidateAccounts(other, other)
	require.Error(t, candidateErr)
	require.Equal(t, candidateErr, parentErr)
}

func qualAR18ParityCompare(t *testing.T, cases []qualAR18ParityCase, results map[bool][]qualAR18ParityResult) {
	t.Helper()
	require.Len(t, results[true], len(cases))
	require.Len(t, results[false], len(cases))
	for i, c := range cases {
		parent, candidate := results[true][i], results[false][i]
		label := c.name + " (" + c.point + ")"
		require.NotEmpty(t, parent.serialized, label)
		require.True(t, bytes.Equal(parent.serialized, candidate.serialized), label+": byte-equal serialized VMOutput")
		require.Equal(t, parent.code, candidate.code, label)
		require.Equal(t, parent.gas, candidate.gas, label)
		require.Equal(t, parent.logs, candidate.logs, label+": logs of record")
		require.Equal(t, parent.err, candidate.err, label)
		require.Zero(t, parent.q04, label+": the parent path records nothing")
		if c.records {
			require.Equal(t, 1, candidate.q04, label+": one diagnostic")
		} else {
			require.Zero(t, candidate.q04, label+": foreign or taken, nothing recorded")
		}
	}
}

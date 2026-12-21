package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

// S3 (verification): a DRWA carrier callback that reaches the metachain with
// less gas than the reader's retained completion work must not set the
// vmContext's DRWA execution latch (drwaPublicCall.go UseGas(completion) ->
// retainDRWAExecutionError). The world is TestQualAR18AsyncCallbackLegRollbackFailure's:
// the metachain's real smart-contract processor v2, system VM and ESDT system
// contract, the real setup-phase origin and carrier funding. Every callback
// gas from 0 up to the full outcome+completion reserve is offered; the gas a
// callback carries is whatever the destination left, so this sweep covers any
// destination consumption, any user-sized destination work and any schedule
// change after funding (the reader charges the RETAINED completion).
func TestQualS3UnderfundedCarrierCallbackNeverLatches(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}})
	w := p.r.w
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	p.requireProcessorV2()
	legs := p.legs()
	require.Len(t, legs, 3)
	// The world's system VM context is wrapped by a prelude observer, so the
	// VM's DRWAExecutionError accessor cannot see the vmContext latch. Probe
	// the latch the way every later ESDT call meets it: a latched context
	// refuses any call with vm.ErrDRWAExecution before the contract runs
	// (drwaPublicCall.go executeWithDRWAErrorCheck).
	latch := s3LatchProbe{run: w.runtime}
	require.NoError(t, latch.DRWAExecutionError())

	price := sp238SPrices[SetupPhaseCarrierClass]
	full := price.Success + price.Completion
	side := &sp238SSetupMeta{t: t, ceb: p.ceb}
	callback := func(id uint32, gas uint64) *smartContractResult.SmartContractResult {
		leg := legs[id]
		parts := strings.Split(string(leg.Data), "@")
		require.Len(t, parts, 9)
		callID, e := hex.DecodeString(parts[6])
		require.NoError(t, e)
		callerCallID, e := hex.DecodeString(parts[7])
		require.NoError(t, e)
		call := vmcommon.OutputTransfer{Data: []byte(strings.Join(parts[:6], "@")), GasLimit: leg.GasLimit, Value: leg.Value,
			CallType: leg.CallType, SenderAddress: leg.SndAddr}
		shard := side.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), call) })
		data := "@" + hexEncode([]byte{byte(vmcommon.Ok)})
		for _, item := range shard.outputs[0].ReturnData {
			data += "@" + hexEncode(item)
		}
		withAsync, e := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), []byte(data),
			&vmcommon.AsyncArguments{CallID: callID, CallerCallID: callerCallID}, smartContract.NewArgumentParser().ParseArguments)
		require.NoError(t, e)
		return &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(id),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: w.tx.GasPrice,
			GasLimit: gas, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"), Data: withAsync}
	}
	record := func() *CarrierFundingState {
		leg, legErr := p.origin.admit(&vmcommon.VMOutput{}, p.token, "SETUP_READY_ACK")
		require.NoError(t, legErr)
		state, readErr := p.funding.Read(SetupPhaseCarrierClass, leg.effect)
		require.NoError(t, readErr)
		require.NotNil(t, state)
		return state
	}
	_, err = w.store.Commit()
	require.NoError(t, err)
	require.Equal(t, CarrierOpen, record().Phase)

	// Shard 0: every callback gas below the retained completion. The
	// processor returns no error, the latch stays clear, the leg stays open.
	gases := []uint64{0, 1, price.Completion / 2, price.Completion - 1}
	for _, gas := range gases {
		code, err = w.processor.ProcessSmartContractResult(callback(0, gas))
		t.Logf("callback gas=%d (completion=%d): code=%s err=%v", gas, price.Completion, code, err)
		require.NoError(t, err, "gas %d: no processor error, no node stop", gas)
		require.NoError(t, latch.DRWAExecutionError(), "gas %d: the DRWA execution latch is not set", gas)
		require.False(t, record().HasOutcome(0), "gas %d: an underfunded callback gives no outcome", gas)
	}

	// Exactly the completion and the full reserve: the leg gets its one outcome.
	code, err = w.processor.ProcessSmartContractResult(callback(0, price.Completion))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.NoError(t, latch.DRWAExecutionError())
	require.True(t, record().HasOutcome(0), "the retained completion is enough")
	for id := uint32(1); id < 3; id++ {
		code, err = w.processor.ProcessSmartContractResult(callback(id, full))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	require.Equal(t, CarrierTerminal, record().Phase)
	require.NoError(t, latch.DRWAExecutionError())
	_, err = w.store.Commit()
	require.NoError(t, err)
}

// S3: the funding owner's Outcome, which every completion-charging carrier
// reader except AdminEffect.Answer and RootGasPhaseAck uses (registry delta,
// setup phase, lifecycle seal, bootstrap state, activation state, emergency
// head), never returns a completion above the gas the callback provides.
type s3LatchProbe struct{ run vmcommon.VMExecutionHandler }

func (p s3LatchProbe) DRWAExecutionError() error {
	_, err := p.run.RunSmartContractCall(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Repeat([]byte{7}, 32), CallValue: big.NewInt(0), GasProvided: 1000,
		Arguments: [][]byte{[]byte("NONE-000000")}}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "getTokenProperties"})
	return err
}

func TestQualS3FundingOutcomeCompletionWithinProvided(t *testing.T) {
	for _, completion := range []uint64{1, 30, 1 << 20} {
		admitted := CarrierPrice{Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: completion}
		w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{SetupPhaseCarrierClass: admitted})
		effect := []byte("s3-effect")
		_, err := w.funding.Accept(SetupPhaseCarrierClass, effect, 1, ^uint64(0))
		require.NoError(t, err)
		// A schedule change between funding and callback: the callback is
		// still charged the RETAINED completion, never the new one.
		w.notifier.change(sp279Schedule(map[string]CarrierPrice{SetupPhaseCarrierClass: {Source: 100, Destination: 40,
			Success: 7, Refund: 9, Completion: completion * 4}}))
		for _, provided := range []uint64{0, 1, completion / 2, completion - 1, completion, completion + 1, completion * 2} {
			result, outcomeErr := w.funding.Outcome(SetupPhaseCarrierClass, effect, 0, provided)
			if outcomeErr != nil {
				require.ErrorIs(t, outcomeErr, ErrCarrierUnderfunded)
				require.Less(t, provided, completion, "only an underfunded callback is refused")
				continue
			}
			require.LessOrEqual(t, result.Completion, provided, "completion %d provided %d", completion, provided)
			if result.Applied {
				require.Equal(t, completion, result.Completion, "the retained entry, not the later schedule")
				require.Equal(t, provided-completion, result.Remaining)
			}
		}
	}
}

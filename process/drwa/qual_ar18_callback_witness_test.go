package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	logger "github.com/multiversx/mx-chain-logger-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

// SP2-21, Part A AR-18 Q01-Q04 on the asynchronous callback path. The world is
// TestQualSP238SOneRunFromTheDriverTransactionToCreditedShards's: the
// metachain's real smart-contract processor (version 2), system VM and ESDT
// system contract, the real setup-phase origin and carrier funding, and each
// shard's callback composed by the processor's own functions. Inert local
// fixture; no node, network or production change.
//
// The callback leg of shard 0 fails at its carrier outcome save and the
// processor's native undo of that callback fails in the real AccountsDB
// journal (rollback status on). Asserted: the processor returns the revert
// failure; the store retains it and refuses to commit; no outcome of either
// leg processed in the failed block survives the rebuild; the funding record is
// the committed one; the lawful callbacks then give each leg exactly one
// outcome and a repeated callback changes nothing.
func TestQualAR18AsyncCallbackLegRollbackFailure(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}})
	w := p.r.w
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	p.requireProcessorV2()
	legs := p.legs()
	require.Len(t, legs, 3)

	side := &sp238SSetupMeta{t: t, ceb: p.ceb}
	callbacks := make([]*smartContractResult.SmartContractResult, 3)
	for id := uint32(0); id < 3; id++ {
		leg := legs[id]
		require.Equal(t, vmData.AsynchronousCall, leg.CallType)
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
		callbacks[id] = &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(id),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: w.tx.GasPrice,
			GasLimit:   sp238SPrices[SetupPhaseCarrierClass].Success + sp238SPrices[SetupPhaseCarrierClass].Completion,
			PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"), Data: withAsync}
	}
	effect := func() *CarrierFundingState {
		leg, legErr := p.origin.admit(&vmcommon.VMOutput{}, p.token, "SETUP_READY_ACK")
		require.NoError(t, legErr)
		record, readErr := p.funding.Read(SetupPhaseCarrierClass, leg.effect)
		require.NoError(t, readErr)
		require.NotNil(t, record)
		return record
	}

	// The driver's block is committed: the effect is open with three legs.
	committedRoot, err := w.store.Commit()
	require.NoError(t, err)
	committedRoot = bytes.Clone(committedRoot)
	committed := effect()
	require.Equal(t, CarrierOpen, committed.Phase)
	adb, ok := w.store.qualNativeStore.AccountsAdapter.(*state.AccountsDB)
	require.True(t, ok)
	adb.EnforceRollbackFailure()
	commits := w.store.commits

	// Next block: shard 1's callback is lawful and gives its leg an outcome.
	code, err = w.processor.ProcessSmartContractResult(callbacks[1])
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.True(t, effect().HasOutcome(1))
	require.Positive(t, w.store.JournalLen())

	// Q04: the contract keeps the original cause of a refused DRWA carrier
	// callback as a drwa-q04 diagnostic (vm/systemSmartContracts/drwaPublicCall.go).
	diagnostics := &qualAR18LogLines{}
	require.NoError(t, logger.AddLogObserver(diagnostics, &logger.PlainFormatter{}))
	pattern := logger.GetLogLevelPattern()
	require.NoError(t, logger.SetLogLevel(pattern+",vm/systemsmartcontracts:DEBUG"))
	defer func() {
		require.NoError(t, logger.RemoveLogObserver(diagnostics))
		require.NoError(t, logger.SetLogLevel(pattern))
	}()

	// Shard 0's callback leg fails at its outcome save; the undo fails.
	original := errors.New("fixture callback-leg outcome save fault")
	undo := errors.New("fixture native journal undo fault")
	fired, undoCalls := 0, 0
	w.store.afterSave = func(account vmcommon.AccountHandler) error {
		if fired != 0 || !bytes.Equal(account.AddressBytes(), core.SystemAccountAddress) {
			return nil
		}
		fired++
		user := account.(state.UserAccountHandler)
		native := user.DataTrie().(state.DataTrie)
		user.SetDataTrie(&trieMock.TrieStub{
			RootCalled: native.RootHash,
			UpdateWithVersionCalled: func([]byte, []byte, core.TrieNodeVersion) error {
				undoCalls++
				return undo
			},
		})
		return original
	}
	code, err = w.processor.ProcessSmartContractResult(callbacks[0])
	w.store.afterSave = nil
	t.Logf("callback leg result: code=%s err=%v", code, err)
	require.Equal(t, 1, fired, "the injected fault is the callback leg's own outcome save")
	require.Error(t, err, "the processor does not continue after a failed undo")
	require.ErrorIs(t, err, undo, "Q04 revert cause")
	require.Positive(t, undoCalls)
	status := adb.RollbackFailure()
	require.ErrorIs(t, status, state.ErrRollbackFailed, "Q04 native store diagnostic")
	require.ErrorIs(t, status, undo)
	q04 := diagnostics.with("drwa-q04")
	require.Len(t, q04, 1, "Q04 original cause kept as a diagnostic")
	originalHash := sha256.Sum256([]byte(original.Error()))
	require.Contains(t, q04[0], fmt.Sprintf("cause = ErrSetupDriver; other{type=*errors.errorString len=%d sha256=%s}",
		len(original.Error()), hex.EncodeToString(originalHash[:8])), "the original cause by sentinel name, type, length and hash")
	require.NotContains(t, q04[0], original.Error(), "no free text")
	require.NotContains(t, q04[0], undo.Error())

	// Q02: the store refuses to make the failed block canonical.
	persisted, err := w.store.Commit()
	require.Nil(t, persisted)
	require.Same(t, status, err)
	require.Equal(t, commits+1, w.store.commits, "one refused commit attempt")

	// Q03: rebuild at the committed root; nothing of the failed block survives.
	require.NoError(t, w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(bytes.Clone(committedRoot))))
	require.NoError(t, adb.RollbackFailure())
	require.Zero(t, w.store.JournalLen())
	require.Equal(t, committed, effect(), "Q02 the funding record is the committed one: no leg outcome, no lost funding")

	// The lawful continuation: each leg gets exactly one outcome.
	for id := uint32(0); id < 3; id++ {
		code, err = w.processor.ProcessSmartContractResult(callbacks[id])
		require.NoError(t, err, "shard %d", id)
		require.Equal(t, vmcommon.Ok, code, "shard %d", id)
	}
	terminal := effect()
	require.Equal(t, CarrierTerminal, terminal.Phase)
	require.Equal(t, committed.Identity, terminal.Identity)
	require.Equal(t, committed.Price, terminal.Price)
	require.Equal(t, committed.Redrives, terminal.Redrives)
	_, _ = w.processor.ProcessSmartContractResult(callbacks[0])
	require.Equal(t, terminal, effect(), "a repeated callback gives no second outcome")
	require.Len(t, diagnostics.with("drwa-q04"), 1, "lawful and repeated callbacks record nothing")
	_, err = w.store.Commit()
	require.NoError(t, err)
}

type qualAR18LogLines struct {
	mut sync.Mutex
	buf bytes.Buffer
}

func (l *qualAR18LogLines) Write(p []byte) (int, error) {
	l.mut.Lock()
	defer l.mut.Unlock()
	return l.buf.Write(p)
}

func (l *qualAR18LogLines) with(tag string) []string {
	l.mut.Lock()
	defer l.mut.Unlock()
	var found []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, tag) {
			found = append(found, line)
		}
	}
	return found
}

// ForeignDRWARegistryAcknowledgment is derived from AcknowledgeDRWARegistryDelta:
// foreign exactly at its non-owner store check and its two
// ErrInvalidRegistryAcknowledgment points; every other refusal is DRWA's.
func TestQualAR18Q04ForeignAcknowledgmentClassification(t *testing.T) {
	r, _, _ := qualRegistrationCandidate(t, false, false)
	own := r.writer.state.accounts
	other := qualContainmentStore(t)
	var none *registrationCandidate
	require.True(t, none.ForeignDRWARegistryAcknowledgment(own, errors.New("any")))
	require.True(t, (&registrationCandidate{}).ForeignDRWARegistryAcknowledgment(own, errors.New("any")))
	require.True(t, r.ForeignDRWARegistryAcknowledgment(other, errors.New("any")), "not this candidate's store")
	require.True(t, r.ForeignDRWARegistryAcknowledgment(own, ErrInvalidRegistryAcknowledgment))
	require.True(t, r.ForeignDRWARegistryAcknowledgment(own, errors.Join(errors.New("wrapped"), ErrInvalidRegistryAcknowledgment)))
	for _, refusal := range []error{ErrRegistrationEffects, ErrSetupOrigin, ErrCarrierFunding, ErrCarrierUnderfunded, errors.New("native save fault")} {
		require.False(t, r.ForeignDRWARegistryAcknowledgment(own, refusal), refusal.Error())
	}
	// The sentinel names the diagnostic may record, by identity only.
	for _, sentinel := range drwaRefusalSentinels {
		name, known := r.DRWARefusalSentinel(sentinel.err)
		require.True(t, known, sentinel.name)
		require.Equal(t, sentinel.name, name)
	}
	_, known := r.DRWARefusalSentinel(errors.New(ErrSetupDriver.Error()))
	require.False(t, known, "the same text is not the sentinel")
	_, known = r.DRWARefusalSentinel(errors.Join(ErrSetupDriver))
	require.False(t, known, "a wrapper is walked by the contract, not named")

	// The real parser's refusal of an ordinary ESDT callback is foreign.
	ordinary := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{7}, 32), CallValue: big.NewInt(0),
		CallType: vmData.AsynchronousCallBack, Arguments: [][]byte{{0}}}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	_, err := r.AcknowledgeDRWARegistryDelta(own, ordinary)
	require.Error(t, err)
	require.True(t, r.ForeignDRWARegistryAcknowledgment(own, err))
}

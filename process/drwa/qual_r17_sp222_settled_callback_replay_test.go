package drwa

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic proof fixture as in the settlement tests. Actual source and
// destination account writers, native callback transport and metachain
// system-contract dispatch; no substitute acknowledgment reader.
func TestQualR17SP222SettledCallbackNativeReplay(t *testing.T) {
	price := sp238ERegistryDeltaPriced
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{
		Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Prices: &sp279PriceStub{price: price}, Limits: limits, RecordBytes: 4096,
	})
	require.NoError(t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{
		Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: 3, Limits: limits, RecordBytes: 4096,
	})
	require.NoError(t, err)
	require.NoError(t, r.w.candidate.writer.SetCarrierFunding(funding))
	require.NoError(t, r.w.candidate.writer.SetRegistrationEffects(effects))
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	meta := lanetE2EMetaOf(t, r.w)
	code, err := meta.process(r.w.tx, r.w.receipt)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	token := lanetE2EToken(t, r)
	var original *smartContractResult.SmartContractResult
	for _, handed := range lanetE2EHandedOf(t, meta.results()) {
		if handed.shard == 0 && handed.function == RegistryDeltaFunctionName {
			require.Nil(t, original)
			original = handed.scr
		}
	}
	require.NotNil(t, original)
	require.Equal(t, sp279Leg(price), original.GasLimit)
	member := registryDeltaEffect(token, 0)
	w := newRegistrySettlementWorld(t, true)

	// Use a real V2 processor over the very same store as the importer and
	// registry, with the hash function of the retained synthetic header fixture.
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	notifier := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(ec, notifier)
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	lock := &sync.RWMutex{}
	chain := &testscommon.ChainHandlerStub{}
	container, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPool(w.faults, qualNativeCreateMockGasScheduleNotifier(),
		qualNativeCreateDefaultVMConfig(), coord, lock, notifier, flags, chain, guarded)
	t.Cleanup(func() { require.NoError(t, container.Close()) })
	require.NoError(t, hook.GetBuiltinFunctionsContainer().Add(RegistryDeltaFunctionName, w.registry.DeltaFunction()))
	res, err := qualNativeCreateTxProcessorWithConfiguredVMs(w.faults, container, hook, postprocess.NewFeeAccumulator(),
		coord, ec, testscommon.GetDefaultRoundsConfig(), lock, pool, notifier, guarded,
		forking.NewGenericRoundNotifier(), chain, 0.5, func(a *scrCommon.ArgsNewSmartContractProcessor, _ *transaction.ArgsNewTxProcessor) error {
			a.Hasher = blake2b.NewBlake2b()
			return nil
		}, true)
	require.NoError(t, err)
	processor := res.NativeSC.(interface {
		ProcessSmartContractResult(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
	})
	forwarder := res.IntermediateTxProc.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	})
	deliver := func(scr *smartContractResult.SmartContractResult) *smartContractResult.SmartContractResult {
		t.Helper()
		before := len(forwarder.GetIntermediateTransactions())
		code, err := processor.ProcessSmartContractResult(scr)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		var callback *smartContractResult.SmartContractResult
		for _, result := range forwarder.GetIntermediateTransactions()[before:] {
			if result.GetRcvAddr() != nil && bytes.Equal(result.GetRcvAddr(), core.ESDTSCAddress) {
				s, ok := result.(*smartContractResult.SmartContractResult)
				if ok && s.CallType == vmData.AsynchronousCallBack {
					require.Nil(t, callback)
					callback = s
				}
			}
		}
		require.NotNil(t, callback, "the native result processor emitted the funded callback")
		return callback
	}

	b0, _ := w.deliverySCR(original, false)
	notifier.CheckEpoch(r.w.header)
	w.beginRegistry(b0)
	pendingCallback := deliver(original)
	w.status(string(token), true, false)
	w.commitRegistry(b0)
	// Pending callback is not a creditable member acknowledgment.
	code, err = meta.callback(pendingCallback)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	record, err := funding.Read(RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	require.False(t, record.HasOutcome(0))

	// Carry the origin's execution result and then its two proofed descendants.
	h := w.next(true)
	w.beginRegistry(h)
	w.commitRegistry(h)
	m := w.meta([]data.HeaderHandler{h}, []data.HeaderHandler{b0})
	for _, ref := range [][]byte{m, w.meta(nil, nil), w.meta(nil, nil)} {
		b := w.next(false, ref)
		w.beginRegistry(b)
		w.commitRegistry(b)
	}
	w.status(string(token), true, true)

	// The existing source owner's paid redrive supplies the retained leg.
	call := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	remaining, err := effects.Redrive(call, token, 0, price.Source+sp279Leg(price))
	require.NoError(t, err)
	require.Zero(t, remaining)
	transfer := sp279Deltas(t, call)[0]
	retry := &smartContractResult.SmartContractResult{
		SndAddr: transfer.SenderAddress, RcvAddr: registryDeltaSystemAddress(0), Value: big.NewInt(0),
		CallType: transfer.CallType, GasLimit: transfer.GasLimit, GasPrice: original.GasPrice,
		Data: append(append(bytes.Clone(transfer.Data), transfer.AsyncData...), '@'),
	}
	b1, _ := w.deliverySCR(retry, false)
	w.beginRegistry(b1)
	settledCallback := deliver(retry)
	w.status(string(token), true, true)
	w.commitRegistry(b1)
	require.Equal(t, price.Success+price.Completion, settledCallback.GasLimit)
	code, err = meta.callback(settledCallback)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	applied, err := funding.Read(RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	require.True(t, applied.HasOutcome(0), "native system-contract dispatch credited the settled leg")
	require.False(t, applied.HasOutcome(1))
	require.False(t, applied.HasOutcome(2))

	// Replay scope (Architecture v4.2.8 L10561: use the supported upstream
	// journal, commit and pending-result lifecycle). Exactly-once binds the
	// DRWA effect: the DRWA-owned accounts and keys stay byte-identical. The
	// native processor's own per-SCR writes are upstream behaviour: upstream
	// never executes one SCR hash twice, because a fully processed miniblock is
	// skipped (process/coordinator/process.go:647) and a repeated tx hash in a
	// block body is refused (process/block/baseProcess.go:1635). Those writes
	// are the four ESDT system SC account saves of processV2.go:363 (via :902),
	// :2190 (:2936), :2285 (:2329, gas refund to developer reward) and :596
	// (:694, :719, updateDeveloperRewards).
	userAccount := func(address []byte) state.UserAccountHandler {
		t.Helper()
		account, err := r.w.store.GetExistingAccount(address)
		require.NoError(t, err)
		user, ok := account.(state.UserAccountHandler)
		require.True(t, ok)
		return user
	}
	root, err := r.w.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := r.w.store.JournalLen()
	drwaRoot := bytes.Clone(userAccount(core.SystemAccountAddress).GetRootHash())
	esdtBefore := userAccount(core.ESDTSCAddress)
	esdtDataRoot, esdtReward := bytes.Clone(esdtBefore.GetRootHash()), new(big.Int).Set(esdtBefore.GetDeveloperReward())
	// The settled leg pays no second completion (CarrierFunding.Outcome), so
	// the main contract uses no gas: upstream adds no developer reward for use
	// and refunds the callback's whole gas to the in-shard contract receiver as
	// developer reward (addGasRefundIfInShard).
	expectedReward := new(big.Int).Mul(new(big.Int).SetUint64(settledCallback.GasLimit), new(big.Int).SetUint64(settledCallback.GasPrice))
	// The exact expected state: only that developer reward added to the ESDT
	// system SC account, built on the native store and reverted.
	esdtExpected := userAccount(core.ESDTSCAddress)
	esdtExpected.AddToDeveloperReward(expectedReward)
	require.NoError(t, r.w.store.SaveAccount(esdtExpected))
	expectedRoot, err := r.w.store.RootHash()
	require.NoError(t, err)
	expectedRoot = bytes.Clone(expectedRoot)
	require.NoError(t, r.w.store.RevertToSnapshot(journal))
	reverted, err := r.w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, reverted)
	require.NotEqual(t, root, expectedRoot)

	code, err = meta.callback(settledCallback)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	afterRoot, err := r.w.store.RootHash()
	require.NoError(t, err)
	after, err := funding.Read(RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	assert.Equal(t, applied, after, "no second settled credit")
	assert.Equal(t, drwaRoot, userAccount(core.SystemAccountAddress).GetRootHash(), "no DRWA key of the system account is written")
	esdtAfter := userAccount(core.ESDTSCAddress)
	assert.Equal(t, esdtDataRoot, esdtAfter.GetRootHash(), "no ESDT system SC storage is written")
	assert.Equal(t, expectedReward, new(big.Int).Sub(esdtAfter.GetDeveloperReward(), esdtReward), "only the upstream refund and developer reward")
	assert.Equal(t, expectedRoot, afterRoot, "the only state change is the upstream ESDT system SC developer reward")
	assert.Equal(t, journal+4, r.w.store.JournalLen(), "only the four upstream ESDT system SC account saves are journaled")
}

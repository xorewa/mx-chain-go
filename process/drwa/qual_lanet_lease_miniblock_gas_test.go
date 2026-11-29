package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The second vm.ErrDRWAExecution case of the third level (DEFECTS 24a), and
// one level up on the validator's side.
//
// A registration whose gas passes the fee check but leaves too little for its
// carriers: the registry delta is funded from the creator's output
// (registryRegistration.go L232, available = output.GasRemaining); an
// underfunded registration is refused there with ErrCarrierUnderfunded
// (carrierFunding.go L216-217), and the lease wraps the operation's error in
// vm.ErrDRWAExecution (registrationCandidate.go L784-785).
//
// The world funds its registrations with Lane E's synthetic price of the class
// (sp279Delta, qual_sp279_registry_carrier_test.go L24). The carriers' total is
// Source + legs x (Destination + max(Success, Refund) + Completion)
// = 4000 + 3 x (0 + 9000 + 51000) = 184000 (carrierFunding.go L193-219; legs
// is the metachain coordinator's three shards, registryRegistration.go L165).
// The gas the system contract receives is the gas limit less the data's gas,
// ComputeGasLimit(tx) = 5439 for this registration's 5438 data bytes
// (processorV2/vmInputV2.go L58-73). lanetGasThreshold is the smallest gas
// limit the registration is accepted with in this world: 184000 + 5439 + 10,
// so the creation leaves the funding owner all but 10 units of what the
// contract receives. That 10 is measured (the threshold), not read.
const (
	lanetCarrierTotal = uint64(184000)
	lanetDataGas      = uint64(5439)
	lanetGasThreshold = uint64(189449)
)

// lanetFundRegistrations installs a carrier funding owner over the world's
// store on the registration candidate's writer.
func lanetFundRegistrations(t *testing.T, b *lanetBlock) {
	t.Helper()
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{RegistryDeltaCarrierClass: sp279Delta})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: b.bw.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: integrationtests.TestHasher,
		Block: &sp223Block{epoch: b.bw.w.header.Epoch, hash: []byte("block"), header: []byte("header")}, Prices: prices, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, b.r.w.candidate.writer.SetCarrierFunding(funding))
}

// lanetGasBlockNew is the miniblock: a registration refused as a user error,
// a funded registration with gas units of gas, and the ordinary
// transferOwnership. The world's one intent is still open when the second
// registration runs, as the refused one does not consume it; an accepted
// registration before it would consume the only intent.
func lanetGasBlockNew(t *testing.T, gas uint64) *lanetBlock {
	t.Helper()
	return lanetBlockBuild(t, func(b *lanetBlock) {
		lanetFundRegistrations(t, b)
		r, bw := b.r, b.bw
		twoCertificates := qualRecordFrame(r.certificates.admission, r.certificates.possession)
		tx, receipt, hash := bw.sign(lanetRegistrationData(r, twoCertificates), big.NewInt(1000), 60000000, 0, false)
		b.entries = append(b.entries, lanetBlockEntry{"1 registration refused (a frame of two certificates)", tx, receipt, hash})
		tx, receipt, hash = bw.sign(lanetRegistrationData(r, nil), big.NewInt(1000), gas, 1, false)
		b.entries = append(b.entries, lanetBlockEntry{fmt.Sprintf("2 funded registration, gas limit %d", gas), tx, receipt, hash})
	})
}

// lanetLatch is the System VM's retained DRWA failure: the status the block
// processor consults before a block, at commit and at CreateBlock
// (baseProcess.go drwaExecutionError L937-961), which requests a node stop
// when it is vm.ErrDRWAExecution.
func lanetLatch(t *testing.T, b *lanetBlock) string {
	t.Helper()
	status, ok := b.bw.w.runtime.(interface{ DRWAExecutionError() error })
	if !ok {
		return "runtime exposes no DRWA status"
	}
	err := status.DRWAExecutionError()
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, vm.ErrDRWAExecution):
		return "ErrDRWAExecution: " + err.Error()
	default:
		return "other: " + err.Error()
	}
}

// lanetOwner reads the owner of the ordinary transaction's token.
func lanetOwner(t *testing.T, b *lanetBlock) string {
	t.Helper()
	account, err := b.bw.w.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte("AAA-abcdef"))
	require.NoError(t, err)
	native := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, raw))
	switch {
	case bytes.Equal(native.OwnerAddress, b.bw.w.tx.SndAddr):
		return "sender (unchanged)"
	case bytes.Equal(native.OwnerAddress, bytes.Repeat([]byte{2}, 32)):
		return "successor (transferOwnership executed)"
	default:
		return hex.EncodeToString(native.OwnerAddress)
	}
}

// The data gas of the registration and the carriers' total the threshold
// derivation uses.
func TestQualLanetLeaseRegistrationDataGas(t *testing.T) {
	b := lanetGasBlockNew(t, 60000000)
	meta := lanetMetaOf(t, b.bw.w)
	payload := lanetRegistrationData(b.r, nil)
	require.Len(t, payload, 5438)
	require.Equal(t, lanetDataGas, meta.econ.ComputeGasLimit(&nativeTx.Transaction{Data: payload, GasLimit: 60000000}))
	require.Equal(t, lanetCarrierTotal, sp279Total(sp279Delta, 3))
	require.Equal(t, lanetGasThreshold, lanetCarrierTotal+lanetDataGas+10)
}

// The miniblock with the underfunded registration (one unit under the
// threshold) and its control at the threshold; each run twice, the second
// after the accounts are reverted to the state before the miniblock.
func TestQualLanetLeaseMiniBlockWithAnUnderfundedRegistration(t *testing.T) {
	for _, gas := range []uint64{lanetGasThreshold - 1, lanetGasThreshold} {
		t.Run(fmt.Sprintf("gas_%d", gas), func(t *testing.T) {
			b := lanetGasBlockNew(t, gas)
			snapshot := b.bw.w.store.JournalLen()
			first := b.run(t, 1)
			lanetBlockLog(t, fmt.Sprintf("gas_%d", gas), first)
			t.Logf("LANETBLOCK gas_%d attempt 1 system VM latch: %s", gas, lanetLatch(t, b))
			require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
			second := b.run(t, 2)
			lanetBlockLog(t, fmt.Sprintf("gas_%d", gas), second)
			t.Logf("LANETBLOCK gas_%d attempt 2 system VM latch: %s", gas, lanetLatch(t, b))
			for _, r := range []*lanetBlockResult{first, second} {
				require.Zero(t, r.ProcessedTxs, "attempt %d", r.Attempt)
				require.False(t, r.Bool, "attempt %d", r.Attempt)
				if gas < lanetGasThreshold {
					// One unit under (DEFECTS 24a corrected): the endpoint
					// refuses the registration before its creator runs, from
					// the funding owner's read-only quote; it is a failed
					// transaction of the miniblock, nothing of it stays, and
					// the ordinary transaction after it executes. Before the
					// correction the call returned vm.ErrDRWAExecution
					// wrapping ErrCarrierUnderfunded with index -1 and the
					// ordinary transaction did not execute.
					require.False(t, r.IsDRWA, "attempt %d", r.Attempt)
					require.Empty(t, r.Err, "attempt %d", r.Attempt)
					require.False(t, strings.Contains(r.Err, ErrCarrierUnderfunded.Error()), "attempt %d", r.Attempt)
					require.Equal(t, 2, r.Index, "attempt %d: every transaction processed", r.Attempt)
					require.Equal(t, "OPEN", r.IntentStatus, "attempt %d", r.Attempt)
					require.Zero(t, r.RegistryCount, "attempt %d", r.Attempt)
					require.Equal(t, "successor (transferOwnership executed)", r.AAAOwner, "attempt %d: the ordinary transaction executed", r.Attempt)
				} else {
					// At the threshold: every transaction processed, the
					// registration accepted and the ordinary transaction
					// executed.
					require.Empty(t, r.Err, "attempt %d", r.Attempt)
					require.Equal(t, 2, r.Index, "attempt %d", r.Attempt)
					require.Equal(t, "CONSUMED", r.IntentStatus, "attempt %d", r.Attempt)
					require.EqualValues(t, 1, r.RegistryCount, "attempt %d", r.Attempt)
					require.Equal(t, "successor (transferOwnership executed)", r.AAAOwner, "attempt %d", r.Attempt)
				}
			}
			require.Equal(t, first.Err, second.Err)
		})
	}
}

// lanetValidatorResult is what the validator's preprocessor call did.
type lanetValidatorResult struct {
	Err           string
	IsDRWA        bool
	IntentStatus  string
	RegistryCount uint64
	AAAOwner      string
	Latch         string
}

// lanetValidate is the validator's side, one level above ProcessMiniBlock:
// the metachain transactions preprocessor's ProcessBlockTransactions over the
// block body with the miniblock (transactions.go L319-334, processTxsToMe
// L536-671), as the transaction coordinator's processMiniBlocksToMe calls it
// for a destination-me miniblock (coordinator/process.go L558).
func lanetValidate(t *testing.T, b *lanetBlock) *lanetValidatorResult {
	t.Helper()
	p, ok := b.preprocess.(interface {
		RequestBlockTransactions(*block.Body) int
		ProcessBlockTransactions(data.HeaderHandler, *block.Body, func() bool) error
	})
	require.True(t, ok)
	body := &block.Body{MiniBlocks: []*block.MiniBlock{b.mb}}
	require.Zero(t, p.RequestBlockTransactions(body), "every transaction of the miniblock is in the pool")
	b.metaNotifier()
	err := p.ProcessBlockTransactions(b.bw.w.header, body, func() bool { return true })
	return &lanetValidatorResult{Err: lanetErr(err), IsDRWA: err != nil && errors.Is(err, vm.ErrDRWAExecution), IntentStatus: b.r.status(),
		RegistryCount: b.r.count(), AAAOwner: lanetOwner(t, b), Latch: lanetLatch(t, b)}
}

func TestQualLanetLeaseValidatorProcessBlockTransactions(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T) *lanetBlock
		// What the processor did, as measured on this commit's base.
		want lanetValidatorResult
	}{
		// The relayed registration (DEFECTS 24a corrected): a failed
		// transaction of the block; the block is processed and the ordinary
		// transaction after it executes. Before the correction the call
		// returned vm.ErrDRWAExecution and the ordinary transaction did not
		// execute.
		{"relayed", func(t *testing.T) *lanetBlock { return lanetBlockNew(t, "relayed") },
			lanetValidatorResult{IntentStatus: "CONSUMED", RegistryCount: 1, AAAOwner: "successor (transferOwnership executed)", Latch: "none"}},
		// The underfunded registration (DEFECTS 24a corrected): a failed
		// transaction of the block, nothing of it stays, the ordinary
		// transaction after it executes. Before the correction the call
		// returned vm.ErrDRWAExecution wrapping ErrCarrierUnderfunded.
		{"underfunded", func(t *testing.T) *lanetBlock { return lanetGasBlockNew(t, lanetGasThreshold-1) },
			lanetValidatorResult{IntentStatus: "OPEN", RegistryCount: 0, AAAOwner: "successor (transferOwnership executed)", Latch: "none"}},
		// The control: every transaction processed.
		{"none", func(t *testing.T) *lanetBlock { return lanetBlockNew(t, "none") },
			lanetValidatorResult{IntentStatus: "CONSUMED", RegistryCount: 1, AAAOwner: "successor (transferOwnership executed)", Latch: "none"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := c.build(t)
			r := lanetValidate(t, b)
			t.Logf("LANETVALIDATE %s %+v", c.name, *r)
			require.Equal(t, c.want, *r)
		})
	}
}

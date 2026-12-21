package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Round 56 reconcile, class 1 (EMSEL E3 narrowing carried onto
// directFTTerminalCandidate): a direct-FT terminal name claims an incoming
// result only when this shard holds the source receipt of its original with
// the terminal slot reserved. The receipt is committed shard state, so every
// node decides the same: an ordered-batch receipt (slot not reserved) or a
// receipt that does not decode is a deterministic cause and takes the
// ordinary path, never vm.ErrDRWAExecution (error class rules r1 §1.1, §1.2
// rule P). A failed store read stays node-local.

// laneIOrdinaryContract is an ordinary smart-contract address (the VM type
// prefix of core.IsSmartContractAddress), never a system account.
func laneIOrdinaryContract(shard byte) []byte {
	address := make([]byte, len(core.SystemAccountAddress))
	address[8], address[9] = 5, 0
	address[len(address)-1] = shard
	return address
}

// laneIWriteSourceReceipt retains raw under original's receipt key (TEST
// ONLY direct write of the record the source original's journal writes).
func laneIWriteSourceReceipt(t *testing.T, owner *NativeDirectHolderOwner, raw, original []byte) {
	t.Helper()
	codec := owner.args.Setup.codec
	key, err := sourceReceiptKey(codec, original)
	require.NoError(t, err)
	handler, err := codec.state.accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
	require.NoError(t, err)
	account := handler.(state.UserAccountHandler)
	require.NoError(t, account.SaveKeyValue(key, raw))
	require.NoError(t, codec.state.accounts.SaveAccount(account))
}

func TestQualLaneITerminalNameSelectsOnlyAReservedTerminalSlot(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, real *NativeDirectHolderOwner, tx *nativeTx.Transaction,
		auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) {
		local, _ := claudeCovForeignAndLocalSCRAddresses(t, real)
		codec := real.args.Setup.codec
		contract := laneIOrdinaryContract(byte(1 - real.args.Setup.args.Coordinator.SelfId()))
		original := codec.hasher.Compute("TEST ONLY lane I terminal original")
		terminal := func(name string, originalHash []byte) *smartContractResult.SmartContractResult {
			return &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(contract), RcvAddr: bytes.Clone(local),
				CallType: vmData.DirectCall, Value: big.NewInt(0), GasLimit: 1, GasPrice: 1,
				OriginalTxHash: bytes.Clone(originalHash), PrevTxHash: bytes.Clone(originalHash), Data: []byte(name + "@01")}
		}
		ordinary := func(label string, scr *smartContractResult.SmartContractResult) {
			t.Helper()
			claimed, err := real.CheckIncomingValueSCR(scr, nil)
			require.NoError(t, err, label)
			require.False(t, claimed, label)
		}
		names := []string{directFTSettlementResult, directFTRefundResult}
		accounts := codec.state.accounts
		snapshot := accounts.JournalLen()
		for _, name := range names {
			ordinary(name+": no receipt", terminal(name, original))
			ordinary(name+": no original", terminal(name, nil))
		}

		// The ordered-batch writer records TerminalSlotReserved = false
		// (recordPendingSourceReceipt, b.identity.class == directFTKind).
		receipt := SourceReceipt{OriginalHash: original, Payer: bytes.Clone(local),
			RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Outcome: SourceReceiptPending}
		raw, err := encodeSourceReceipt(codec, receipt)
		require.NoError(t, err)
		laneIWriteSourceReceipt(t, real, raw, original)
		for _, name := range names {
			ordinary(name+": ordered-batch receipt", terminal(name, original))
		}

		// Committed bytes that do not decode as a receipt are the same on
		// every node: the ordinary path, not a node-local stop.
		for _, corrupt := range [][]byte{[]byte("TEST ONLY corrupt"), {1}, raw[:len(raw)-1]} {
			laneIWriteSourceReceipt(t, real, corrupt, original)
			for _, name := range names {
				ordinary(name+": undecodable receipt", terminal(name, original))
			}
		}
		// A receipt of another original is not this result's original.
		other := codec.hasher.Compute("TEST ONLY lane I another original")
		receipt.OriginalHash, receipt.TerminalSlotReserved = other, true
		raw, err = encodeSourceReceipt(codec, receipt)
		require.NoError(t, err)
		laneIWriteSourceReceipt(t, real, raw, original)
		ordinary("receipt naming another original", terminal(directFTSettlementResult, original))

		// The direct-FT source original reserves the slot: claimed, and the
		// result stays with DRWA (today's terminal owner behaviour).
		receipt.OriginalHash = original
		raw, err = encodeSourceReceipt(codec, receipt)
		require.NoError(t, err)
		laneIWriteSourceReceipt(t, real, raw, original)
		for _, name := range names {
			claimed, err := real.CheckIncomingValueSCR(terminal(name, original), nil)
			require.True(t, claimed, name)
			require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
		}

		// The answer follows the accounts journal only.
		require.NoError(t, accounts.RevertToSnapshot(snapshot))
		ordinary("after revert", terminal(directFTSettlementResult, original))
	})
}

// The selection reads only the committed system account: an absent account
// is no receipt, a failed store read is node-local, and an undecodable
// receipt is the ordinary path.
func TestQualLaneITerminalReceiptReadClasses(t *testing.T) {
	hasher := sha256.NewSha256()
	original := hasher.Compute("TEST ONLY lane I fault original")
	codec := &registrationRecords{hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 1 << 20}
	owner := func(accounts *stateMock.AccountsStub) *NativeDirectHolderOwner {
		codec.state = &protectedState{accounts: accounts}
		return &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: &SetupShard{codec: codec}}}
	}
	withValue := func(value []byte, err error) *stateMock.AccountsStub {
		return &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.UserAccountStub{Address: bytes.Clone(core.SystemAccountAddress),
				GetRootHashCalled:   func() []byte { return []byte("TEST ONLY committed root") },
				RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return value, 0, err }}, nil
		}}
	}
	scr := &smartContractResult.SmartContractResult{OriginalTxHash: original, Data: []byte(directFTRefundResult + "@01")}

	claimed, err := owner(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return nil, state.ErrAccNotFound
	}}).CheckIncomingValueSCR(scr, nil)
	require.NoError(t, err)
	require.False(t, claimed)

	fault := core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
	claimed, err = owner(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return nil, fault
	}}).CheckIncomingValueSCR(scr, nil)
	require.True(t, claimed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	claimed, err = owner(withValue(nil, fault)).CheckIncomingValueSCR(scr, nil)
	require.True(t, claimed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, fault)

	claimed, err = owner(withValue([]byte("TEST ONLY corrupt"), nil)).CheckIncomingValueSCR(scr, nil)
	require.NoError(t, err)
	require.False(t, claimed)

	reserved, err := encodeSourceReceipt(codec, SourceReceipt{OriginalHash: original, Payer: bytes.Repeat([]byte{7}, len(core.SystemAccountAddress)),
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), TerminalSlotReserved: true, Outcome: SourceReceiptPending})
	require.NoError(t, err)
	claimed, err = owner(withValue(reserved, nil)).CheckIncomingValueSCR(scr, nil)
	require.True(t, claimed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

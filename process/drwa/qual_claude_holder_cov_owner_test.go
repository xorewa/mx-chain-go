package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// claudeCovRelayedOriginal runs the real signed, guarded-free V3 relayed
// regulated-FT original of the standing native fixture through the real
// transaction processor, and calls battery from inside the installed value
// owner's execution of that original with its real owner, transaction,
// authentication and VM input. The original then continues to its documented
// refusal. Every probe of battery is read-only or rolls its own journal back.
func claudeCovRelayedOriginal(t *testing.T, battery func(t *testing.T, w *qualAR18RelayWorld, owner *NativeDirectHolderOwner,
	tx *nativeTx.Transaction, auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput)) {
	t.Helper()
	var world *qualAR18RelayWorld
	calls := 0
	qualAR18RelaySeam = &qualAR18RelayHook{
		execute: func(real *NativeDirectHolderOwner, tx *nativeTx.Transaction, auth *nativeValidation.LeaseOriginalAuthentication,
			input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			calls++
			battery(t, world, real, tx, auth, input)
			return real.ExecuteOriginal(tx, auth, input)
		},
		run: func(t *testing.T, w *qualAR18RelayWorld) {
			world = w
			code, err := w.process(w.tx)
			require.Error(t, err)
			require.Equal(t, vmcommon.UserError, code, "the real original still ends in its documented refusal")
		},
	}
	defer func() { qualAR18RelaySeam = nil }()
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, true, qualValueLocalFT, false)
	require.Equal(t, 1, calls)
}

func TestY04IncomingValueHashFailureKeepsCause(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, owner *NativeDirectHolderOwner,
		_ *nativeTx.Transaction, _ *nativeValidation.LeaseOriginalAuthentication, _ *vmcommon.ContractCallInput) {
		local, remote := claudeCovForeignAndLocalSCRAddresses(t, owner)
		scr := &smartContractResult.SmartContractResult{Value: new(big.Int), SndAddr: bytes.Clone(remote), RcvAddr: bytes.Clone(local),
			Data: []byte(fmt.Sprintf("ESDTTransfer@%x@04", w.token)), CallType: vmData.DirectCall, GasLimit: 1, GasPrice: 1}
		hash, err := core.CalculateHash(owner.args.Source.ProtoMarshalizer, owner.args.Source.Hasher, scr)
		require.NoError(t, err)
		cause := errors.New("synthetic original SCR serialization failure")
		original := owner.args.Source.ProtoMarshalizer
		owner.args.Source.ProtoMarshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
			return nil, vm.DRWALocalRecordFault("synthetic SCR hash", cause)
		}}
		defer func() { owner.args.Source.ProtoMarshalizer = original }()
		claimed, got := owner.CheckIncomingValueSCR(scr, hash)
		require.True(t, claimed, "the regulated SCR remains claimed and cannot enter ordinary processing")
		require.ErrorIs(t, got, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	})
}

func TestY04IncomingValueClassificationPendingDoesNotStopNode(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, owner *NativeDirectHolderOwner,
		_ *nativeTx.Transaction, _ *nativeValidation.LeaseOriginalAuthentication, _ *vmcommon.ContractCallInput) {
		local, remote := claudeCovForeignAndLocalSCRAddresses(t, owner)
		scr := &smartContractResult.SmartContractResult{Value: new(big.Int), SndAddr: bytes.Clone(remote), RcvAddr: bytes.Clone(local),
			Data: []byte(fmt.Sprintf("ESDTTransfer@%x@04", w.token)), CallType: vmData.DirectCall, GasLimit: 1, GasPrice: 1}
		hash, err := core.CalculateHash(owner.args.Source.ProtoMarshalizer, owner.args.Source.Hasher, scr)
		require.NoError(t, err)
		cause := NativeWorkPending(ErrClassificationUnresolved)
		previous := owner.args.Classifier.source
		owner.args.Classifier.source = &sp247Host{t: t, classifyErr: cause}
		defer func() { owner.args.Classifier.source = previous }()
		claimed, got := owner.CheckIncomingValueSCR(scr, hash)
		require.True(t, claimed, "the native-shaped SCR cannot take the ordinary path")
		require.ErrorIs(t, got, ErrClassificationUnresolved)
		require.ErrorIs(t, got, vm.ErrDRWANativeWorkPending)
		require.Same(t, cause, got, "pending classification must be returned without a local-record wrapper")
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
	})
}

func claudeCovCloneTx(tx *nativeTx.Transaction, mutate func(*nativeTx.Transaction)) *nativeTx.Transaction {
	c := *tx
	c.Value = new(big.Int).Set(tx.Value)
	c.SndAddr, c.RcvAddr = bytes.Clone(tx.SndAddr), bytes.Clone(tx.RcvAddr)
	c.RelayerAddr, c.RelayerSignature = bytes.Clone(tx.RelayerAddr), bytes.Clone(tx.RelayerSignature)
	c.Data = bytes.Clone(tx.Data)
	mutate(&c)
	return &c
}

// SelectOriginal / selectedOriginal never grant permission: any shape other
// than a plain classified regulated transfer keeps the public native guard.
func TestQualClaudeCovNativeOwnerSelectionRefusals(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, real *NativeDirectHolderOwner, tx *nativeTx.Transaction,
		auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) {
		token := fmt.Sprintf("%x", w.token)
		// Control: the real original is selected, with its token, function and parsed arguments.
		selected, err := real.selectedOriginal(tx)
		require.NoError(t, err)
		require.True(t, real.SelectOriginal(tx))
		require.Equal(t, core.BuiltInFunctionESDTTransfer, selected.function)
		require.Equal(t, w.token, selected.token)
		require.Equal(t, tx.RcvAddr, selected.destination)
		require.Equal(t, [][]byte{w.token, {4}}, selected.arguments)
		require.NotNil(t, selected.header)
		other := fmt.Sprintf("%x", []byte("OTHER-abcdef"))
		scAddress := append(make([]byte, 8), bytes.Repeat([]byte{7}, len(tx.SndAddr)-8)...)

		refuse := func(name string, bad *nativeTx.Transaction) {
			t.Helper()
			got, err := real.selectedOriginal(bad)
			require.Error(t, err, name)
			require.Empty(t, got.token, name)
			require.Nil(t, got.header, name)
			require.False(t, real.SelectOriginal(bad), name)
		}
		refuse("nil", nil)
		refuse("value", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Value = big.NewInt(1) }))
		refuse("nil value", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Value = nil }))
		refuse("relayer without signature", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.RelayerSignature = nil }))
		refuse("signature without relayer", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.RelayerAddr = nil }))
		refuse("sender width", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.SndAddr = c.SndAddr[1:] }))
		refuse("smart contract sender", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.SndAddr = scAddress }))
		refuse("system sender", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.SndAddr = bytes.Clone(core.SystemAccountAddress) }))
		refuse("receiver width", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.RcvAddr = c.RcvAddr[1:] }))
		refuse("unparsable call data", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Data = []byte("ESDTTransfer@zz@04") }))
		refuse("not a transfer", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Data = []byte("claimRewards") }))
		refuse("transfer with a call", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
			c.Data = []byte("ESDTTransfer@" + token + "@04@6d79466e")
		}))
		refuse("transfer to a smart contract", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.RcvAddr = scAddress }))
		refuse("transfer to the system account", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.RcvAddr = bytes.Clone(core.SystemAccountAddress) }))
		refuse("NFT transfer to another account", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
			c.Data = []byte(fmt.Sprintf("ESDTNFTTransfer@%s@01@04@%x", token, c.RcvAddr))
		}))
		refuse("transfer of an unregulated token", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Data = []byte("ESDTTransfer@" + other + "@04") }))
		refuse("native EGLD identifier", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
			c.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@04", []byte(vmcommon.EGLDIdentifier)))
		}))
		refuse("malformed token identifier", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) { c.Data = []byte("ESDTTransfer@4142@04") }))

		// A self-addressed multi transfer of the regulated token is selected as a batch.
		batch := claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
			c.RcvAddr = bytes.Clone(c.SndAddr)
			c.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%s@00@04", tx.RcvAddr, token))
		})
		chosen, err := real.selectedOriginal(batch)
		require.NoError(t, err)
		require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, chosen.function)
		require.Equal(t, w.token, chosen.token)

		// Only the native EGLD identifier in a batch carries no regulated token.
		refuse("batch of EGLD only", claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
			c.RcvAddr = bytes.Clone(c.SndAddr)
			c.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%x@00@04", tx.RcvAddr, []byte(vmcommon.EGLDIdentifier)))
		}))
		// An EGLD leg beside the one regulated token does not change the selected
		// token; the same regulated token in two legs is still one token.
		for name, data := range map[string]string{
			"EGLD and regulated":  fmt.Sprintf("MultiESDTNFTTransfer@%x@02@%x@00@04@%s@00@04", tx.RcvAddr, []byte(vmcommon.EGLDIdentifier), token),
			"regulated twice":     fmt.Sprintf("MultiESDTNFTTransfer@%x@02@%s@00@04@%s@00@05", tx.RcvAddr, token, token),
			"regulated and other": fmt.Sprintf("MultiESDTNFTTransfer@%x@02@%s@00@04@%x@00@05", tx.RcvAddr, token, []byte("OTHER-abcdef")),
		} {
			mixed := claudeCovCloneTx(tx, func(c *nativeTx.Transaction) {
				c.RcvAddr = bytes.Clone(c.SndAddr)
				c.Data = []byte(data)
			})
			chosen, err := real.selectedOriginal(mixed)
			require.NoError(t, err, name)
			require.Equal(t, w.token, chosen.token, name)
			require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, chosen.function, name)
		}

		// The evaluated header time is the installed source's; an unavailable or
		// unresolved header never selects the owner.
		savedSource := real.args.Setup.source
		real.args.Setup.source = &claudeCovHeaderSource{HeaderTimeSource: savedSource, err: errDirectHolderRoute}
		refuse("header time unavailable", tx)
		real.args.Setup.source = &claudeCovHeaderSource{HeaderTimeSource: savedSource, header: &HeaderTimeContext{}}
		refuse("header coordinates unresolved", tx)
		real.args.Setup.source = savedSource

		// Selection is by the installed activation predicate and the native container only.
		saved := real.args
		real.args.EnforcedAt = func(uint32, uint64) bool { return false }
		refuse("not enforced", tx)
		real.args = saved
		real.args.NativeContainer = builtInFunctions.NewBuiltInFunctionContainer()
		refuse("no native function", tx)
		real.args = saved
		var nilOwner *NativeDirectHolderOwner
		require.True(t, nilOwner.IsInterfaceNil())
		require.False(t, real.IsInterfaceNil())
		_, err = nilOwner.selectedOriginal(tx)
		require.ErrorIs(t, err, errDirectHolderRoute)
		require.True(t, real.SelectOriginal(tx), "the owner's arguments are restored")
	})
}

func claudeCovForeignAndLocalSCRAddresses(t *testing.T, owner *NativeDirectHolderOwner) (local, remote []byte) {
	t.Helper()
	coordinator := owner.args.Setup.args.Coordinator
	for b := byte(1); local == nil || remote == nil; b++ {
		candidate := bytes.Repeat([]byte{0x40, b}, len(core.SystemAccountAddress)/2)
		if coordinator.ComputeId(candidate) == coordinator.SelfId() {
			if local == nil {
				local = candidate
			}
		} else if remote == nil {
			remote = candidate
		}
		require.NotZero(t, b+1, "found both a local and a remote address")
	}
	return local, remote
}

// CheckIncomingValueSCR stays pending: a native-shaped result of a regulated
// token is never applied, and every other shape is left to the unchanged
// native owner.
func TestQualClaudeCovNativeOwnerIncomingValueSCR(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, real *NativeDirectHolderOwner, tx *nativeTx.Transaction,
		auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) {
		local, remote := claudeCovForeignAndLocalSCRAddresses(t, real)
		token := fmt.Sprintf("%x", w.token)
		newSCR := func(mutate func(*smartContractResult.SmartContractResult)) *smartContractResult.SmartContractResult {
			scr := &smartContractResult.SmartContractResult{Value: new(big.Int), SndAddr: bytes.Clone(remote), RcvAddr: bytes.Clone(local),
				Data: []byte("ESDTTransfer@" + token + "@04"), CallType: vmData.DirectCall, GasLimit: 1, GasPrice: 1}
			if mutate != nil {
				mutate(scr)
			}
			return scr
		}
		hash := func(scr *smartContractResult.SmartContractResult) []byte {
			h, err := core.CalculateHash(real.args.Source.ProtoMarshalizer, real.args.Source.Hasher, scr)
			require.NoError(t, err)
			return h
		}
		unclaimed := func(name string, scr *smartContractResult.SmartContractResult) {
			t.Helper()
			claimed, err := real.CheckIncomingValueSCR(scr, hash(scr))
			require.NoError(t, err, name)
			require.False(t, claimed, name)
		}
		var none *NativeDirectHolderOwner
		claimed, err := none.CheckIncomingValueSCR(newSCR(nil), nil)
		require.NoError(t, err)
		require.False(t, claimed)
		claimed, err = real.CheckIncomingValueSCR(nil, nil)
		require.NoError(t, err)
		require.False(t, claimed)

		// The two owner215 terminal names are claimed and fatal for a result
		// whose original has this shard's source receipt, whatever else the
		// result says. Sweep S2 (18 Dec): the name alone is user-made (a
		// contract call or a relayed v1/v2 inner result); without the receipt
		// it is not claimed and takes its ordinary path.
		for _, name := range []string{directFTSettlementResult, directFTRefundResult} {
			original := real.args.Setup.codec.hasher.Compute("claude-cov original " + name)
			scr := newSCR(func(s *smartContractResult.SmartContractResult) {
				s.Data = []byte(name + "@01")
				s.Value = nil
				s.OriginalTxHash = bytes.Clone(original)
			})
			unclaimed(name+" without a source receipt", scr)
			accounts := real.args.Setup.codec.state.accounts
			loaded, loadErr := accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
			require.NoError(t, loadErr)
			system := loaded.(state.UserAccountHandler)
			key, keyErr := sourceReceiptKey(real.args.Setup.codec, original)
			require.NoError(t, keyErr)
			// The pending receipt a direct-FT source original writes: its
			// terminal slot is reserved (Round 56 reconcile class 1; an
			// undecodable or batch receipt is not a direct-FT original,
			// qual_lanei_terminal_slot_selection_test.go).
			receipt, encodeErr := encodeSourceReceipt(real.args.Setup.codec, SourceReceipt{OriginalHash: bytes.Clone(original),
				Payer: bytes.Clone(local), RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), TerminalSlotReserved: true,
				Outcome: SourceReceiptPending})
			require.NoError(t, encodeErr)
			require.NoError(t, system.SaveKeyValue(key, receipt))
			require.NoError(t, accounts.SaveAccount(system))
			claimed, err = real.CheckIncomingValueSCR(scr, hash(scr))
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.True(t, claimed)
		}
		unclaimed("nil value", newSCR(func(s *smartContractResult.SmartContractResult) { s.Value = nil }))
		unclaimed("negative value", newSCR(func(s *smartContractResult.SmartContractResult) { s.Value = big.NewInt(-1) }))
		unclaimed("sender width", newSCR(func(s *smartContractResult.SmartContractResult) { s.SndAddr = s.SndAddr[1:] }))
		unclaimed("receiver width", newSCR(func(s *smartContractResult.SmartContractResult) { s.RcvAddr = s.RcvAddr[1:] }))
		unclaimed("system sender", newSCR(func(s *smartContractResult.SmartContractResult) { s.SndAddr = bytes.Clone(core.SystemAccountAddress) }))
		unclaimed("sender in this shard", newSCR(func(s *smartContractResult.SmartContractResult) { s.SndAddr = bytes.Clone(local) }))
		unclaimed("receiver in another shard", newSCR(func(s *smartContractResult.SmartContractResult) { s.RcvAddr = bytes.Clone(remote) }))
		unclaimed("unparsable data", newSCR(func(s *smartContractResult.SmartContractResult) { s.Data = []byte("ESDTTransfer@zz") }))
		unclaimed("not a transfer", newSCR(func(s *smartContractResult.SmartContractResult) { s.Data = []byte("claimRewards") }))
		unclaimed("unregulated token", newSCR(func(s *smartContractResult.SmartContractResult) {
			s.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@04", []byte("OTHER-abcdef")))
		}))
		unclaimed("native EGLD identifier", newSCR(func(s *smartContractResult.SmartContractResult) {
			s.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@04", []byte(vmcommon.EGLDIdentifier)))
		}))
		unclaimed("malformed token", newSCR(func(s *smartContractResult.SmartContractResult) { s.Data = []byte("ESDTTransfer@4142@04") }))
		saved := real.args
		real.args.EnforcedAt = func(uint32, uint64) bool { return false }
		unclaimed("not enforced", newSCR(nil))
		real.args = saved
		real.args.NativeContainer = builtInFunctions.NewBuiltInFunctionContainer()
		unclaimed("no native function ordinary token", newSCR(func(s *smartContractResult.SmartContractResult) {
			s.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@04", []byte("OTHER-abcdef")))
		}))
		protected := newSCR(nil)
		claimed, err = real.CheckIncomingValueSCR(protected, hash(protected))
		require.True(t, claimed, "a projected protected leg cannot bypass a missing builtin")
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		real.args = saved

		// A native-shaped regulated delivery is claimed and never applied: with
		// its own hash it stays pending (BLOCKABORT L1: not a DRWA execution
		// fault, the destination keeps creating blocks); a caller passing a
		// different hash is an internal fault.
		regulated := newSCR(nil)
		claimed, err = real.CheckIncomingValueSCR(regulated, hash(regulated))
		require.ErrorIs(t, err, vm.ErrDRWAValueCarrierPending)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution))
		require.True(t, claimed)
		claimed, err = real.CheckIncomingValueSCR(regulated, []byte("not its hash"))
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.True(t, claimed)
		// The regulated token inside a multi transfer is recognised the same way.
		multi := newSCR(func(s *smartContractResult.SmartContractResult) {
			s.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@01@%s@00@04", token))
		})
		claimed, err = real.CheckIncomingValueSCR(multi, hash(multi))
		require.ErrorIs(t, err, vm.ErrDRWAValueCarrierPending)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution))
		require.True(t, claimed)
	})
}

// claudeCovHeaderSource replaces only the evaluated header time of the
// installed source.
type claudeCovHeaderSource struct {
	HeaderTimeSource
	header *HeaderTimeContext
	err    error
}

func (s *claudeCovHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.header, s.err
}

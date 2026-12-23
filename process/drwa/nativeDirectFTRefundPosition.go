package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

type nativeDirectFTRefundPositionContext interface {
	CurrentDirectRefundPositionBinding(*HeaderTimeContext, []byte) (positionTransferBinding, error)
	VerifyLocalRefundPositionState(*HeaderTimeContext, lifecycleReadView, []byte, []byte) error
	IsInterfaceNil() bool
}

type nativeDirectFTRefundPositionHost struct {
	owner nativeDirectFTRefundPositionContext
}

func (h *nativeDirectFTRefundPositionHost) IsInterfaceNil() bool { return h == nil || h.owner == nil }
func (h *nativeDirectFTRefundPositionHost) VerifyLocalSetupState(header *HeaderTimeContext,
	view lifecycleReadView, supply, positions []byte) error {
	if h == nil || h.owner == nil {
		return errSetupLocalState
	}
	return h.owner.VerifyLocalRefundPositionState(header, view, supply, positions)
}

// The refund policy authorizes exactly the already-debited fungible leg.
// It does not ask the current holder receive policy, which could now be
// restricted. Its caller has already verified the canonical full return and
// matching nonterminal effect in this same original result operation.
type nativeDirectFTRefundGate struct {
	source, recipient, token []byte
	quantity                 *big.Int
}

func (g *nativeDirectFTRefundGate) IsInterfaceNil() bool { return g == nil }
func (g *nativeDirectFTRefundGate) Classify(function string, ids [][]byte) (bool, error) {
	if g == nil || function != core.BuiltInFunctionESDTTransfer || len(ids) != 1 || !bytes.Equal(ids[0], g.token) {
		return false, errValueEffectCompletion
	}
	return true, nil
}
func (g *nativeDirectFTRefundGate) CheckTransfer(function string, source []byte,
	parsed *vmcommon.ParsedESDTTransfers, input *vmcommon.ContractCallInput) error {
	if g == nil || input == nil || parsed == nil || function != core.BuiltInFunctionESDTTransfer ||
		!bytes.Equal(source, g.source) || !bytes.Equal(input.CallerAddr, g.source) ||
		!bytes.Equal(input.RecipientAddr, g.recipient) || !bytes.Equal(parsed.RcvAddr, g.recipient) ||
		parsed.CallFunction != "" || len(parsed.CallArgs) != 0 || len(parsed.ESDTTransfers) != 1 ||
		!input.ReturnCallAfterError {
		return errValueEffectCompletion
	}
	leg := parsed.ESDTTransfers[0]
	if leg == nil || !bytes.Equal(leg.ESDTTokenName, g.token) || leg.ESDTTokenNonce != 0 ||
		leg.ESDTTokenType != uint32(core.Fungible) || leg.ESDTValue == nil || leg.ESDTValue.Cmp(g.quantity) != 0 {
		return errValueEffectCompletion
	}
	return nil
}

func (o *NativeDirectHolderOwner) creditNativeDirectFTSourceRefund(op *rollbackOperation,
	header *HeaderTimeContext, source *directFTSourceRecord, resultHash []byte) (*vmcommon.VMOutput, error) {
	if o == nil || op == nil || op.owner == nil || header == nil || source == nil || source.quantity == nil ||
		source.refundGas == 0 || len(resultHash) != o.args.Setup.codec.hasher.Size() {
		return nil, errValueEffectCompletion
	}
	context, ok := o.args.Current.(nativeDirectFTRefundPositionContext)
	if !ok || context.IsInterfaceNil() {
		return nil, errValueEffectCompletion
	}
	binding, err := context.CurrentDirectRefundPositionBinding(header, bytes.Clone(source.identity.token))
	if err != nil || !bytes.Equal(binding.token, source.identity.token) || !validWriteLeafVersion(binding.leafVersion) ||
		binding.maxKeys < 1 || binding.maxLegs < 1 {
		return nil, keepNodeLocalFault(err, errValueEffectCompletion)
	}
	_, reader, local, err := o.args.Setup.localStateInBoundary(op.owner,
		&nativeDirectFTRefundPositionHost{owner: context})
	if err != nil || reader == nil || local == nil {
		return nil, errValueEffectCompletion
	}
	accounts := o.args.Setup.args.Accounts
	db, ok := accounts.(*state.AccountsDB)
	if !ok || db == nil {
		return nil, errValueEffectCompletion
	}
	builtins := o.args.Builtins
	builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
	native, err := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
		func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &directHolderPayability{o.args.Payable, bytes.Clone(source.destination), bytes.Clone(source.roles.Sender)}, nil
		})
	if err != nil {
		return nil, err
	}
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
		RecipientAddr: bytes.Clone(source.roles.Sender),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(source.destination),
			Arguments: [][]byte{bytes.Clone(source.identity.token), bytes.Clone(source.quantity.Bytes())},
			CallValue: big.NewInt(0), GasProvided: source.refundGas, ReturnCallAfterError: true,
			CurrentTxHash: bytes.Clone(resultHash), OriginalTxHash: bytes.Clone(source.roles.OriginalHash),
			PrevTxHash: bytes.Clone(resultHash), OriginalCallerAddr: bytes.Clone(source.roles.Sender)}}
	gate := &nativeDirectFTRefundGate{source: bytes.Clone(source.destination), recipient: bytes.Clone(source.roles.Sender),
		token: bytes.Clone(source.identity.token), quantity: new(big.Int).Set(source.quantity)}
	output, err := local.withInitializedState(header, binding.token, binding.epoch, binding.cebHash,
		func(view lifecycleReadView, localState localSetupState) (*vmcommon.VMOutput, error) {
			if !bytes.Equal(view.closurePlan, []byte("preserve-and-close")) || localState.positions == nil ||
				op.positionJoinUsed {
				return nil, errValueEffectCompletion
			}
			op.positionJoinUsed = true
			writer := &nativePositionTransfer{reader: local, db: db, local: localState, binding: binding,
				destinationOnly: true}
			return applyNativeDirectFTSourceReturn(native, writer, input, gate, source)
		})
	if err != nil {
		return nil, err
	}
	if output == nil || output.ReturnCode != vmcommon.Ok ||
		len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 {
		return nil, errValueEffectCompletion
	}
	return output, nil
}

// The canonical full return is an SCR, not a second user ESDTTransfer. Its
// pinned Refund tariff pays this source application; it cannot satisfy the
// installed 200,000-unit user built-in cost. Reuse the native ESDT storage
// owner for the exact returned FT and the existing position writer for the
// independent protected map in the same source result journal.
func applyNativeDirectFTSourceReturn(native *routeNativeOperation, writer *nativePositionTransfer,
	input *vmcommon.ContractCallInput, gate *nativeDirectFTRefundGate,
	source *directFTSourceRecord) (*vmcommon.VMOutput, error) {
	if native == nil || writer == nil || input == nil || gate == nil || source == nil ||
		!input.ReturnCallAfterError || input.GasProvided != source.refundGas {
		return nil, errValueEffectCompletion
	}
	storage, ok := native.storage.(vmcommon.ESDTNFTStorageHandler)
	if !ok || storage == nil {
		return nil, errValueEffectCompletion
	}
	parsed := &vmcommon.ParsedESDTTransfers{RcvAddr: bytes.Clone(source.roles.Sender),
		ESDTTransfers: []*vmcommon.ESDTTransfer{{ESDTTokenName: bytes.Clone(source.identity.token),
			ESDTTokenType: uint32(core.Fungible), ESDTValue: new(big.Int).Set(source.quantity)}}}
	classified, err := gate.Classify(core.BuiltInFunctionESDTTransfer, [][]byte{source.identity.token})
	if err != nil || !classified {
		return nil, errValueEffectCompletion
	}
	if err = gate.CheckTransfer(core.BuiltInFunctionESDTTransfer, source.destination, parsed, input); err != nil {
		return nil, err
	}
	if err = writer.prepare(native, source.destination, parsed); err != nil {
		return nil, err
	}
	if err = native.guard.admit(); err != nil {
		return nil, err
	}
	account, err := native.accounts.GetExistingAccount(source.roles.Sender)
	if err != nil {
		return nil, err
	}
	user, ok := account.(vmcommon.UserAccountHandler)
	if !ok || user == nil || !bytes.Equal(user.AddressBytes(), source.roles.Sender) {
		return nil, errValueEffectCompletion
	}
	key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), source.identity.token...)
	current, absent, err := storage.GetESDTNFTTokenOnDestination(user, key, 0)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, errValueEffectCompletion)
	}
	if current == nil || current.Value == nil ||
		!supplyIntegerFits(current.Value, writer.reader.records.maxAmountBytes) ||
		!absent && current.Type != uint32(core.Fungible) {
		return nil, errValueEffectCompletion
	}
	credit := new(big.Int).Add(current.Value, source.quantity)
	if !supplyIntegerFits(credit, writer.reader.records.maxAmountBytes) {
		return nil, errValueEffectCompletion
	}
	current.Type, current.Value = uint32(core.Fungible), credit
	if _, err = storage.SaveESDTNFTToken(source.destination, user, key, 0, current,
		vmcommon.NftSaveArgs{MustUpdateAllFields: true, IsReturnWithError: true}); err != nil {
		return nil, err
	}
	if err = native.accounts.SaveAccount(user); err != nil {
		return nil, err
	}
	if err = writer.finish(native); err != nil {
		return nil, err
	}
	if err = native.guard.finish(); err != nil {
		return nil, err
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
}

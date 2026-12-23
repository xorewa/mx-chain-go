package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58RefundStorageFault struct {
	vmcommon.ESDTNFTStorageHandler
	getErr, saveErr bool
	value           *esdt.ESDigitalToken
	getAt, calls    int
}

func (s *x58RefundStorageFault) GetESDTNFTTokenOnDestination(account vmcommon.UserAccountHandler,
	key []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
	s.calls++
	if s.getAt == 0 || s.calls == s.getAt {
		if s.getErr {
			return nil, false, core.NewGetNodeFromDBErrWithKey(key, errors.New("synthetic refund token read unavailable"), "refund token trie")
		}
		if s.value != nil {
			return s.value, false, nil
		}
	}
	return s.ESDTNFTStorageHandler.GetESDTNFTTokenOnDestination(account, key, nonce)
}

func (s *x58RefundStorageFault) SaveESDTNFTToken(sender []byte, account vmcommon.UserAccountHandler,
	key []byte, nonce uint64, value *esdt.ESDigitalToken, args vmcommon.NftSaveArgs) ([]byte, error) {
	if s.saveErr {
		return nil, errors.New("synthetic refund token write unavailable")
	}
	return s.ESDTNFTStorageHandler.SaveESDTNFTToken(sender, account, key, nonce, value, args)
}

type x58RefundSecondGetFault struct {
	vmcommon.AccountsAdapter
	calls, failAt int
	empty         bool
}

func (s *x58RefundSecondGetFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.calls++
	if s.calls == s.failAt {
		if s.empty {
			return nil, nil
		}
		return nil, errors.New("synthetic refund account unavailable")
	}
	return s.AccountsAdapter.GetExistingAccount(address)
}

// SYNTHETIC — the original is executed through the real AccountsDB, native
// ESDT debit and protected position writer. The result membership is tested
// separately; this checks only the exact-token source refund credit owner.
type x40RefundPositionBounds struct{}

type x58FlipPositionHeader struct {
	HeaderTimeSource
	current *HeaderTimeContext
	calls   int
}

func (s *x58FlipPositionHeader) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	s.calls++
	if s.calls == 1 {
		return s.current, nil
	}
	return &HeaderTimeContext{}, nil
}

func (*x40RefundPositionBounds) IsInterfaceNil() bool { return false }
func (*x40RefundPositionBounds) DirectPositionBounds(*HeaderTimeContext, HolderAppliedPlaneBinding) (int, int, *core.TrieNodeVersion, error) {
	version := core.NotSpecified
	return 1, 1, &version, nil
}

// The restricted activation is executed as the parent of a later source
// result block. Mutating it inside the original block leaves its retained
// predecessor root stale and must be refused by the native holder reader.
func x40AdvanceRestrictedRefundSource(t *testing.T, w *claudeDirectFTSourceWorld) {
	t.Helper()
	_, activeRaw, _, err := w.c.n.imp.executingBlock()
	require.NoError(t, err)
	active := &block.HeaderV3{}
	require.NoError(t, active.Unmarshal(activeRaw))
	w.c.clock.End(w.ctx)
	w.c.n.commit(active)
	w.ctx = w.c.open(w.c.n.next(false))
	t.Cleanup(func() { w.c.clock.End(w.ctx) })
}

func TestC2JNativeDirectFTSourceRefundCreditsDebitedHolder(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
	})
	w, owner, _ := x25DirectFTSourceFromWorld(t, w)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: &x40SourceReadinessSpecimen{},
		RecordBytes:  claudeDirectFTLimits.recordBytes, AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	before := new(big.Int).Set(x25SourceBalance(t, w))
	require.Equal(t, 0, before.Cmp(w.quantity))
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+1590, sourceInput.GasProvided)
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, x25SourceBalance(t, w).Sign())
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err, "the original source block commits before its later return")

	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &x40RefundPositionBounds{}
	owner.args.Current = current
	profileInput := qualR50ProfileInput(t, []byte(`{"params":{"p1_position_bounds":{"max_legs":1,"max_keys":1,"leaf_version":0}}}`))
	profilePin := &qualR50ActiveProfilePin{pin: profileInput.Minimum.ProfileDigest}
	profileParams, err := NewActiveProfileParams(profileInput.Minimum, profileInput.ProfileParams, profilePin)
	require.NoError(t, err)
	profileBounds := &nativeDirectPositionProfileBounds{setup: w.setup, params: profileParams}
	_, currentCEBHash, err := currentNativeValueBindingFromDependencies(w.setup.args.Dependencies.current, w.token)
	require.NoError(t, err)
	selectedPlane := HolderAppliedPlaneBinding{Token: bytes.Clone(w.token), CEBHash: bytes.Clone(currentCEBHash),
		Shard: w.setup.args.Coordinator.SelfId()}
	_, _, _, err = (*nativeDirectPositionProfileBounds)(nil).DirectPositionBounds(w.ctx, selectedPlane)
	require.Error(t, err)
	selectedHeaderSource := w.setup.source
	w.setup.source = &x58RecipientHeaderSource{current: w.ctx}
	_, _, _, err = profileBounds.DirectPositionBounds(&HeaderTimeContext{}, selectedPlane)
	require.Error(t, err)
	profileBounds.params = &ActiveProfileParams{}
	_, _, _, err = profileBounds.DirectPositionBounds(w.ctx, selectedPlane)
	require.Error(t, err)
	profileBounds.params = profileParams
	flipped := &x58FlipPositionHeader{current: w.ctx}
	w.setup.source = flipped
	_, _, _, err = profileBounds.DirectPositionBounds(w.ctx, selectedPlane)
	require.Error(t, err, "the active header must remain the same through the profile read")
	require.Equal(t, 2, flipped.calls)
	w.setup.source = selectedHeaderSource
	require.EqualValues(t, 200000, owner.args.GasSchedule.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer],
		"the source return must work under the installed schedule, without reducing the built-in cost")

	// No positive holder eligibility is consulted for the already-debited
	// original. A restricted current activation must still permit its refund.
	w.c.w.lifecycle(w.binding.epoch, "WIND_DOWN")
	w.c.w.activation("WindDownDeny")
	x40AdvanceRestrictedRefundSource(t, w)
	w.c.n.imp.holderPrior.codec.state.accounts = w.setup.args.Accounts
	w.setup.args.Dependencies.current.codec.state.accounts = w.setup.args.Accounts
	_, err = current.CurrentDirectRefundPositionBinding(w.ctx, w.token)
	require.NoError(t, err, "the restricted current binding still permits a truthful original return")
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true}
	resultHash := w.codec.hasher.Compute("synthetic canonical return digest")
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
		RecipientAddr: bytes.Clone(record.roles.Sender),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(record.destination),
			Arguments: [][]byte{bytes.Clone(record.identity.token), bytes.Clone(record.quantity.Bytes())},
			CallValue: big.NewInt(0), GasProvided: record.refundGas, ReturnCallAfterError: true}}
	gate := &nativeDirectFTRefundGate{source: bytes.Clone(record.destination), recipient: bytes.Clone(record.roles.Sender),
		token: bytes.Clone(record.identity.token), quantity: new(big.Int).Set(record.quantity)}
	_, err = applyNativeDirectFTSourceReturn(nil, nil, nil, nil, nil)
	require.Error(t, err)
	_, err = applyNativeDirectFTSourceReturn(&routeNativeOperation{}, &nativePositionTransfer{}, input, gate, record)
	require.Error(t, err, "a missing native ESDT store cannot credit a return")
	builtins := owner.args.Builtins
	builtins.GasMap = owner.args.GasSchedule.LatestGasSchedule()
	native, err := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
		func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &directHolderPayability{owner.args.Payable, bytes.Clone(record.destination), bytes.Clone(record.roles.Sender)}, nil
		})
	require.NoError(t, err)
	defer func() { _ = native.guard.finish() }()
	foreignGate := *gate
	foreignGate.token = []byte("foreign-token")
	_, err = applyNativeDirectFTSourceReturn(native, &nativePositionTransfer{}, input, &foreignGate, record)
	require.Error(t, err, "a foreign token cannot classify as this refund")
	_, err = applyNativeDirectFTSourceReturn(native, &nativePositionTransfer{}, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{GasProvided: record.refundGas, ReturnCallAfterError: true}}, gate, record)
	require.Error(t, err, "a malformed transfer cannot credit the original")
	_, err = applyNativeDirectFTSourceReturn(native, &nativePositionTransfer{}, input, gate, record)
	require.Error(t, err, "a missing protected position writer cannot prepare the return")
	// Refusal paths use the same retained original and active journal as the
	// positive return. None may credit the holder or alter its position map.
	_, err = owner.creditNativeDirectFTSourceRefund(nil, w.ctx, record, resultHash)
	require.Error(t, err)
	wrongHash := []byte("short")
	badRecord := *record
	badRecord.refundGas = 0
	_, err = owner.creditNativeDirectFTSourceRefund(nil, w.ctx, &badRecord, wrongHash)
	require.Error(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		originalCurrent := owner.args.Current
		owner.args.Current = nil
		_, refused := owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, resultHash)
		require.Error(t, refused)
		owner.args.Current = originalCurrent
		_, refused = owner.creditNativeDirectFTSourceRefund(op, nil, record, resultHash)
		require.Error(t, refused)
		_, refused = owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, wrongHash)
		require.Error(t, refused)
		_, refused = owner.creditNativeDirectFTSourceRefund(op, w.ctx, &badRecord, resultHash)
		require.Error(t, refused)
		foreign := *record
		foreign.identity.token = bytes.Repeat([]byte{0x7a}, len(record.identity.token))
		_, refused = owner.creditNativeDirectFTSourceRefund(op, w.ctx, &foreign, resultHash)
		require.Error(t, refused)
		selectedAccounts := owner.args.Setup.args.Accounts
		owner.args.Setup.args.Accounts = &x58MissingSystemAccount{AccountsAdapter: selectedAccounts}
		_, refused = owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, resultHash)
		require.Error(t, refused)
		owner.args.Setup.args.Accounts = selectedAccounts
		op.positionJoinUsed = true
		_, refused = owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, resultHash)
		require.Error(t, refused)
		op.positionJoinUsed = false
		binding, bindErr := current.CurrentDirectRefundPositionBinding(w.ctx, w.token)
		require.NoError(t, bindErr)
		_, _, local, localErr := w.setup.localStateInBoundary(op.owner,
			&nativeDirectFTRefundPositionHost{owner: current})
		require.NoError(t, localErr)
		_, localErr = local.withInitializedState(w.ctx, binding.token, binding.epoch, binding.cebHash,
			func(_ lifecycleReadView, localState localSetupState) (*vmcommon.VMOutput, error) {
				for name, fault := range map[string]func(*routeNativeOperation, *nativePositionTransfer){
					"guard already closed": func(n *routeNativeOperation, _ *nativePositionTransfer) { _ = n.guard.finish() },
					"recipient account absent": func(n *routeNativeOperation, _ *nativePositionTransfer) {
						n.accounts.AccountsAdapter = &x58RefundSecondGetFault{AccountsAdapter: n.accounts.AccountsAdapter, failAt: 2, empty: true}
					},
					"recipient account read error": func(n *routeNativeOperation, _ *nativePositionTransfer) {
						n.accounts.AccountsAdapter = &x58RefundSecondGetFault{AccountsAdapter: n.accounts.AccountsAdapter, failAt: 2}
					},
					"returned token read error": func(n *routeNativeOperation, _ *nativePositionTransfer) {
						n.storage = &x58RefundStorageFault{ESDTNFTStorageHandler: n.storage.(vmcommon.ESDTNFTStorageHandler), getErr: true, getAt: 2}
					},
					"returned token write error": func(n *routeNativeOperation, _ *nativePositionTransfer) {
						n.storage = &x58RefundStorageFault{ESDTNFTStorageHandler: n.storage.(vmcommon.ESDTNFTStorageHandler), saveErr: true}
					},
					"returned credit overflow": func(n *routeNativeOperation, p *nativePositionTransfer) {
						limit := new(big.Int).Lsh(big.NewInt(1), uint(8*p.reader.records.maxAmountBytes))
						limit.Sub(limit, record.quantity)
						n.storage = &x58RefundStorageFault{ESDTNFTStorageHandler: n.storage.(vmcommon.ESDTNFTStorageHandler),
							value: &esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: limit}, getAt: 2}
					},
				} {
					t.Run(name, func(t *testing.T) {
						n, e := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
							func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
								return &directHolderPayability{owner.args.Payable, bytes.Clone(record.destination), bytes.Clone(record.roles.Sender)}, nil
							})
						require.NoError(t, e)
						p := &nativePositionTransfer{reader: local, db: w.setup.args.Accounts.(*state.AccountsDB),
							local: localState, binding: binding, destinationOnly: true}
						fault(n, p)
						_, e = applyNativeDirectFTSourceReturn(n, p, input, gate, record)
						require.Error(t, e)
						if name == "returned token read error" {
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e), "a node storage read failure must not become a public completion refusal")
						}
					})
				}
				return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
			})
		require.NoError(t, localErr)
		refunded, applyErr := owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, resultHash)
		if applyErr != nil {
			return nil, applyErr
		}
		return []*vmcommon.VMOutput{refunded}, nil
	})
	require.NoError(t, err)
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err)
	require.Equal(t, 0, x25SourceBalance(t, w).Cmp(before))
	positionKey, err := w.setup.records.outerKey(positionTrackingPrefix, w.token)
	require.NoError(t, err)
	position, err := w.setup.records.decodePositionRecord(w.systemValue(t, positionKey))
	require.NoError(t, err)
	require.Equal(t, 0, position.quantity.Cmp(before))
	_, ok := w.setup.args.Accounts.(*state.AccountsDB)
	require.True(t, ok)
}

func TestY23R58RefundMalformedCommittedTokenIsDeterministic(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
	})
	w, owner, _ := x25DirectFTSourceFromWorld(t, w)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: &x40SourceReadinessSpecimen{}, RecordBytes: claudeDirectFTLimits.recordBytes,
		AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	db := w.setup.args.Accounts.(*state.AccountsDB)
	_, err = db.Commit()
	require.NoError(t, err)

	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	account, err := db.GetExistingAccount(record.roles.Sender)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), record.identity.token...)
	require.NoError(t, user.SaveKeyValue(tokenKey, []byte{0xff, 0xff, 0xff}))
	require.NoError(t, db.SaveAccount(user))
	_, err = db.Commit()
	require.NoError(t, err, "malformed ESDT bytes are committed before the refund attempt")

	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &x40RefundPositionBounds{}
	owner.args.Current = current
	w.c.w.lifecycle(w.binding.epoch, "WIND_DOWN")
	w.c.w.activation("WindDownDeny")
	x40AdvanceRestrictedRefundSource(t, w)
	w.c.n.imp.holderPrior.codec.state.accounts = w.setup.args.Accounts
	w.setup.args.Dependencies.current.codec.state.accounts = w.setup.args.Accounts
	binding, err := current.CurrentDirectRefundPositionBinding(w.ctx, w.token)
	require.NoError(t, err)
	loaded, err := db.GetExistingAccount(record.roles.Sender)
	require.NoError(t, err)
	committed := loaded.(vmcommon.UserAccountHandler)
	builtins := owner.args.Builtins
	builtins.GasMap = owner.args.GasSchedule.LatestGasSchedule()
	probe, err := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
		func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &directHolderPayability{owner.args.Payable, bytes.Clone(record.destination), bytes.Clone(record.roles.Sender)}, nil
		})
	require.NoError(t, err)
	defer func() { _ = probe.guard.finish() }()
	_, _, err = probe.storage.GetESDTNFTTokenOnDestination(committed, tokenKey, 0)
	require.Error(t, err, "the real ESDT decoder must reject the committed bytes")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
		RecipientAddr: bytes.Clone(record.roles.Sender),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(record.destination),
			Arguments: [][]byte{bytes.Clone(record.identity.token), bytes.Clone(record.quantity.Bytes())},
			CallValue: big.NewInt(0), GasProvided: record.refundGas, ReturnCallAfterError: true}}
	gate := &nativeDirectFTRefundGate{source: bytes.Clone(record.destination), recipient: bytes.Clone(record.roles.Sender),
		token: bytes.Clone(record.identity.token), quantity: new(big.Int).Set(record.quantity)}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true}
	var refundErr error
	var tokenReads int
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, _, local, e := w.setup.localStateInBoundary(op.owner, &nativeDirectFTRefundPositionHost{owner: current})
		if e != nil {
			return nil, e
		}
		_, e = local.withInitializedState(w.ctx, binding.token, binding.epoch, binding.cebHash,
			func(_ lifecycleReadView, localState localSetupState) (*vmcommon.VMOutput, error) {
				native, openErr := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
					func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
						return &directHolderPayability{owner.args.Payable, bytes.Clone(record.destination), bytes.Clone(record.roles.Sender)}, nil
					})
				if openErr != nil {
					return nil, openErr
				}
				defer func() { _ = native.guard.finish() }()
				storage := &x58RefundStorageFault{ESDTNFTStorageHandler: native.storage.(vmcommon.ESDTNFTStorageHandler),
					value: &esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(0)}, getAt: 1}
				native.storage = storage
				writer := &nativePositionTransfer{reader: local, db: db, local: localState,
					binding: binding, destinationOnly: true}
				_, refundErr = applyNativeDirectFTSourceReturn(native, writer, input, gate, record)
				tokenReads = storage.calls
				return nil, refundErr
			})
		return nil, e
	})
	require.Error(t, err)
	require.Equal(t, 2, tokenReads, "the second read must use the real decoder on committed bytes")
	require.ErrorIs(t, refundErr, errValueEffectCompletion)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(refundErr))
	require.NotErrorIs(t, refundErr, vm.ErrDRWAExecution)
}

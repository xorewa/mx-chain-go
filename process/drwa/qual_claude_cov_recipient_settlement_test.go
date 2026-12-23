package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeCovCurrentPosition is a TEST ONLY continuing-position supplier: it
// answers the test-selected position binding of the standing owned-supply
// fixture (the same binding that fixture's position transfers use). It is not
// a CEB, plane, bounds or holder owner.
type claudeCovCurrentPosition struct {
	binding positionTransferBinding
	err     error
	calls   int
}

func (c *claudeCovCurrentPosition) IsInterfaceNil() bool { return c == nil }
func (c *claudeCovCurrentPosition) VerifyLocalSetupState(*HeaderTimeContext, lifecycleReadView, []byte, []byte) error {
	return errSetupLocalState
}
func (c *claudeCovCurrentPosition) CurrentDirectPositionBinding(_ *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	c.calls++
	if c.err != nil {
		return positionTransferBinding{}, c.err
	}
	return cloneDirectBinding(c.binding), nil
}

// claudeCovRecipientWorld joins the standing owned-supply fixture (a real
// native AccountsDB with an initialized, OPEN fungible CEB token, its local
// setup reader and rollback owner, and real native builtins) to the detached
// source-effect specimen encoded for the same store. Holder, finality and
// current position are TEST ONLY detached placeholders.
type claudeCovRecipientWorld struct {
	w        *qualOwnedSupplyWriter
	s        *claudeCovRecipientSpecimen
	owner    *NativeDirectHolderOwner
	current  *claudeCovCurrentPosition
	binding  positionTransferBinding
	selected nativeValueOriginal
	gate     *routeOperationTestGate
	sender   []byte
	dest     []byte
}

func newClaudeCovRecipientWorld(t *testing.T) *claudeCovRecipientWorld {
	t.Helper()
	return newClaudeCovRecipientWorldOf(t, true)
}

// newClaudeCovRecipientWorldOf optionally leaves the destination account
// absent from the native store; every other input is the same.
func newClaudeCovRecipientWorldOf(t *testing.T, destinationAccount bool) *claudeCovRecipientWorld {
	t.Helper()
	return newClaudeCovRecipientWorldPriced(t, destinationAccount, nil)
}

// newClaudeCovRecipientWorldPriced is newClaudeCovRecipientWorldOf with an
// optional carrier price for the source and funding records.
func newClaudeCovRecipientWorldPriced(t *testing.T, destinationAccount bool, price *CarrierPrice) *claudeCovRecipientWorld {
	t.Helper()
	w := qualOwnedSupplyNew(t, core.Fungible)
	coord := w.args.ShardCoordinator
	dest := bytes.Repeat([]byte{0x23}, len(w.origin))
	dest[len(dest)-1] = w.origin[len(w.origin)-1]
	require.Equal(t, coord.SelfId(), coord.ComputeId(dest))
	if destinationAccount {
		account, err := w.db.LoadAccount(dest)
		require.NoError(t, err)
		require.NoError(t, w.db.SaveAccount(account))
	}
	sender := bytes.Repeat([]byte{0x24}, len(w.origin))
	for coord.ComputeId(sender) == coord.SelfId() {
		sender[len(sender)-1]++
	}
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...),
		qualRecordFrame(w.token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("OPEN")))
	w.begin(t)
	finality := &FinalityImport{}
	s := newClaudeCovRecipientSpecimenWith(t, claudeCovSpecimenConfig{store: w.db, marshaller: w.args.Marshalizer,
		hasher: w.setup.r.current.codec.hasher, sender: sender, destination: dest,
		producer: coord.ComputeId(sender), consumer: coord.SelfId(), owner: finality, price: price})
	require.Equal(t, w.token, s.token)
	setup := &SetupShard{args: ArgsSetupShard{Accounts: w.db, Effects: s.effects}, codec: s.codec}
	w.reader.setup = setup
	binding := positionTransferBinding{token: bytes.Clone(w.token), cebHash: bytes.Clone(w.setup.hash), epoch: 1,
		maxLegs: 1, maxKeys: 2, leafVersion: &w.leafVersion}
	current := &claudeCovCurrentPosition{binding: binding}
	source := nativeValidation.NativeValidationSource{Hasher: s.codec.hasher, ProtoMarshalizer: &marshal.GogoProtoMarshalizer{},
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup, Holder: &HolderDecisionAdmission{finality: finality},
		Current: current, Builtins: w.args, GasSchedule: &testscommon.GasScheduleNotifierMock{GasSchedule: w.args.GasMap},
		Payable: &routeOperationTestPayable{}, Source: source, ValueFunding: s.funding}}
	return &claudeCovRecipientWorld{w: w, s: s, owner: owner, current: current, binding: binding, gate: &routeOperationTestGate{},
		selected: nativeValueOriginal{header: w.setup.context, function: core.BuiltInFunctionESDTTransfer,
			arguments: [][]byte{bytes.Clone(w.token), bytes.Clone(s.amount)}, destination: bytes.Clone(dest), token: bytes.Clone(w.token)},
		sender: sender, dest: dest}
}

func (r *claudeCovRecipientWorld) input(gas uint64) *vmcommon.ContractCallInput {
	h := r.s.originalHash
	return &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer, RecipientAddr: bytes.Clone(r.dest),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(r.sender), Arguments: [][]byte{bytes.Clone(r.s.token), bytes.Clone(r.s.amount)},
			CallValue: big.NewInt(0), GasPrice: r.s.tx.GasPrice, GasProvided: gas, CallType: vmdata.DirectCall,
			CurrentTxHash: bytes.Clone(h), OriginalTxHash: bytes.Clone(h), PrevTxHash: bytes.Clone(h),
			OriginalCallerAddr: bytes.Clone(r.sender), AsyncArguments: &vmcommon.AsyncArguments{}}}
}

// state is the native root, journal length and published outputs.
func (r *claudeCovRecipientWorld) state(t *testing.T) ([]byte, int, int) {
	t.Helper()
	root, err := r.w.db.RootHash()
	require.NoError(t, err)
	return bytes.Clone(root), r.w.db.JournalLen(), len(r.w.owner.outputs)
}

func (r *claudeCovRecipientWorld) requireUnchanged(t *testing.T, root []byte, journal, outputs int) {
	t.Helper()
	after, afterJournal, afterOutputs := r.state(t)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, outputs, afterOutputs)
}

// balance is the native ESDT balance of the fixture token at address.
func (r *claudeCovRecipientWorld) balance(t *testing.T, address []byte) *big.Int {
	t.Helper()
	a, err := r.w.db.GetExistingAccount(address)
	require.NoError(t, err)
	if len(a.(vmcommon.UserAccountHandler).GetRootHash()) == 0 {
		return big.NewInt(0)
	}
	raw, _, err := a.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(
		append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), r.s.token...))
	require.NoError(t, err)
	if len(raw) == 0 {
		return big.NewInt(0)
	}
	token := &esdt.ESDigitalToken{}
	require.NoError(t, r.w.args.Marshalizer.Unmarshal(token, raw))
	return token.Value
}

type claudeCovCreditCall struct {
	owner    *NativeDirectHolderOwner
	op       func(*rollbackOperation) *rollbackOperation
	reader   *setupLocalStateReader
	selected nativeValueOriginal
	effect   *recipientSourceEffectBinding
	input    *vmcommon.ContractCallInput
	binding  positionTransferBinding
	policy   vmcommon.ESDTTransferGate
}

func (r *claudeCovRecipientWorld) creditCall(t *testing.T) *claudeCovCreditCall {
	t.Helper()
	owner := *r.owner
	reader := *r.w.reader
	return &claudeCovCreditCall{owner: &owner, op: func(op *rollbackOperation) *rollbackOperation { return op }, reader: &reader,
		selected: r.selected, effect: r.s.decoded(t), input: r.input(r.s.price.Destination), binding: cloneDirectBinding(r.binding),
		policy: r.gate}
}

func (r *claudeCovRecipientWorld) credit(c *claudeCovCreditCall) (*vmcommon.VMOutput, error) {
	var out *vmcommon.VMOutput
	var inner error
	err := r.w.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, inner = c.owner.executeNativeDirectFTRecipientCredit(c.op(op), c.reader, c.selected, c.effect, c.input, c.binding, c.policy)
		if inner != nil {
			return nil, inner
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	if inner != nil {
		return out, inner
	}
	return out, err
}

// The receiver half of the native transfer, on the fixture's OPEN fungible
// token: a plain remote-sender ESDTTransfer bound to the decoded source
// effect credits exactly the effect quantity to the local destination and
// updates its tracked position, through the real native builtin and position
// writer. The policy gate sees the exact remote source and parsed leg.
func TestQualClaudeCovRecipientCreditApplies(t *testing.T) {
	r := newClaudeCovRecipientWorld(t)
	_, positionKey := qualSetupKeys()
	positionsBefore := r.w.read(t, positionKey)
	require.Zero(t, r.balance(t, r.dest).Sign())
	var checked []*vmcommon.ParsedESDTTransfers
	var sources [][]byte
	r.gate.check = func(name string, source []byte, parsed *vmcommon.ParsedESDTTransfers, _ *vmcommon.ContractCallInput) error {
		require.Equal(t, core.BuiltInFunctionESDTTransfer, name)
		sources, checked = append(sources, bytes.Clone(source)), append(checked, parsed)
		return nil
	}
	c := r.creditCall(t)
	out, err := r.credit(c)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Empty(t, out.OutputAccounts)
	require.True(t, plainFTNativeOutput(out, r.s.price.Destination))
	require.Equal(t, 1, r.current.calls)
	require.Len(t, checked, 1)
	require.Equal(t, r.sender, sources[0])
	require.Equal(t, r.dest, checked[0].RcvAddr)
	require.Len(t, checked[0].ESDTTransfers, 1)
	require.Equal(t, r.s.token, checked[0].ESDTTransfers[0].ESDTTokenName)
	require.Zero(t, checked[0].ESDTTransfers[0].ESDTValue.Cmp(big.NewInt(4)))
	require.Zero(t, r.balance(t, r.dest).Cmp(big.NewInt(4)))
	positionsAfter := r.w.read(t, positionKey)
	require.NotEqual(t, positionsBefore, positionsAfter)
	record, err := r.w.reader.records.decodePositionRecord(positionsAfter)
	require.NoError(t, err)
	previous, err := r.w.reader.records.decodePositionRecord(positionsBefore)
	require.NoError(t, err)
	require.Equal(t, previous.version+1, record.version)
	require.Zero(t, new(big.Int).Sub(record.quantity, previous.quantity).Cmp(big.NewInt(4)))
	// The sender is remote: no account for it exists or is created here.
	_, err = r.w.db.GetExistingAccount(r.sender)
	require.Error(t, err)
}

var errClaudeCovNative = errors.New("TEST ONLY native collaborator refusal")

// Each refusal changes one input of the accepted credit. Nothing is
// credited, no position or output changes and the journal is restored.
func TestQualClaudeCovRecipientCreditRefusals(t *testing.T) {
	other := bytes.Repeat([]byte{0x6c}, 32)
	for _, tc := range []struct {
		name   string
		want   error
		change func(r *claudeCovRecipientWorld, c *claudeCovCreditCall)
	}{
		{"nil-owner", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.owner = nil }},
		{"no-setup", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.owner.args.Setup = nil }},
		{"no-holder", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.owner.args.Holder = nil }},
		{"no-current", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.owner.args.Current = nil }},
		{"no-operation", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.op = func(*rollbackOperation) *rollbackOperation { return nil }
		}},
		{"operation-of-other-owner", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.op = func(*rollbackOperation) *rollbackOperation { return &rollbackOperation{owner: &RollbackContainment{}} }
		}},
		{"no-reader", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.reader = nil }},
		{"reader-without-lifecycle", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.reader.current = nil }},
		{"reader-of-other-setup", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.reader.setup = &SetupShard{} }},
		{"no-effect", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.effect = nil }},
		{"no-item", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.effect.item = nil }},
		{"no-record", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.effect.record = nil }},
		{"no-quantity", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			record := *c.effect.record
			record.quantity = nil
			c.effect.record = &record
		}},
		{"no-header", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.selected.header = nil }},
		{"not-esdt-transfer", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.selected.function = core.BuiltInFunctionMultiESDTNFTTransfer
		}},
		{"selected-arguments", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.selected.arguments = c.selected.arguments[:1]
		}},
		{"no-input", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input = nil }},
		{"input-function", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.input.Function = core.BuiltInFunctionESDTNFTTransfer
		}},
		{"input-arguments", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.input.Arguments = append(c.input.Arguments, []byte{1})
		}},
		{"input-other-token", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.input.Arguments[0] = []byte("OTHER-abcdef")
		}},
		{"selected-other-token-argument", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.selected.arguments = [][]byte{[]byte("OTHER-abcdef"), c.selected.arguments[1]}
		}},
		{"input-other-amount", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.Arguments[1] = []byte{5} }},
		{"binding-other-token", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.binding.token = []byte("OTHER-abcdef")
		}},
		{"no-policy", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.policy = nil }},
		{"no-membership", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.effect.item = &recipientSourceItem{}
		}},
		{"membership-without-original", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.effect.item.membership.original = nil
		}},
		{"membership-of-other-importer", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.owner.args.Holder = &HolderDecisionAdmission{finality: &FinalityImport{}}
		}},
		{"input-not-original-shape", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.AsyncArguments = nil }},
		{"other-current-hash", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.CurrentTxHash = other }},
		{"other-original-hash", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.OriginalTxHash = other }},
		{"other-previous-hash", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.PrevTxHash = other }},
		{"other-original-caller", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.OriginalCallerAddr = other }},
		{"roles-other-sender", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.effect.roles.Sender = other }},
		{"other-recipient", errDirectHolderRoute, func(r *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.selected.destination = other }},
		{"guardian-input", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.TxGuardian = other }},
		{"relayer-input", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.RelayerAddr = other }},
		{"no-gas", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.input.GasProvided = 0 }},
		{"gas-over-retained-destination", errDirectHolderRoute, func(r *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.input.GasProvided = r.s.price.Destination + 1
		}},
		{"other-effect-quantity", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			record := *c.effect.record
			record.quantity = big.NewInt(5)
			c.effect.record = &record
		}},
		{"source-effect-unbound", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.effect.receipt = nil }},
		{"membership-for-other-consumer", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.effect.item.membership.consumer++
		}},
		{"membership-from-other-producer", errDirectHolderRoute, func(r *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.effect.item.membership.producer = r.w.args.ShardCoordinator.SelfId()
		}},
		{"current-position-unavailable", errClaudeCovNative, func(r *claudeCovRecipientWorld, _ *claudeCovCreditCall) { r.current.err = errClaudeCovNative }},
		{"current-other-epoch", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.binding.epoch = 2 }},
		{"current-other-ceb", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.binding.cebHash = other }},
		{"current-other-legs", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.binding.maxLegs = 2 }},
		{"current-other-keys", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.binding.maxKeys = 3 }},
		{"binding-without-leaf-version", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) { c.binding.leafVersion = nil }},
		{"current-invalid-leaf-version", errDirectHolderRoute, func(r *claudeCovRecipientWorld, _ *claudeCovCreditCall) {
			invalid := core.TrieNodeVersion(7)
			r.current.binding.leafVersion = &invalid
		}},
		{"current-other-leaf-version", errDirectHolderRoute, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			auto := core.AutoBalanceEnabled
			c.binding.leafVersion = &auto
		}},
		{"native-builtins-unavailable", errClaudeCovNative, func(_ *claudeCovRecipientWorld, c *claudeCovCreditCall) {
			c.owner.args.Builtins.Accounts = nil
		}},
		{"policy-refuses-transfer", errClaudeCovNative, func(r *claudeCovRecipientWorld, _ *claudeCovCreditCall) {
			r.gate.check = func(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
				return errClaudeCovNative
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newClaudeCovRecipientWorld(t)
			c := r.creditCall(t)
			tc.change(r, c)
			root, journal, outputs := r.state(t)
			out, err := r.credit(c)
			if tc.name == "native-builtins-unavailable" {
				require.Error(t, err)
				require.NotErrorIs(t, err, errDirectHolderRoute)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			require.Nil(t, out)
			r.requireUnchanged(t, root, journal, outputs)
			require.Zero(t, r.balance(t, r.dest).Sign())
		})
	}
	// A destination without a native account is not a direct EOA.
	r := newClaudeCovRecipientWorldOf(t, false)
	root, journal, outputs := r.state(t)
	out, err := r.credit(r.creditCall(t))
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.Nil(t, out)
	r.requireUnchanged(t, root, journal, outputs)
}

// claudeCovRecipientResources is a TEST ONLY settlement resource owner. It
// answers one test-selected allocation and observes the verification of the
// constructed result; it owns no carrier, fee or publication.
type claudeCovRecipientResources struct {
	allocation    nativeDirectFTRecipientAllocation
	allocationErr error
	allocate      func()
	verify        func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error
	allocations   int
	results       []*smartContractResult.SmartContractResult
}

func (c *claudeCovRecipientResources) IsInterfaceNil() bool { return c == nil }
func (c *claudeCovRecipientResources) VerifyRecipientSettlementAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (
	nativeDirectFTRecipientAllocation, error) {
	c.allocations++
	if c.allocate != nil {
		c.allocate()
	}
	return c.allocation, c.allocationErr
}
func (c *claudeCovRecipientResources) VerifyRecipientSettlementResult(_ *HeaderTimeContext, _ *recipientSourceEffectBinding,
	_ nativeDirectFTRecipientAllocation, output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
	c.results = append(c.results, result)
	if c.verify != nil {
		return c.verify(output, result)
	}
	return nil
}
func (c *claudeCovRecipientResources) VerifyRecipientRefundAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (
	nativeDirectFTRecipientAllocation, error) {
	return c.allocation, c.allocationErr
}
func (c *claudeCovRecipientResources) VerifyRecipientRefundResult(_ *HeaderTimeContext, _ *recipientSourceEffectBinding,
	_ nativeDirectFTRecipientAllocation, output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
	if c.verify != nil {
		return c.verify(output, result)
	}
	return nil
}

// claudeCovUnmarshalFault fails the native result detach on Unmarshal only.
type claudeCovUnmarshalFault struct {
	marshal.Marshalizer
	err error
}

func (m *claudeCovUnmarshalFault) Unmarshal(interface{}, []byte) error { return m.err }

type claudeCovSettlementCall struct {
	*claudeCovCreditCall
	resources   *claudeCovRecipientResources
	reserved    uint64
	resultOwner func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error)
	baselines   int
}

// claudeCovSettlementGas is the fixture price's complete one-leg carrier:
// destination 300 + max(success 70, refund 90) + completion 200.
const claudeCovSettlementGas = 590

func (r *claudeCovRecipientWorld) settlementCall(t *testing.T) *claudeCovSettlementCall {
	t.Helper()
	c := &claudeCovSettlementCall{claudeCovCreditCall: r.creditCall(t), reserved: claudeCovSettlementGas,
		resources: &claudeCovRecipientResources{allocation: nativeDirectFTRecipientAllocation{carrierGas: claudeCovSettlementGas,
			destinationGas: r.s.price.Destination, resultGas: r.s.price.Success,
			limits: directFTTerminalLimits{dataBytes: 512, baselineBytes: 64}}}}
	// Gas above the allocation proves the settlement provides exactly the
	// allocated destination work to the native credit.
	c.input.GasProvided = claudeCovSettlementGas
	c.resultOwner = func(output *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
		c.baselines++
		require.Equal(t, uint64(0), output.GasRemaining)
		return &smartContractResult.SmartContractResult{Nonce: r.s.tx.Nonce + 1, Value: big.NewInt(0), RcvAddr: bytes.Clone(r.sender),
			SndAddr: bytes.Clone(r.dest), PrevTxHash: bytes.Clone(r.s.originalHash), OriginalTxHash: bytes.Clone(r.s.originalHash),
			GasPrice: r.s.tx.GasPrice, GasLimit: gas, CallType: vmdata.DirectCall}, nil
	}
	return c
}

func (r *claudeCovRecipientWorld) settle(c *claudeCovSettlementCall) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, error) {
	var out *vmcommon.VMOutput
	var result *smartContractResult.SmartContractResult
	var gas uint64
	var inner error
	err := r.w.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, result, gas, inner = c.owner.executeNativeDirectFTRecipientSettlement(c.op(op), c.reader, c.selected, c.effect, c.input,
			c.binding, c.policy, c.resources, c.reserved, c.resultOwner)
		if inner != nil {
			return nil, inner
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	if inner != nil {
		return out, result, gas, inner
	}
	return out, result, gas, err
}

// The complete recipient settlement: one verified allocation, the real native
// credit with exactly the allocated destination work, and the sole native
// result whose only change from its baseline is the bound settlement terminal
// at this consumer's execution coordinates. The result owner sees the
// remaining result gas; the caller receives the allocated destination gas.
func TestQualClaudeCovRecipientSettlementApplies(t *testing.T) {
	r := newClaudeCovRecipientWorld(t)
	c := r.settlementCall(t)
	out, result, gas, err := r.settle(c)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.True(t, plainFTNativeOutput(out, r.s.price.Destination))
	require.Equal(t, r.s.price.Destination, gas)
	require.Equal(t, 1, c.resources.allocations)
	require.Equal(t, 1, c.baselines)
	require.Len(t, c.resources.results, 1)
	require.Same(t, result, c.resources.results[0])
	require.Zero(t, r.balance(t, r.dest).Cmp(big.NewInt(4)))

	shard, epoch, nonce, round, err := r.selected.header.ExecutionCoordinates()
	require.NoError(t, err)
	require.Equal(t, r.w.args.ShardCoordinator.SelfId(), shard)
	want, err := encodeDirectFTTerminal(r.s.codec, directFTTerminalRecord{kind: directFTSettlementResult, effect: r.s.identity.effect,
		context: r.s.record.contextHash, destination: SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}},
		c.resources.allocation.limits)
	require.NoError(t, err)
	require.Equal(t, want, result.Data)
	baseline, err := c.resultOwner(out, r.s.price.Success)
	require.NoError(t, err)
	baseline.Data = want
	require.Equal(t, baseline, result)
}

// Each refusal changes one input of the accepted settlement. No settlement
// result is returned, nothing is credited and state is restored.
func TestQualClaudeCovRecipientSettlementRefusals(t *testing.T) {
	recordWith := func(c *claudeCovSettlementCall, change func(*directFTSourceRecord)) {
		record := *c.effect.record
		change(&record)
		c.effect.record = &record
	}
	alloc := func(change func(*nativeDirectFTRecipientAllocation)) func(*claudeCovRecipientWorld, *claudeCovSettlementCall) {
		return func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { change(&c.resources.allocation) }
	}
	proto := func(fault marshal.Marshalizer) func(*claudeCovRecipientWorld, *claudeCovSettlementCall) {
		return func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.owner.args.Source.ProtoMarshalizer = fault
		}
	}
	gogo := &marshal.GogoProtoMarshalizer{}
	write := func(r *claudeCovRecipientWorld) {
		account, err := r.w.db.LoadAccount(bytes.Repeat([]byte{0x7e}, 32))
		require.NoError(t, err)
		require.NoError(t, r.w.db.SaveAccount(account))
	}
	for _, tc := range []struct {
		name     string
		want     error
		credited bool
		change   func(r *claudeCovRecipientWorld, c *claudeCovSettlementCall)
	}{
		{"nil-owner", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.owner = nil }},
		{"no-setup", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.owner.args.Setup = nil }},
		{"no-operation", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.op = func(*rollbackOperation) *rollbackOperation { return nil }
		}},
		{"no-reader", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.reader = nil }},
		{"reader-without-lifecycle", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.reader.current = nil
		}},
		{"operation-of-other-owner", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.op = func(*rollbackOperation) *rollbackOperation { return &rollbackOperation{owner: &RollbackContainment{}} }
		}},
		{"reader-of-other-setup", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.reader.setup = &SetupShard{}
		}},
		{"no-effect", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.effect = nil }},
		{"no-record", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.effect.record = nil }},
		{"guarded-source", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			recordWith(c, func(r *directFTSourceRecord) { r.roles.Guarded = true })
		}},
		{"relayed-source", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			recordWith(c, func(r *directFTSourceRecord) { r.roles.Relayed = true })
		}},
		{"no-header", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.selected.header = nil }},
		{"no-input", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.input = nil }},
		{"no-policy", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.policy = nil }},
		{"no-resources", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.resources = nil }},
		{"nothing-reserved", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.reserved = 0 }},
		{"no-result-owner", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) { c.resultOwner = nil }},
		{"header-without-lease", vm.ErrDRWAExecution, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.selected.header = &HeaderTimeContext{}
		}},
		{"origin-is-this-shard", vm.ErrDRWAExecution, false, func(r *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			recordWith(c, func(record *directFTSourceRecord) { record.origin.Shard = r.w.args.ShardCoordinator.SelfId() })
		}},
		{"allocation-refused", errClaudeCovNative, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.allocationErr = errClaudeCovNative
		}},
		{"allocation-writes-state", errValueEffectCompletion, false, func(r *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.allocate = func() { write(r) }
		}},
		{"no-destination-gas", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.destinationGas = 0 })},
		{"other-destination-gas", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.destinationGas-- })},
		{"carrier-over-reserved", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.carrierGas++ })},
		{"no-data-bytes", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.limits.dataBytes = 0 })},
		{"no-baseline-bytes", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.limits.baselineBytes = 0 })},
		{"baseline-over-data", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) {
			a.limits.baselineBytes = a.limits.dataBytes + 1
		})},
		{"carrier-under-leg", ErrCarrierUnderfunded, false, alloc(func(a *nativeDirectFTRecipientAllocation) { a.carrierGas-- })},
		{"credit-refused", errDirectHolderRoute, false, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.input.Arguments[1] = []byte{5}
		}},
		{"result-gas-over-remaining", ErrCarrierUnderfunded, true, alloc(func(a *nativeDirectFTRecipientAllocation) {
			a.resultGas = claudeCovSettlementGas - a.destinationGas + 1
		})},
		{"result-owner-refuses", errClaudeCovNative, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resultOwner = func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
				return nil, errClaudeCovNative
			}
		}},
		{"no-baseline", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resultOwner = func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) { return nil, nil }
		}},
		{"baseline-other-gas", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			owner := c.resultOwner
			c.resultOwner = func(o *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
				return owner(o, gas+1)
			}
		}},
		{"baseline-other-nonce", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			owner := c.resultOwner
			c.resultOwner = func(o *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
				result, err := owner(o, gas)
				result.Nonce++
				return result, err
			}
		}},
		{"result-owner-writes-state", errValueEffectCompletion, true, func(r *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			owner := c.resultOwner
			c.resultOwner = func(o *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
				write(r)
				return owner(o, gas)
			}
		}},
		{"baseline-marshal-fails", errClaudeCovNative, true, proto(&f2CovMarshalFault{Marshalizer: gogo, failAt: 1, err: errClaudeCovNative})},
		{"detach-unmarshal-fails", errClaudeCovNative, true, proto(&claudeCovUnmarshalFault{Marshalizer: gogo, err: errClaudeCovNative})},
		{"frozen-marshal-fails", errClaudeCovNative, true, proto(&f2CovMarshalFault{Marshalizer: gogo, failAt: 2, err: errClaudeCovNative})},
		{"verified-marshal-fails", errClaudeCovNative, true, proto(&f2CovMarshalFault{Marshalizer: gogo, failAt: 3, err: errClaudeCovNative})},
		{"result-verification-refuses", errClaudeCovNative, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.verify = func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error { return errClaudeCovNative }
		}},
		{"verification-changes-result", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.verify = func(_ *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
				result.Data = append(result.Data, 0)
				return nil
			}
		}},
		{"verification-changes-output", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.verify = func(output *vmcommon.VMOutput, _ *smartContractResult.SmartContractResult) error {
				output.ReturnCode = vmcommon.UserError
				return nil
			}
		}},
		{"verification-changes-remaining-gas", errValueEffectCompletion, true, func(_ *claudeCovRecipientWorld, c *claudeCovSettlementCall) {
			c.resources.verify = func(output *vmcommon.VMOutput, _ *smartContractResult.SmartContractResult) error {
				output.GasRemaining = 1
				return nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newClaudeCovRecipientWorld(t)
			c := r.settlementCall(t)
			tc.change(r, c)
			if tc.name == "header-without-lease" {
				require.False(t, c.selected.header.WasBound(), "a zero-value capability was never issued by the native owner")
			}
			root, journal, outputs := r.state(t)
			out, result, gas, err := r.settle(c)
			require.ErrorIs(t, err, tc.want)
			if tc.name == "header-without-lease" {
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			require.Nil(t, out)
			require.Nil(t, result)
			require.Zero(t, gas)
			r.requireUnchanged(t, root, journal, outputs)
			require.Zero(t, r.balance(t, r.dest).Sign())
			// Refusals after the credit observed a real native credit
			// that the original rollback removed.
			require.Equal(t, tc.credited, r.current.calls == 1)
		})
	}
}

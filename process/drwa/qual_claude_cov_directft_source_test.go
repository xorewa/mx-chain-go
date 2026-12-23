package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/guardian"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTOriginalConsumer is the test-scoped selected executor of the
// native transaction processor's DRWA direct-holder original branch
// (shardProcess.go processDRWAOriginal). It only retains the native original
// and the processor's own source authentication; it executes nothing.
type claudeDirectFTOriginalConsumer struct {
	*testscommon.SCProcessorMock
	calls int
	tx    *nativeTx.Transaction
	auth  *nativeValidation.LeaseOriginalAuthentication
}

func (s *claudeDirectFTOriginalConsumer) SelectDRWADirectHolderOriginal(tx *nativeTx.Transaction) bool {
	return bytes.HasPrefix(tx.Data, []byte(core.BuiltInFunctionESDTTransfer+"@")) ||
		bytes.HasPrefix(tx.Data, []byte(core.BuiltInFunctionESDTNFTTransfer+"@")) ||
		bytes.HasPrefix(tx.Data, []byte(NativeInitialSupplyFunctionName+"@"))
}

func (s *claudeDirectFTOriginalConsumer) ExecuteDRWADirectHolderOriginal(tx *nativeTx.Transaction, _, _ state.UserAccountHandler,
	auth *nativeValidation.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	s.calls++
	s.tx, s.auth = tx, auth
	return vmcommon.Ok, nil
}

// claudeDirectFTSourceWorld is the synthetic holder world with an opened
// native block, the bound F07 native current control and the real native
// transaction processor of qual_claude_holder_original_synthetic_test.go
// (L74-147). A key-controlled synthetic sender signs one ESDTTransfer
// original to a holder of another shard; the processor's own source
// authentication of that original is retained. The retained funding and
// open-effect owners are the real writers over the same native store.
// Labelled synthetic key, balance, fee mock, tariff and limits only.
type claudeDirectFTSourceWorld struct {
	c                          *claudeHolderWorld
	ctx                        *HeaderTimeContext
	setup                      *SetupShard
	codec                      *registrationRecords
	source                     nativeValidation.NativeValidationSource
	store                      *qualNativeStore
	funding                    *CarrierFunding
	effects                    *OpenEffects
	tx                         *nativeTx.Transaction
	auth                       *nativeValidation.NativeOriginalSourceAuthorization
	lease                      *nativeValidation.LeaseOriginalAuthentication
	facts                      nativeValidation.NativeOriginalSourceFacts
	token, sender, destination []byte
	quantity                   *big.Int
	payload                    []byte
	binding                    positionTransferBinding
	price                      CarrierPrice
	preparedPosition           bool
	processor                  interface {
		ProcessTransaction(*nativeTx.Transaction) (vmcommon.ReturnCode, error)
	}
	consumer *claudeDirectFTOriginalConsumer
	signer   crypto.PrivateKey
}

func newClaudeDirectFTSourceWorld(t *testing.T) *claudeDirectFTSourceWorld {
	t.Helper()
	return newClaudeDirectFTSourceWorldShaped(t, nil)
}

// claudeDirectFTShape selects the signed original's destination, receiver
// and call data; nil selects the remote FT source original.
type claudeDirectFTShape func(c *claudeHolderWorld, ctx *HeaderTimeContext, sender, token []byte, quantity *big.Int) (destination, receiver []byte, data string)

func newClaudeDirectFTSourceWorldShaped(t *testing.T, shape claudeDirectFTShape) *claudeDirectFTSourceWorld {
	t.Helper()
	return newClaudeDirectFTSourceWorldWithHolder(t, shape, false)
}

func newClaudeDirectFTSourceWorldWithHolder(t *testing.T, shape claudeDirectFTShape, finalizeSender bool) *claudeDirectFTSourceWorld {
	return newClaudeDirectFTSourceWorldWithOptions(t, shape, finalizeSender, nil)
}

// x40SourceOriginalOptions changes only the labelled synthetic original
// construction. Existing qualification specimens keep their prior bytes.
type x40SourceOriginalOptions struct {
	key             crypto.PrivateKey
	address         []byte
	fee             process.FeeHandler
	balance         *big.Int
	gasPrice        uint64
	gasExtra        uint64
	price           *CarrierPrice
	quantity        *big.Int
	initialQuantity *big.Int
	hostileSample   bool
	preparePosition bool
	priceSource     CarrierPriceSource // test-only selection of the installed schedule owner
}

func newClaudeDirectFTSourceWorldWithOptions(t *testing.T, shape claudeDirectFTShape,
	finalizeSender bool, options *x40SourceOriginalOptions) *claudeDirectFTSourceWorld {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	var ctx *HeaderTimeContext
	if !finalizeSender {
		_, _, ctx = c.prepare(HolderEligibilityDecision, c.w.holder)
	}
	t.Cleanup(func() { c.clock.End(ctx) })
	a := c.a
	container := builtInFunctions.NewBuiltInFunctionContainer()
	// The native type handler classifies by the container's identifier only.
	require.NoError(t, container.Add(core.BuiltInFunctionESDTTransfer, &processMock.BuiltInFunctionStub{}))
	require.NoError(t, container.Add(core.BuiltInFunctionESDTNFTTransfer, &processMock.BuiltInFunctionStub{}))
	require.NoError(t, container.Add(NativeInitialSupplyFunctionName, &processMock.BuiltInFunctionStub{}))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	var fee process.FeeHandler = &economicsmocks.EconomicsHandlerMock{ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }}
	if options != nil {
		require.NotNil(t, options.fee)
		fee = options.fee
	}
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: a.codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: a.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: c.w.n.coord,
		FeeHandler: fee, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "T",
	}
	consumer := &claudeDirectFTOriginalConsumer{SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("selected original cannot fall back to generic builtin")
			return vmcommon.ExecutionFailed, errDirectHolderRoute
		},
	}}
	esdt, err := parsers.NewESDTTransferParser(source.ProtoMarshalizer)
	require.NoError(t, err)
	types, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: source.Converter, ShardCoordinator: source.Coordinator, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdt, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(source.ProtoMarshalizer, forking.NewGenericEpochNotifier(), 2)
	require.NoError(t, err)
	p, err := nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{
		Accounts: c.n.store, Hasher: source.Hasher, PubkeyConv: source.Converter, Marshalizer: source.ProtoMarshalizer,
		SignMarshalizer: source.SignMarshalizer, ShardCoordinator: source.Coordinator, ScProcessor: consumer,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxTypeHandler: types, EconomicsFee: fee,
		ReceiptForwarder: &processMock.IntermediateTransactionHandlerMock{}, BadTxForwarder: &processMock.IntermediateTransactionHandlerMock{},
		ScrForwarder: &processMock.IntermediateTransactionHandlerMock{}, ArgsParser: source.ArgsParser,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, EnableEpochsHandler: flags, TxVersionChecker: source.VersionChecker,
		GuardianChecker: guarded, TxLogsProcessor: &processMock.TxLogsProcessorStub{}, DRWAOriginalSource: &source,
	})
	require.NoError(t, err)
	var key crypto.PrivateKey
	var sender []byte
	if options == nil {
		candidateKey, pub := source.KeyGen.GeneratePair()
		sender, err = pub.ToByteArray()
		require.NoError(t, err)
		for attempt := 0; source.Coordinator.ComputeId(sender) != c.w.n.shard && attempt < 256; attempt++ {
			candidateKey, pub = source.KeyGen.GeneratePair()
			sender, err = pub.ToByteArray()
			require.NoError(t, err)
		}
		key = candidateKey
	} else {
		require.NotNil(t, options.key)
		key = options.key
		sender, err = key.GeneratePublic().ToByteArray()
		require.NoError(t, err)
		require.Equal(t, options.address, sender)
	}
	require.Equal(t, c.w.n.shard, source.Coordinator.ComputeId(sender))
	account, err := c.n.store.LoadAccount(sender)
	require.NoError(t, err)
	balance := big.NewInt(100) // original labelled synthetic balance
	if options != nil {
		require.NotNil(t, options.balance)
		balance = new(big.Int).Set(options.balance)
	}
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(balance))
	require.NoError(t, c.n.store.SaveAccount(account))
	c.w.commit()
	if finalizeSender {
		c.w.holder = bytes.Clone(sender)
		_, ctx = c.bothFinal()
	}
	token := []byte(sp238SToken)
	quantity := big.NewInt(7) // labelled synthetic amount
	if options != nil && options.quantity != nil {
		require.Positive(t, options.quantity.Sign())
		quantity = new(big.Int).Set(options.quantity)
	}
	if options != nil && options.preparePosition {
		initial := quantity
		if options.initialQuantity != nil {
			initial = options.initialQuantity
		}
		ctx = x40PrepareSourcePositionBeforeOriginal(t, c, ctx, sender, token, initial)
	}
	destination := sp241SHolder(t, 1)
	receiver := destination
	data := core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(quantity.Bytes())
	if shape != nil {
		destination, receiver, data = shape(c, ctx, sender, token, quantity)
	} else {
		require.NotEqual(t, c.w.n.shard, source.Coordinator.ComputeId(destination))
	}
	tx := &nativeTx.Transaction{Nonce: 0, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasPrice: 1, GasLimit: 30000,
		ChainID: []byte(source.ChainID), Version: core.InitialVersionOfTransaction, Data: []byte(data)}
	if options != nil {
		if options.hostileSample {
			invalid := *tx
			before, e := c.n.store.GetExistingAccount(sender)
			require.NoError(t, e)
			beforeBalance := new(big.Int).Set(before.(state.UserAccountHandler).GetBalance())
			beforeNonce := before.(state.UserAccountHandler).GetNonce()
			invalidSigning, e := invalid.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
			require.NoError(t, e)
			invalid.Signature, e = source.Signer.Sign(key, invalidSigning)
			require.NoError(t, e)
			require.ErrorIs(t, fee.CheckValidityTxValues(&invalid), process.ErrInsufficientGasPriceInTx)
			_, e = p.ProcessTransaction(&invalid)
			require.Error(t, e, "invalid Q01 sample must fail native transaction validation")
			after, e := c.n.store.GetExistingAccount(sender)
			require.NoError(t, e)
			require.Equal(t, beforeBalance, after.(state.UserAccountHandler).GetBalance())
			require.Equal(t, beforeNonce, after.(state.UserAccountHandler).GetNonce())
			require.Zero(t, consumer.calls)
		}
		tx.GasPrice = options.gasPrice
		tx.GasLimit = fee.ComputeGasLimit(tx) + options.gasExtra
		require.NoError(t, fee.CheckValidityTxValues(tx))
	}
	signing, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, signing)
	require.NoError(t, err)
	rc, err := p.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, rc)
	require.Equal(t, 1, consumer.calls)
	auth := consumer.auth.NativeSourceAuthorization()
	require.NotNil(t, auth)
	require.True(t, auth.MatchesOriginal(tx, c.w.n.shard))
	if c.n.store.JournalLen() != 0 {
		c.w.commit()
	}

	setup := c.w.setup
	// The retained-resource budget of the sp223 host world
	// (qual_sp223_host_world_test.go L74-78): only the budget record itself
	// is retained. This world runs no programme genesis writer.
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	account, err = c.n.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	held, _, err := account.(state.UserAccountHandler).RetrieveValue(budgetKey)
	require.NoError(t, err)
	require.Empty(t, held)
	budget := binary.BigEndian.AppendUint64(nil, 1)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(budgetKey)+32))
	budget = binary.BigEndian.AppendUint64(budget, 0)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, c.n.store, budgetKey, budget)
	c.w.commit()
	_, epoch, _, _, err := ctx.ExecutionCoordinates()
	require.NoError(t, err)
	price := sp279Old // existing synthetic fixture tariff, not adopted
	if options != nil && options.priceSource != nil {
		price = CarrierPrice{} // the installed schedule, including absent prices, is the sole pricing input
	}
	if options != nil && options.price != nil {
		price = *options.price
	}
	var prices CarrierPriceSource
	if options != nil && options.priceSource != nil {
		prices = options.priceSource
	} else {
		prices, err = NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
		require.NoError(t, err)
	}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: c.n.store, Marshaller: setup.codec.marshaller, Hasher: setup.codec.hasher,
		Block:  &sp223Block{epoch: epoch, hash: []byte("labelled synthetic block"), header: []byte("labelled synthetic header")},
		Prices: prices, Limits: sp223Ample(), RecordBytes: setup.codec.maxBytes})
	require.NoError(t, err)
	effects := setup.args.Effects
	if _, _, e := effects.Read(token); e != nil {
		require.ErrorIs(t, e, ErrOpenEffects)
		require.NoError(t, effects.Initialize(token))
		c.w.commit()
	}
	count, _, err := effects.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	return &claudeDirectFTSourceWorld{c: c, ctx: ctx, setup: setup, codec: setup.codec, source: source, store: c.n.store,
		funding: funding, effects: effects, tx: tx, auth: auth, lease: consumer.auth, facts: auth.Snapshot(), token: token, sender: sender,
		destination: destination, quantity: quantity, payload: setup.codec.hasher.Compute("labelled synthetic native payload"),
		binding: positionTransferBinding{token: bytes.Clone(token), epoch: 1}, price: price,
		preparedPosition: options != nil && options.preparePosition, processor: p, consumer: consumer, signer: key}
}

func (w *claudeDirectFTSourceWorld) accounting() *nativeValueSourceAccounting {
	return &nativeValueSourceAccounting{token: bytes.Clone(w.token), source: bytes.Clone(w.sender), destination: bytes.Clone(w.destination),
		sourceAuth: w.auth, funding: w.funding, effects: w.effects, available: sp279Total(w.price, 1), remote: true,
		stores: []state.AccountsAdapter{w.store}}
}

func (w *claudeDirectFTSourceWorld) reader() *setupLocalStateReader {
	return &setupLocalStateReader{current: &currentLifecycleReader{current: &currentLocalDependencies{codec: w.codec}}}
}

// record is the exact source record the gate must derive from the native
// observation and retained price at the opened block.
func (w *claudeDirectFTSourceWorld) record(t *testing.T, priceIdentity []byte) *directFTSourceRecord {
	t.Helper()
	shard, epoch, nonce, round, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	return &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, token: bytes.Clone(w.token)}, roles: w.auth.Snapshot(),
		origin:      SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round},
		destination: bytes.Clone(w.destination), cebEpoch: w.binding.epoch, quantity: new(big.Int).Set(w.quantity),
		nativePayloadDigest: bytes.Clone(w.payload), receiptIdentity: bytes.Clone(w.facts.OriginalHash),
		priceIdentity: bytes.Clone(priceIdentity), destinationGas: w.price.Destination, successGas: w.price.Success,
		refundGas: w.price.Refund, completionGas: w.price.Completion}
}

// priceIdentity is the retained pricing identity the real funding writer
// returns for this class, observed in an operation that is rolled back.
func (w *claudeDirectFTSourceWorld) priceIdentity(t *testing.T) []byte {
	t.Helper()
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	var identity []byte
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(boundary, w.store, func() error {
			reservation, e := w.funding.Accept(directFTKind, w.codec.hasher.Compute("labelled synthetic probe"), 1, sp279Total(w.price, 1))
			if e != nil {
				return e
			}
			identity = bytes.Clone(reservation.Identity)
			return errClaudeDirectFT
		})
	})
	require.ErrorIs(t, err, errClaudeDirectFT)
	require.Zero(t, w.store.JournalLen())
	return identity
}

// identity is the value effect the gate's own record encoding derives.
func (w *claudeDirectFTSourceWorld) identity(t *testing.T) ([]byte, valueEffectIdentity) {
	t.Helper()
	raw, identity, err := encodeDirectFTSourceRecord(w.codec, w.c.domain, w.record(t, w.priceIdentity(t)), claudeDirectFTLimits)
	require.NoError(t, err)
	return raw, identity
}

// gate is the source gate as CheckTransfer leaves it for an admitted
// synthetic owner: identity, physical limits and payload digest bound.
func (w *claudeDirectFTSourceWorld) gate(t *testing.T, owner *claudeDirectFTSourceOwner) *nativeDirectFTSourceGate {
	t.Helper()
	_, identity := w.identity(t)
	owner.identity = identity
	return &nativeDirectFTSourceGate{owner: owner, reader: w.reader(), header: w.ctx, binding: cloneDirectBinding(w.binding),
		auth: w.auth, accounting: w.accounting(), quantity: new(big.Int).Set(w.quantity), identity: &identity,
		domain: bytes.Clone(w.c.domain), payloadDigest: bytes.Clone(w.payload), physicalLimits: claudeDirectFTLimits}
}

func (w *claudeDirectFTSourceWorld) recordKey(t *testing.T) []byte {
	t.Helper()
	key, err := directFTSourceRecordKey(w.codec, w.facts.OriginalHash)
	require.NoError(t, err)
	return key
}

func (w *claudeDirectFTSourceWorld) systemValue(t *testing.T, key []byte) []byte {
	t.Helper()
	account, err := w.codec.state.systemAccount()
	require.NoError(t, err)
	value, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	return value
}

func (w *claudeDirectFTSourceWorld) putSystem(t *testing.T, key, value []byte) {
	t.Helper()
	account, err := w.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(key, value))
	require.NoError(t, w.store.SaveAccount(account))
}

// inOperation runs body in one native operation of the source store and
// then always rolls it back with a sentinel; it proves the rollback.
func (w *claudeDirectFTSourceWorld) inOperation(t *testing.T, body func(*RollbackContainment, *rollbackOperation)) {
	t.Helper()
	root, journal := qualSP224State(t, w.store)
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		body(boundary, op)
		return nil, errClaudeDirectFT
	})
	require.ErrorIs(t, err, errClaudeDirectFT)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

func (w *claudeDirectFTSourceWorld) absent(t *testing.T, identity valueEffectIdentity) {
	t.Helper()
	held, err := w.funding.Read(directFTKind, identity.effect)
	require.NoError(t, err)
	require.Nil(t, held)
	require.Empty(t, w.systemValue(t, w.recordKey(t)))
}

// The gate's reserve, on the processor's genuine source authorization: the
// real funding and open-effect writers reserve before debit, the record is
// derived from the native observation and retained price, the synthetic
// terminal and record owners see the exact identity, key and size, and no
// source record is written. The operation rolls back completely.
func TestQualClaudeCovDirectFTGateReserveAccepted(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	raw, identity := w.identity(t)
	owner := &claudeDirectFTSourceOwner{}
	gate := w.gate(t, owner)
	w.inOperation(t, func(boundary *RollbackContainment, op *rollbackOperation) {
		require.NoError(t, op.withWrite(boundary, w.store, gate.reserve))
		require.Equal(t, 1, owner.readinessCalls)
		require.Equal(t, 1, owner.reserveCalls)
		require.True(t, sameNativeValueEffect(identity, owner.gotReadinessIdentity))
		require.True(t, sameNativeValueEffect(identity, owner.gotReserveIdentity))
		require.Equal(t, *gate.accounting.reservation, owner.gotReadiness)
		require.Equal(t, w.recordKey(t), owner.gotKey)
		require.EqualValues(t, len(raw), owner.gotSize)
		require.Equal(t, w.recordKey(t), gate.recordKey)
		require.Equal(t, raw, gate.record)
		require.True(t, sameNativeValueEffect(identity, *gate.accounting.identity))
		require.Equal(t, w.price, gate.accounting.reservation.Price)
		require.NoError(t, gate.accounting.verifyOpen())
		// Reservation is not persistence: the record key is still empty.
		require.Empty(t, w.systemValue(t, gate.recordKey))
		retained, err := w.funding.Read(directFTKind, identity.effect)
		require.NoError(t, err)
		require.Equal(t, CarrierOpen, retained.Phase)
	})
	w.absent(t, identity)
}

// Each case changes exactly one input or owner answer of the accepted
// reserve. The gate refuses with the exact cause, binds no record, calls no
// later owner, and the whole operation rolls back.
func TestQualClaudeCovDirectFTGateReserveRefusals(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	shard, _, nonce, round, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	clock := qualHeaderTimeOwner(t)
	otherShard, err := clock.Begin(&block.HeaderV3{ShardID: shard + 1, Epoch: 10, Nonce: nonce, Round: round, TimestampMs: 20, ChainID: []byte("synthetic")})
	require.NoError(t, err)
	defer clock.End(otherShard)
	_, identity := w.identity(t)
	for _, tc := range []struct {
		name               string
		change             func(*testing.T, *nativeDirectFTSourceGate, *claudeDirectFTSourceOwner)
		want               error
		readiness, reserve int
		accounted          bool
	}{
		{name: "no admitted identity", change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) { g.identity = nil },
			want: errDirectHolderRoute},
		{name: "source accounting of another token", change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) {
			g.accounting.token = []byte("OTHER-abcdef")
		}, want: errOrderedBatch},
		{name: "header of another shard", change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) { g.header = otherShard },
			want: errDirectHolderRoute, accounted: true},
		{name: "identity is not the record's commitment", change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) {
			changed := detachNativeValueEffect(*g.identity)
			changed.commitment = w.codec.hasher.Compute("labelled synthetic other commitment")
			g.identity = &changed
		}, want: errDirectHolderRoute, accounted: true},
		{name: "payload digest not native width", change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) {
			g.payloadDigest = g.payloadDigest[1:]
		}, want: errDirectHolderRoute, accounted: true},
		{name: "terminal readiness refused", change: func(_ *testing.T, _ *nativeDirectFTSourceGate, o *claudeDirectFTSourceOwner) {
			o.readinessErr = errClaudeDirectFT
		}, want: errClaudeDirectFT, readiness: 1, accounted: true},
		{name: "terminal readiness writes", change: func(t *testing.T, _ *nativeDirectFTSourceGate, o *claudeDirectFTSourceOwner) {
			o.onReadiness = func() error {
				w.putSystem(t, []byte("labelled synthetic readiness write"), []byte{1})
				return nil
			}
		}, want: errDirectHolderRoute, readiness: 1, accounted: true},
		{name: "competing source record already retained", change: func(t *testing.T, g *nativeDirectFTSourceGate, _ *claudeDirectFTSourceOwner) {
			w.putSystem(t, w.recordKey(t), []byte("labelled synthetic competing record"))
		}, want: errDirectHolderRoute, readiness: 1, accounted: true},
		{name: "record resource owner refuses", change: func(_ *testing.T, _ *nativeDirectFTSourceGate, o *claudeDirectFTSourceOwner) {
			o.reserveErr = errClaudeDirectFT
		}, want: errClaudeDirectFT, readiness: 1, reserve: 1, accounted: true},
		{name: "record resource owner persists a competing record", change: func(t *testing.T, _ *nativeDirectFTSourceGate, o *claudeDirectFTSourceOwner) {
			o.onReserve = func() error {
				w.putSystem(t, w.recordKey(t), []byte("labelled synthetic competing record"))
				return nil
			}
		}, want: errDirectHolderRoute, readiness: 1, reserve: 1, accounted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &claudeDirectFTSourceOwner{}
			gate := w.gate(t, owner)
			w.inOperation(t, func(boundary *RollbackContainment, op *rollbackOperation) {
				require.NoError(t, op.withWrite(boundary, w.store, func() error {
					tc.change(t, gate, owner)
					return nil
				}))
				err := op.withWrite(boundary, w.store, gate.reserve)
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, tc.readiness, owner.readinessCalls)
				require.Equal(t, tc.reserve, owner.reserveCalls)
				require.Empty(t, gate.recordKey)
				require.Empty(t, gate.record)
				if tc.accounted {
					// Only the funding/accumulator reservation precedes the
					// refusal; it is reverted with the original operation.
					require.NotNil(t, gate.accounting.reservation)
				} else {
					require.Nil(t, gate.accounting.reservation)
					require.Nil(t, gate.accounting.identity)
				}
			})
			w.absent(t, identity)
		})
	}
}

// persistRecord is the sole physical write of the reserved record. Within
// the original operation the record is written once, read back exactly,
// and the open accounting stays associated with it.
func TestQualClaudeCovDirectFTGatePersistRecord(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	raw, identity := w.identity(t)
	reserved := func(t *testing.T, boundary *RollbackContainment, op *rollbackOperation) (*nativeDirectFTSourceGate, *claudeDirectFTSourceOwner) {
		t.Helper()
		owner := &claudeDirectFTSourceOwner{}
		gate := w.gate(t, owner)
		require.NoError(t, op.withWrite(boundary, w.store, gate.reserve))
		return gate, owner
	}
	t.Run("accepted", func(t *testing.T) {
		w.inOperation(t, func(boundary *RollbackContainment, op *rollbackOperation) {
			gate, _ := reserved(t, boundary, op)
			require.NoError(t, gate.persistRecord(op, boundary))
			require.Equal(t, raw, w.systemValue(t, w.recordKey(t)))
			decoded, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, w.systemValue(t, w.recordKey(t)), claudeDirectFTLimits)
			require.NoError(t, err)
			require.True(t, sameNativeValueEffect(identity, decoded.identity))
			require.Equal(t, w.facts.OriginalHash, decoded.roles.OriginalHash)
			require.Equal(t, w.facts.Sender, decoded.roles.Sender)
			require.Equal(t, w.facts.FeePayer, decoded.roles.FeePayer)
			require.Empty(t, decoded.roles.Guardian)
			require.Empty(t, decoded.roles.Relayer)
			require.False(t, decoded.roles.Guarded || decoded.roles.Relayed)
			require.Equal(t, w.destination, decoded.destination)
			require.Zero(t, w.quantity.Cmp(decoded.quantity))
			require.NoError(t, gate.accounting.verifyOpen())
			// The record is written once: a second persist is refused and
			// does not overwrite it.
			require.ErrorIs(t, gate.persistRecord(op, boundary), errDirectHolderRoute)
			require.Equal(t, raw, w.systemValue(t, w.recordKey(t)))
		})
		w.absent(t, identity)
	})
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *nativeDirectFTSourceGate, *RollbackContainment, *rollbackOperation)
		want   error
		prior  []byte
	}{
		{name: "accounting holds another effect", want: errDirectHolderRoute,
			change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *RollbackContainment, _ *rollbackOperation) {
				changed := detachNativeValueEffect(*g.accounting.identity)
				changed.effect = w.codec.hasher.Compute("labelled synthetic other effect")
				g.accounting.identity = &changed
			}},
		{name: "no reserved record", want: errDirectHolderRoute,
			change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *RollbackContainment, _ *rollbackOperation) {
				g.record = nil
			}},
		{name: "held record altered", want: errDirectHolderRoute,
			change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *RollbackContainment, _ *rollbackOperation) {
				g.record = bytes.Clone(g.record)
				g.record[len(g.record)-1] ^= 0x01
			}},
		{name: "reserved key of another original", want: errDirectHolderRoute,
			change: func(_ *testing.T, g *nativeDirectFTSourceGate, _ *RollbackContainment, _ *rollbackOperation) {
				g.recordKey = append(bytes.Clone(g.recordKey), 0)
			}},
		{name: "competing record written after reservation", want: errDirectHolderRoute, prior: []byte("labelled synthetic competing record"),
			change: func(t *testing.T, _ *nativeDirectFTSourceGate, boundary *RollbackContainment, op *rollbackOperation) {
				require.NoError(t, op.withWrite(boundary, w.store, func() error {
					w.putSystem(t, w.recordKey(t), []byte("labelled synthetic competing record"))
					return nil
				}))
			}},
		{name: "retained funding no longer open", want: errOrderedBatch,
			change: func(t *testing.T, g *nativeDirectFTSourceGate, boundary *RollbackContainment, op *rollbackOperation) {
				require.NoError(t, op.withWrite(boundary, w.store, func() error {
					out, e := w.funding.Outcome(directFTKind, g.identity.effect, 0, w.price.Completion)
					require.True(t, out.Terminal)
					return e
				}))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w.inOperation(t, func(boundary *RollbackContainment, op *rollbackOperation) {
				gate, _ := reserved(t, boundary, op)
				tc.change(t, gate, boundary, op)
				require.ErrorIs(t, gate.persistRecord(op, boundary), tc.want)
				if tc.prior == nil {
					require.Empty(t, w.systemValue(t, w.recordKey(t)))
				} else {
					require.Equal(t, tc.prior, w.systemValue(t, w.recordKey(t)))
				}
			})
			w.absent(t, identity)
		})
	}
}

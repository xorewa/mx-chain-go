package drwa

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The fixture promotes both sender decisions and uses the signed native
// original, the real AccountsDB and the protected position map for debit.
func x25DirectFTSource(t *testing.T) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *claudeDirectFTSourceOwner) {
	t.Helper()
	w := newClaudeDirectFTSourceWorldWithHolder(t, nil, true)
	return x25DirectFTSourceFromWorld(t, w)
}

func x25DirectFTSourceFromWorld(t *testing.T, w *claudeDirectFTSourceWorld) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *claudeDirectFTSourceOwner) {
	t.Helper()
	root, err := w.store.RootHash()
	require.NoError(t, err)
	cfg, _ := qualContainmentArgs(t, w.store.backing)
	cfg.ProtectedChildRoot, err = NewSupplyPositionRootDecoder(w.codec.marshaller, w.codec.hasher, w.codec.maxBytes, w.setup.args.AmountBytes)
	require.NoError(t, err)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	// The active route, accounting and finality checks compare the exact
	// native account adapter. The retained-history readers keep their paired
	// wrappers over the same journal.
	w.store.AccountsAdapter = db
	w.setup.args.Accounts = db
	w.codec.state.accounts = db
	w.funding.args.Accounts = db
	w.funding.codec.state.accounts = db
	w.effects.codec.state.accounts = db
	w.c.a.args.Accounts = db
	w.c.a.codec.state.accounts = db
	w.c.n.imp.args.Accounts = db
	w.c.source.HeaderTimeSource = qualClockSource(w.c.clock, db)

	binding := cloneDirectBinding(w.binding)
	binding.cebHash = bytes.Clone(w.c.w.ceb.hash)
	binding.maxLegs, binding.maxKeys = 1, 1
	version := core.NotSpecified
	binding.leafVersion = &version
	records := w.setup.records
	view := w.c.w.ceb.body
	shard := w.setup.args.Coordinator.SelfId()
	supply, position, err := setupInitialRecords(records, lifecycleReadView{token: w.token, tokenType: view.tokenType,
		supplyOrigin: view.supplyOrigin, supplyOriginShard: view.supplyOriginShard, closurePlan: view.closurePlan}, shard)
	require.NoError(t, err)
	supplyKey, err := records.outerKey(supplyStatePrefix, w.token)
	require.NoError(t, err)
	positionKey, err := records.outerKey(positionTrackingPrefix, w.token)
	require.NoError(t, err)
	if len(supply) != 0 {
		initialized, err := records.decodeSupplyRecord(supply)
		require.NoError(t, err)
		initialized.accounting.cumulativeIssued.Set(w.quantity)
		initialized.accounting.liveSupply.Set(w.quantity)
		raw, err := records.encodeSupplyRecord(initialized)
		require.NoError(t, err)
		w.putSystem(t, supplyKey, raw)
	}
	w.putSystem(t, positionKey, position)
	initialPosition, err := records.decodePositionRecord(position)
	require.NoError(t, err)
	positionLeaf, err := records.positionKey(w.token, core.Fungible, 0, w.sender)
	require.NoError(t, err)
	require.NoError(t, records.writePositionMap(db, localSetupState{positions: initialPosition, positionRaw: position},
		[]positionLeafChange{{key: positionLeaf, final: w.quantity.Bytes()}}, binding.maxKeys, binding.leafVersion))

	sender, err := db.GetExistingAccount(w.sender)
	require.NoError(t, err)
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
	raw, err := w.codec.marshaller.Marshal(&esdt.ESDigitalToken{Value: w.quantity})
	require.NoError(t, err)
	require.NoError(t, sender.(state.UserAccountHandler).SaveKeyValue(tokenKey, raw))
	require.NoError(t, db.SaveAccount(sender))
	_, err = db.Commit()
	require.NoError(t, err)

	_, identity := w.identity(t)
	source := &claudeDirectFTSourceOwner{identity: identity, limits: claudeDirectFTLimits, payload: bytes.Clone(w.payload)}
	owner := w.executeOwner(&claudeDirectFTCurrent{binding: binding}, source)
	owner.args.Builtins = routeBuiltinArgs(db, w.source.Coordinator, w.sender)
	// The test schedule accounts for at least the fixture's retained work.
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = sp279Total(w.price, 1)
	owner.args.GasSchedule = &testscommon.GasScheduleNotifierMock{GasSchedule: owner.args.Builtins.GasMap}
	return w, owner, source
}

func x25SourceBalance(t *testing.T, w *claudeDirectFTSourceWorld) *big.Int {
	t.Helper()
	sender, err := w.store.GetExistingAccount(w.sender)
	require.NoError(t, err)
	user := sender.(state.UserAccountHandler)
	if len(user.GetRootHash()) == 0 {
		return new(big.Int)
	}
	key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
	raw, _, err := user.RetrieveValue(key)
	require.NoError(t, err)
	if len(raw) == 0 {
		return new(big.Int)
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(t, w.codec.marshaller.Unmarshal(value, raw))
	return value.Value
}

func TestQualX25DirectFTSourceDebitsAndRetainsOriginal(t *testing.T) {
	w, owner, source := x25DirectFTSource(t)
	raw, identity := w.identity(t)
	require.Zero(t, x25SourceBalance(t, w).Cmp(w.quantity))
	positions := w.setup.records
	positionKey, err := positions.outerKey(positionTrackingPrefix, w.token)
	require.NoError(t, err)
	beforePosition, err := positions.decodePositionRecord(w.systemValue(t, positionKey))
	require.NoError(t, err)
	require.Zero(t, beforePosition.quantity.Cmp(w.quantity))
	out, err := owner.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Empty(t, out.OutputAccounts)
	require.Zero(t, x25SourceBalance(t, w).Sign())
	afterPosition, err := positions.decodePositionRecord(w.systemValue(t, positionKey))
	require.NoError(t, err)
	require.Zero(t, afterPosition.quantity.Sign())
	require.Equal(t, beforePosition.version+1, afterPosition.version)
	require.Equal(t, 1, source.finishCalls)
	require.Equal(t, 1, source.readCalls)
	require.NotSame(t, w.tx, source.gotOriginal)
	require.True(t, w.auth.MatchesOriginal(source.gotOriginal, w.facts.SourceShard))
	require.Equal(t, out.GasRemaining, source.gotRemaining)
	require.True(t, sameNativeValueEffect(source.identity, source.gotReadIdentity))

	require.Equal(t, raw, w.systemValue(t, w.recordKey(t)))
	retained, err := w.funding.Read(directFTKind, identity.effect)
	require.NoError(t, err)
	require.NotNil(t, retained)
	require.Equal(t, CarrierOpen, retained.Phase)
	count, _, err := w.effects.Read(w.token)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	receiptKey, err := sourceReceiptKey(w.codec, w.facts.OriginalHash)
	require.NoError(t, err)
	receipt, err := decodeSourceReceipt(w.codec, w.facts.OriginalHash, w.systemValue(t, receiptKey))
	require.NoError(t, err)
	require.Equal(t, SourceReceiptPending, receipt.Outcome)
	require.Equal(t, w.facts.FeePayer, receipt.Payer)
	require.Equal(t, w.record(t, source.gotFinishReservation.Identity).origin, receipt.Source)
	require.Equal(t, receipt.Source, receipt.Updated)
}

func TestQualX25DirectFTSourceRollsBackLateRefusals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		configure   func(*testing.T, *claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *claudeDirectFTSourceOwner)
		want        error
		finishCalls int
		readCalls   int
	}{
		{
			name: "original marshal error", want: errClaudeDirectFT,
			configure: func(_ *testing.T, w *claudeDirectFTSourceWorld, o *NativeDirectHolderOwner, _ *claudeDirectFTSourceOwner) {
				o.args.Source.ProtoMarshalizer = &f2CovMarshalFault{Marshalizer: w.source.ProtoMarshalizer, failAt: 1, err: errClaudeDirectFT}
			},
		},
		{
			name: "original unmarshal error", want: errClaudeDirectFT,
			configure: func(_ *testing.T, w *claudeDirectFTSourceWorld, o *NativeDirectHolderOwner, _ *claudeDirectFTSourceOwner) {
				o.args.Source.ProtoMarshalizer = &claudeCovUnmarshalFault{Marshalizer: w.source.ProtoMarshalizer, err: errClaudeDirectFT}
			},
		},
		{
			name: "native gas exceeds retained remainder", want: errDirectHolderRoute,
			configure: func(_ *testing.T, _ *claudeDirectFTSourceWorld, o *NativeDirectHolderOwner, _ *claudeDirectFTSourceOwner) {
				o.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = 7
			},
		},
		{
			name: "finish owner error", want: errClaudeDirectFT, finishCalls: 1,
			configure: func(_ *testing.T, _ *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				s.finishErr = errClaudeDirectFT
			},
		},
		{
			name: "finish owner changes its detached original", want: errDirectHolderRoute, finishCalls: 1,
			configure: func(_ *testing.T, _ *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				s.onFinish = func() error {
					s.gotOriginal.Nonce++
					return nil
				}
			},
		},
		{
			name: "competing source record", want: errDirectHolderRoute, finishCalls: 1,
			configure: func(t *testing.T, w *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				s.onFinish = func() error {
					w.putSystem(t, w.recordKey(t), []byte{1})
					return nil
				}
			},
		},
		{
			name: "source receipt write refuses previous value", want: ErrSourceReceiptInvalid, finishCalls: 1,
			configure: func(t *testing.T, w *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				key, err := sourceReceiptKey(w.codec, w.facts.OriginalHash)
				require.NoError(t, err)
				s.onFinish = func() error {
					w.putSystem(t, key, []byte{1})
					return nil
				}
			},
		},
		{
			name: "source readback error", want: errClaudeDirectFT, finishCalls: 1, readCalls: 1,
			configure: func(_ *testing.T, _ *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				s.readErr = errClaudeDirectFT
			},
		},
		{
			name: "source readback returns another effect", want: errDirectHolderRoute, finishCalls: 1, readCalls: 1,
			configure: func(_ *testing.T, _ *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				mismatch := detachNativeValueEffect(s.identity)
				mismatch.commitment[0] ^= 1
				s.read = &mismatch
			},
		},
		{
			name: "source record changes during readback", want: errDirectHolderRoute, finishCalls: 1, readCalls: 1,
			configure: func(t *testing.T, w *claudeDirectFTSourceWorld, _ *NativeDirectHolderOwner, s *claudeDirectFTSourceOwner) {
				s.onRead = func() error {
					w.putSystem(t, w.recordKey(t), []byte{1})
					return nil
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, owner, source := x25DirectFTSource(t)
			tc.configure(t, w, owner, source)
			root, journal := qualSP224State(t, w.store)
			out, err := owner.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			require.Equal(t, 1, source.reserveCalls, "refusal must follow reservation")
			require.Equal(t, tc.finishCalls, source.finishCalls)
			require.Equal(t, tc.readCalls, source.readCalls)
			require.True(t, w.auth.MatchesOriginal(w.tx, w.facts.SourceShard))
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.Zero(t, x25SourceBalance(t, w).Cmp(w.quantity))
			w.absent(t, source.identity)
			count, _, err := w.effects.Read(w.token)
			require.NoError(t, err)
			require.Zero(t, count)
			key, err := sourceReceiptKey(w.codec, w.facts.OriginalHash)
			require.NoError(t, err)
			require.Empty(t, w.systemValue(t, key))
		})
	}
}

func TestQualX25DirectFTSourceRefusesIncompleteReservation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		configure    func(*claudeDirectFTSourceWorld, *claudeDirectFTSourceOwner)
		want         error
		reserveCalls int
	}{
		{name: "funding rejects before identity and reservation are installed", want: ErrCarrierUnderfunded,
			configure: func(w *claudeDirectFTSourceWorld, _ *claudeDirectFTSourceOwner) {
				price := w.price
				price.Source = w.tx.GasLimit + 1
				w.funding.args.Prices = &sp279PriceStub{price: price}
			}},
		{name: "protected record reservation refuses", want: errClaudeDirectFT, reserveCalls: 1,
			configure: func(_ *claudeDirectFTSourceWorld, source *claudeDirectFTSourceOwner) {
				source.reserveErr = errClaudeDirectFT
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, owner, source := x25DirectFTSource(t)
			tc.configure(w, source)
			root, journal := qualSP224State(t, w.store)
			out, err := owner.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			require.Equal(t, 1, source.verifyCalls)
			require.Equal(t, tc.reserveCalls, source.reserveCalls)
			require.Zero(t, source.finishCalls)
			require.Zero(t, source.readCalls)
			require.True(t, w.auth.MatchesOriginal(w.tx, w.facts.SourceShard))
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.Zero(t, x25SourceBalance(t, w).Cmp(w.quantity))
			w.absent(t, source.identity)
			count, _, err := w.effects.Read(w.token)
			require.NoError(t, err)
			require.Zero(t, count)
			key, err := sourceReceiptKey(w.codec, w.facts.OriginalHash)
			require.NoError(t, err)
			require.Empty(t, w.systemValue(t, key))
		})
	}
}

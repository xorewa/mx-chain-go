package drwa

// SYNTHETIC in-process setup for one signed paid original. The position and
// supply specimen is committed as the selected parent before that original
// is authenticated; the actual native source operation still owns its debit.

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func x40PrepareSourcePositionBeforeOriginal(t *testing.T, c *claudeHolderWorld, ctx *HeaderTimeContext,
	sender, token []byte, quantity *big.Int) *HeaderTimeContext {
	t.Helper()
	setup := c.w.setup
	_, err := c.n.store.Commit()
	require.NoError(t, err)
	root, err := c.n.store.RootHash()
	require.NoError(t, err)
	cfg, _ := qualContainmentArgs(t, c.n.store.backing)
	cfg.ProtectedChildRoot, err = NewSupplyPositionRootDecoder(setup.codec.marshaller, setup.codec.hasher,
		setup.codec.maxBytes, setup.args.AmountBytes)
	require.NoError(t, err)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	c.n.store.AccountsAdapter = db
	setup.args.Accounts = db
	setup.codec.state.accounts = db
	setup.args.Dependencies.codec.state.accounts = db
	setup.args.Dependencies.current.codec.state.accounts = db
	setup.args.Effects.codec.state.accounts = db
	c.a.args.Accounts = db
	c.a.codec.state.accounts = db
	c.n.imp.args.Accounts = db
	if c.n.imp.holderPrior != nil {
		c.n.imp.holderPrior.codec.state.accounts = db
	}
	c.source.HeaderTimeSource = qualClockSource(c.clock, db)

	records := setup.records
	view := c.w.ceb.body
	shard := setup.args.Coordinator.SelfId()
	supply, position, err := setupInitialRecords(records, lifecycleReadView{token: token, tokenType: view.tokenType,
		supplyOrigin: view.supplyOrigin, supplyOriginShard: view.supplyOriginShard, closurePlan: view.closurePlan}, shard)
	require.NoError(t, err)
	if len(supply) != 0 {
		initialized, e := records.decodeSupplyRecord(supply)
		require.NoError(t, e)
		initialized.accounting.cumulativeIssued.Set(quantity)
		initialized.accounting.liveSupply.Set(quantity)
		supply, err = records.encodeSupplyRecord(initialized)
		require.NoError(t, err)
		supplyKey, e := records.outerKey(supplyStatePrefix, token)
		require.NoError(t, e)
		qualRecordPut(t, c.n.store, supplyKey, supply)
	}
	positionKey, err := records.outerKey(positionTrackingPrefix, token)
	require.NoError(t, err)
	qualRecordPut(t, c.n.store, positionKey, position)
	initialPosition, err := records.decodePositionRecord(position)
	require.NoError(t, err)
	positionLeaf, err := records.positionKey(token, core.Fungible, 0, sender)
	require.NoError(t, err)
	version := core.NotSpecified
	require.NoError(t, records.writePositionMap(db, localSetupState{positions: initialPosition, positionRaw: position},
		[]positionLeafChange{{key: positionLeaf, final: quantity.Bytes()}}, 1, &version))
	account, err := db.GetExistingAccount(sender)
	require.NoError(t, err)
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	raw, err := setup.codec.marshaller.Marshal(&esdt.ESDigitalToken{Value: new(big.Int).Set(quantity)})
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(tokenKey, raw))
	require.NoError(t, db.SaveAccount(account))
	_, err = db.Commit()
	require.NoError(t, err)
	_, activeHeader, _, err := c.n.imp.executingBlock()
	require.NoError(t, err)
	parent := &block.HeaderV3{}
	require.NoError(t, parent.Unmarshal(activeHeader))
	c.clock.End(ctx)
	c.n.commit(parent)
	next := c.n.next(false)
	ctx = c.open(next)
	return ctx
}

func x40DirectFTSourceFromPreparedWorld(t *testing.T, w *claudeDirectFTSourceWorld) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner) {
	t.Helper()
	require.True(t, w.preparedPosition)
	db, ok := w.store.AccountsAdapter.(*state.AccountsDB)
	require.True(t, ok)
	w.funding.args.Accounts = db
	w.funding.codec.state.accounts = db
	w.effects.codec.state.accounts = db
	binding := cloneDirectBinding(w.binding)
	binding.cebHash = append([]byte(nil), w.c.w.ceb.hash...)
	binding.maxLegs, binding.maxKeys = 1, 1
	version := core.NotSpecified
	binding.leafVersion = &version
	_, identity := w.identity(t)
	source := &claudeDirectFTSourceOwner{identity: identity, limits: claudeDirectFTLimits,
		payload: append([]byte(nil), w.payload...)}
	owner := w.executeOwner(&claudeDirectFTCurrent{binding: binding}, source)
	owner.args.Builtins = routeBuiltinArgs(db, w.source.Coordinator, w.sender)
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = sp279Total(w.price, 1)
	owner.args.GasSchedule = &testscommon.GasScheduleNotifierMock{GasSchedule: owner.args.Builtins.GasMap}
	return w, owner
}

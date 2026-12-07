package transaction

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	coretx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// An ordinary detached native fee-report DTO reads the stock economics
// owner. This does not construct an intercepted admission, verify signatures,
// validate an original, consume value or generate a result.
func TestQualF6OrdinaryNativeTransactionFeeView(t *testing.T) {
	root := filepath.Join("..", "..", "cmd", "node", "config")
	cfg, err := common.LoadEconomicsConfig(filepath.Join(root, "economics.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(root, "enableEpochs.toml"))
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochs)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: cfg, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(1), PubkeyConverter: converter,
		ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	marshaller := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	sender := bytes.Repeat([]byte{0x22}, 32)
	local := bytes.Repeat([]byte{0x44}, 32)
	remote := bytes.Repeat([]byte{0x33}, 32)

	type ordinaryRow struct {
		label      string
		data       []byte
		dest       []byte
		gas, nonce uint64
		amount     int64
	}
	rows := []ordinaryRow{
		{"value display", nil, local, 50000, 23, 300},
		{"memo display", []byte("memo"), local, 80000, 24, 700},
		// Same public ordinary result data shape used in the earlier
		// native economics receipt. Only metadata and fee are read.
		{"token display", []byte("ESDTTransfer@53414d504c452d616263646566@07"), remote, 313000, 25, 0},
	}
	const price = uint64(1000000000)
	for _, setting := range cfg.FeeSettings.GasLimitSettings {
		epoch := setting.EnableEpoch
		epochs.CheckEpoch(&block.Header{Epoch: epoch})
		processPrice := price
		if epoch >= epochCfg.EnableEpochs.GasPriceModifierEnableEpoch {
			processPrice = 10000000
		}
		for _, row := range rows {
			original := &coretx.Transaction{
				SndAddr: sender, RcvAddr: row.dest, Nonce: row.nonce,
				Value: big.NewInt(row.amount), Data: row.data, GasLimit: row.gas, GasPrice: price,
			}
			raw, e := marshaller.Marshal(original)
			require.NoError(t, e)
			dto := &coretx.Transaction{}
			require.NoError(t, marshaller.Unmarshal(dto, raw))
			require.Equal(t, original, dto)
			hash := hasher.Compute(string(raw))
			// Local display coordinates are intentionally provided by the
			// ordinary coordinator; this is not canonical or admission proof.
			metadata := &InterceptedTransaction{
				tx: dto, feeHandler: owner, hash: hash,
				sndShard: coordinator.ComputeId(sender), rcvShard: coordinator.ComputeId(row.dest),
				isForCurrentShard: coordinator.ComputeId(sender) == coordinator.SelfId() ||
					coordinator.ComputeId(row.dest) == coordinator.SelfId(),
			}
			require.Same(t, dto, metadata.Transaction())
			require.Equal(t, row.nonce, metadata.Nonce())
			require.Equal(t, sender, metadata.SenderAddress())
			require.Equal(t, coordinator.ComputeId(sender), metadata.SenderShardId())
			require.Equal(t, coordinator.ComputeId(row.dest), metadata.ReceiverShardId())
			require.True(t, metadata.IsForCurrentShard())
			require.Equal(t, hash, metadata.Hash())
			require.Equal(t, [][]byte{hash}, metadata.Identifiers())
			require.False(t, metadata.IsInterfaceNil())
			require.False(t, metadata.ShouldAllowDuplicates())
			require.Equal(t, "intercepted tx", metadata.Type())
			require.Contains(t, metadata.String(), "sender="+logger.DisplayByteSlice(sender))
			require.Contains(t, metadata.String(), "recv="+logger.DisplayByteSlice(row.dest)+", data="+hex.EncodeToString(row.data))

			intrinsic := uint64(50000 + 1500*len(row.data))
			expected := new(big.Int).SetUint64(intrinsic*price + (row.gas-intrinsic)*processPrice)
			require.Equal(t, intrinsic, owner.ComputeGasLimit(dto))
			require.Equal(t, expected, metadata.Fee())
			// The existing inner fee computation is exercised as detached
			// positive ordinary arithmetic only. The metadata classification
			// is supplied by this fixture; no wrapper, admission, payer or
			// account is constructed. In stock configuration, the fixed-era
			// component is observable without implying a legacy route is live.
			kind := process.MoveBalance
			if row.label == "token display" {
				kind = process.BuiltInFunctionCall
			}
			calculation := &baseTxProcessor{
				economicsFee: owner, enableEpochsHandler: flags,
				txTypeHandler: &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(got data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					require.Same(t, dto, got)
					return kind, kind, false
				}},
			}
			innerExpected := new(big.Int).SetUint64(row.gas * processPrice)
			if epoch >= epochCfg.EnableEpochs.FixRelayedBaseCostEnableEpoch {
				innerExpected = new(big.Int).Set(expected)
				if kind == process.MoveBalance {
					innerExpected.SetUint64(intrinsic * price)
				}
			}
			require.Equal(t, innerExpected, calculation.computeInnerTxFee(dto))
			after, e := marshaller.Marshal(dto)
			require.NoError(t, e)
			require.Equal(t, raw, after)
			t.Logf("ordinary native fee view epoch=%d row=%q intrinsic=%d fee=%s inner_component=%s", epoch, row.label, intrinsic, metadata.Fee(), innerExpected)
		}
	}
}

// Existing ordinary account metadata is read through the native account owner
// and actual shard coordinator. Fixture setup commits local usernames only;
// no transaction processor, debit, signature or value operation is run.
func TestQualF6OrdinaryNativeTransactionAccountView(t *testing.T) {
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	first := bytes.Repeat([]byte{0x22}, 32)
	second := bytes.Repeat([]byte{0x44}, 32)
	remote := bytes.Repeat([]byte{0x33}, 32)
	for _, record := range []struct {
		address []byte
		name    string
	}{{first, "morning"}, {second, "afternoon"}} {
		loaded, err := db.LoadAccount(record.address)
		require.NoError(t, err)
		account := loaded.(state.UserAccountHandler)
		account.SetUserName([]byte(record.name))
		require.NoError(t, db.SaveAccount(account))
	}
	root, err := db.Commit()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen())
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	p := &baseTxProcessor{accounts: db, shardCoordinator: coordinator}

	assertAccount := func(account state.UserAccountHandler, addr []byte, name string) {
		t.Helper()
		require.NotNil(t, account)
		require.Equal(t, addr, account.AddressBytes())
		require.Equal(t, []byte(name), account.GetUserName())
		require.Zero(t, account.GetNonce())
		require.Zero(t, account.GetBalance().Sign())
	}
	a, b, err := p.getAccounts(first, second)
	require.NoError(t, err)
	assertAccount(a, first, "morning")
	assertAccount(b, second, "afternoon")
	a, b, err = p.getAccounts(first, first)
	require.NoError(t, err)
	require.Same(t, a, b)
	assertAccount(a, first, "morning")
	a, b, err = p.getAccounts(first, remote)
	require.NoError(t, err)
	assertAccount(a, first, "morning")
	require.Nil(t, b)
	a, b, err = p.getAccounts(remote, second)
	require.NoError(t, err)
	require.Nil(t, a)
	assertAccount(b, second, "afternoon")
	a, err = p.getAccountFromAddress(first)
	require.NoError(t, err)
	assertAccount(a, first, "morning")
	a, err = p.getAccountFromAddress(remote)
	require.NoError(t, err)
	require.Nil(t, a)
	require.True(t, p.isCrossTxFromMe(first, remote))
	require.False(t, p.isCrossTxFromMe(remote, first))
	require.False(t, p.isCrossTxFromMe(first, second))
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}

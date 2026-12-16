package processing

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// A labelled generated-key mirror, executed by the installed factory route.
// It uses the native parser's strongest reachable material/CEB bounds and
// five signatures in every activation certificate, never F5 keys.
func TestX70BA024FactoryActivationMaximumRoute(t *testing.T) {
	for _, shape := range []struct {
		name      string
		materials int
		signers   []int
	}{
		{name: "46_materials_5_signatures", materials: 46, signers: []int{0, 1, 2, 3, 4}},
		{name: "51_materials_4_signatures", materials: 51, signers: []int{0, 1, 2, 3}},
		{name: "56_materials_3_signatures", materials: 56, signers: []int{0, 2, 4}},
	} {
		t.Run(shape.name, func(t *testing.T) { x70BA024MeasureActivation(t, shape.materials, shape.signers, false) })
	}
}

func TestX70BA024ActivationUnderfundedRootUnchanged(t *testing.T) {
	x70BA024MeasureActivation(t, 56, []int{0, 2, 4}, true)
}

func x70BA024MeasureActivation(t *testing.T, materials int, signers []int, short bool) {
	// The three frontiers are the maximum joint CEB/certificate records
	// reachable with each 3/4/5-of-5 proof count. A route change must
	// remeasure every frontier before reusing an economic bound.
	want := map[int]struct {
		call, ceb, cert, hashes, nativeHashes int
		work                                  x70C04StoreWork
	}{
		46: {16969, 2646, 1396, 343, 343, x70C04StoreWork{293, 53939, 60, 10552, 100, 9}},
		51: {16989, 2874, 1168, 353, 353, x70C04StoreWork{308, 54395, 65, 10938, 100, 9}},
		56: {17009, 3102, 940, 363, 363, x70C04StoreWork{323, 54851, 70, 11324, 100, 9}},
	}[materials]
	db, meter := x70C04NewMeteredAccountsDB(t)
	hashes := &x70BAHashMeter{Hasher: integrationtests.TestHasher}
	a := qualSP238HActivationShape(t, db, hashes, materials, signers)
	call := vm.DRWAActivationFunction + "@" + hex.EncodeToString(a.token) + "@" + hex.EncodeToString(a.genesis) + "@" +
		hex.EncodeToString(a.certificates) + "@" + hex.EncodeToString(drwaBuilders.Frame(a.materials()...))
	require.Len(t, a.materials(), materials)
	require.Equal(t, 4294, func() int {
		n := 0
		for _, b := range a.materials() {
			n += len(b)
		}
		return n
	}())
	require.LessOrEqual(t, len(a.genesis), 3128)
	require.Equal(t, want.call, len(call))
	require.Equal(t, want.ceb, len(a.genesis))
	require.Equal(t, want.cert, len(a.certificates))
	// R1 candidate: the measured native charge is 494,656,250. A 540M
	// reserve leaves 45,343,750 units for input and route variance while
	// retaining more than 5% headroom below the 600M transaction ceiling.
	// The older 574,366,600 reserve had only 69,900 headroom at this shape.
	const proposedReserve = uint64(540_000_000)
	w := a.reached.lease
	moveFor := func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + 1_500*uint64(len(tx.GetData())) }
	w.source.FeeHandler.(*economicsmocks.EconomicsHandlerMock).ComputeGasLimitCalled = moveFor
	w.node.pcf.coreData.(*factoryMock.CoreComponentsMock).EconomicsHandler.(*economicsmocks.EconomicsHandlerMock).ComputeGasLimitCalled = moveFor
	move := w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(call)})
	requested := proposedReserve + move
	require.LessOrEqual(t, requested, uint64(600_000_000))
	t.Logf("X70_BA024_PROPOSED_PROFILE_CEILING materials=%d signatures=%d request=%d headroom=%d within_five_percent=%t",
		materials, len(signers), requested, 600_000_000-requested, requested >= 570_000_000)
	t.Logf("X70_BA024_INPUT ceb=%d cert=%d joint=%d call=%d", len(a.genesis), len(a.certificates), len(drwaBuilders.Frame(a.token, a.reached.registered.intentID, a.genesis, a.certificates)), len(call))
	source := qualSP218SIssuerShardNew(t, &qualSP238Registering{w: w, issuer: a.issuer, shard: a.shard}, true)
	if short {
		// ActivationIngress.checkReplicationCapacity requires its own 4M,
		// carrier source and all three destination/completion legs atomically.
		// One unit below that complete V9 requirement must refuse before writes.
		const minimum = 4_000_000 + 102_584_950 + 3*(125_070_500+4_286_600)
		tx, originalHash, receipt := x70C04Original(t, w, a.key, a.issuer, a.nonce, big.NewInt(0), move+minimum-1, 1_000_000_000, call)
		x70C04RefusedStep(t, w, source, tx, originalHash, receipt, "04-activate")
		return
	}
	tx, originalHash, receipt := x70C04Original(t, w, a.key, a.issuer, a.nonce, big.NewInt(0), requested, 1_000_000_000, call)
	meter.begin()
	hashes.reset()
	preBal, preNonce, booked, postBal, postNonce, sourceFee, outcome := x70C04Step(t, w, source, a.issuer, tx, originalHash, receipt, "04-activate", nil)
	work := meter.end()
	hashCalls, hashBytes, nativeHashCalls := hashes.snapshot()
	t.Logf("X70_BA024_OUTCOME lines=%d work=%+v", len(outcome), work)
	require.NotEmpty(t, outcome)
	require.Positive(t, work.reads)
	require.Positive(t, work.writes)
	require.Positive(t, nativeHashCalls)
	require.Equal(t, want.work, work)
	require.Equal(t, want.hashes, hashCalls)
	require.Equal(t, want.nativeHashes, nativeHashCalls)
	storageUnits := 100_000*(work.reads+work.writes) + 11_000*work.writtenBytes + 50*work.readBytes
	fee := w.fees[string(originalHash)]
	require.NotNil(t, fee)
	require.LessOrEqual(t, fee.Cmp(core.SafeMul(proposedReserve, tx.GasPrice)), 0)
	refund := new(big.Int).Sub(mustBig(t, postBal), mustBig(t, booked))
	require.Equal(t, core.SafeMul(45_343_750, tx.GasPrice), refund)
	require.Equal(t, core.SafeMul(106_584_950, tx.GasPrice), fee)
	// Three destination/completion legs still carry prepaid gas. They are
	// pending outcomes here, so do not call them a consumed fee yet.
	legs := core.SafeMul(3*(125_070_500+4_286_600), tx.GasPrice)
	reconciled := new(big.Int).Add(core.SafeMul(move, tx.GasPrice), fee)
	reconciled.Add(reconciled, legs)
	require.Equal(t, reconciled, new(big.Int).Sub(mustBig(t, preBal), mustBig(t, postBal)))
	require.Equal(t, core.SafeMul(requested, tx.GasPrice), new(big.Int).Add(reconciled, refund))
	t.Logf("X70_BA024_PAID payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s reserved_leg_gas_value=%s refund_credit=%s refund_gas_callback=%d",
		a.issuer, preBal, preNonce, booked, postBal, postNonce, sourceFee, requested, tx.GasPrice, fee, legs, refund, w.refundGas[string(originalHash)])
	t.Logf("X70_BA024_FACTORY_ACTIVATION call_bytes=%d ceb_bytes=%d certificate_bytes=%d materials=%d signatures=%d material_bytes=4294 reads=%d read_bytes=%d writes=%d written_bytes=%d account_reads=%d account_writes=%d storage_units=%d hash_calls=%d hash_bytes=%d native_hash_calls=%d",
		len(call), len(a.genesis), len(a.certificates), materials, len(signers), work.reads, work.readBytes, work.writes, work.writtenBytes, work.accountReads, work.accountWrites, storageUnits, hashCalls, hashBytes, nativeHashCalls)
}

func mustBig(t *testing.T, decimal string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(decimal, 10)
	require.True(t, ok)
	return n
}

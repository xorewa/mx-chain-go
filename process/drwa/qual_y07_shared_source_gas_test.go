//go:build drwa_gas_measurement_qualification

package drwa

import (
	"bytes"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Y07SharedSourceExecutor invokes the installed V2 original path, including
// source debit, envelope construction/export, fee booking, and receipt mark.
// The source world and result collector are test-only and share one AccountsDB.
type Y07SharedSourceExecutor func(*testing.T, X40FundedSourceContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error)

func Y07RunSharedSourceBlock(t *testing.T, count int, minimum bool, execute Y07SharedSourceExecutor) {
	t.Helper()
	require.True(t, count == 1 || count == 20)
	require.NotNil(t, execute)
	blockConfig, err := os.ReadFile("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	require.Contains(t, string(blockConfig), "MaxResultsPerBlock = 20")
	economicsConfig, err := os.ReadFile("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	require.Contains(t, string(economicsConfig), `EnableEpoch = 2, MaxGasLimitPerBlock = "600000000"`)
	resources := &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}
	s11Geometries.Store(t, &s11Geometry{resources: resources})
	defer s11Geometries.Delete(t)

	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomicsAtEpoch(t, 3)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200} // TEST ONLY
	const blockGasLimit uint64 = 600000000
	maximum := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	quantity := new(big.Int).Div(maximum, big.NewInt(int64(count)))
	if minimum {
		quantity = big.NewInt(1)
	}
	initial := new(big.Int).Mul(quantity, big.NewInt(int64(count)))
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
		quantity: quantity, initialQuantity: initial, preparePosition: true,
	})
	w, owner := x40DirectFTSourceFromPreparedWorld(t, w)
	profileInput := qualR50ProfileInput(t, []byte(`{"params":{"p1_position_bounds":{"max_legs":1,"max_keys":1,"leaf_version":0}}}`))
	pin := &qualR50ActiveProfilePin{pin: profileInput.Minimum.ProfileDigest}
	params, err := NewActiveProfileParams(profileInput.Minimum, profileInput.ProfileParams, pin)
	require.NoError(t, err)
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &nativeDirectPositionProfileBounds{setup: w.setup, params: params}
	owner.args.Current = current
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(owner.args.Builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	owner.args.NativeContainer = creator.BuiltInFunctionContainer()
	owner.args.TransferParser, err = parsers.NewESDTTransferParser(w.source.ProtoMarshalizer)
	require.NoError(t, err)
	owner.args.Classifier = NewShardClassification(&qualSP225Classifier{regulated: map[string]bool{string(w.token): true}})
	owner.args.EnforcedAt = func(uint32, uint64) bool { return true }
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: &x40SourceReadinessSpecimen{}, RecordBytes: claudeDirectFTLimits.recordBytes,
		AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	require.True(t, owner.SelectOriginal(w.tx))
	if minimum {
		require.Len(t, w.quantity.Bytes(), 1)
	} else {
		require.Len(t, w.quantity.Bytes(), 32)
	}
	initialRoot, err := w.setup.args.Accounts.RootHash()
	require.NoError(t, err)

	var total y07SourceWork
	var gasSum uint64
	var hashes [][]byte
	seenHashes := make(map[string]bool)
	var resultBytes, envelopeBytes int
	for i := 0; i < count; i++ {
		if i > 0 {
			next := *w.tx
			next.Nonce = uint64(i)
			signing, e := next.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
			require.NoError(t, e)
			next.Signature, e = w.source.Signer.Sign(w.signer, signing)
			require.NoError(t, e)
			code, e := w.processor.ProcessTransaction(&next)
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, code)
			w.tx = &next
			w.lease = w.consumer.auth
			w.auth = w.lease.NativeSourceAuthorization()
			require.NotNil(t, w.auth)
			w.facts = w.auth.Snapshot()
		}
		require.True(t, owner.SelectOriginal(w.tx))
		require.EqualValues(t, builtInCost+1590, w.tx.GasLimit-fee.ComputeGasLimit(w.tx),
			"exact source provision has zero unassigned surplus")
		gasSum += w.tx.GasLimit
		require.LessOrEqual(t, gasSum, blockGasLimit, "configured epoch-2 block gas limit")
		ctx := X40FundedSourceContext{Owner: owner, Transaction: w.tx, Hash: bytes.Clone(w.facts.OriginalHash),
			Lease: w.lease, Accounts: w.setup.args.Accounts, Source: w.source, BuiltInCost: builtInCost}
		var output *vmcommon.VMOutput
		var result *smartContractResult.SmartContractResult
		work := y07SourceMeasure(t, resources, "shared-v2-source-finish", func() {
			output, result, err = execute(t, ctx)
			require.NoError(t, err)
		})
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		require.EqualValues(t, 590, output.GasRemaining)
		require.NoError(t, result.CheckIntegrity())
		require.Equal(t, ctx.Hash, result.OriginalTxHash)
		require.Equal(t, ctx.Hash, result.PrevTxHash)
		require.Equal(t, w.sender, result.SndAddr)
		require.Equal(t, w.destination, result.RcvAddr)
		require.EqualValues(t, 590, result.GasLimit)
		receiptKey, e := sourceReceiptKey(w.codec, ctx.Hash)
		require.NoError(t, e)
		receipt, e := decodeSourceReceipt(w.codec, ctx.Hash, w.systemValue(t, receiptKey))
		require.NoError(t, e)
		require.True(t, receipt.SourceFeeKnown)
		require.NotEmpty(t, receipt.EnvelopeHash)
		require.False(t, seenHashes[string(ctx.Hash)], "every original in the shared block has a distinct hash")
		seenHashes[string(ctx.Hash)] = true
		resultHash, e := core.CalculateHash(w.source.ProtoMarshalizer, w.source.Hasher, result)
		require.NoError(t, e)
		require.Equal(t, resultHash, receipt.EnvelopeHash)
		wire, e := result.Marshal()
		require.NoError(t, e)
		resultBytes += len(wire)
		frame, e := owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
		require.NoError(t, e)
		fields, e := w.codec.unframeBatch(true, frame, 5)
		require.NoError(t, e)
		require.Empty(t, fields[4])
		envelopeBytes += len(frame)
		hashes = append(hashes, bytes.Clone(ctx.Hash))
		total = y07AddWork(total, work)
	}
	require.Zero(t, x25SourceBalance(t, w).Sign())
	require.Len(t, hashes, count)
	persist := y07SourceMeasure(t, resources, "shared-v2-source-persist", func() {
		_, err = w.setup.args.Accounts.Commit()
		require.NoError(t, err)
	})
	after, err := w.setup.args.Accounts.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, initialRoot, after)
	total = y07AddWork(total, persist)
	t.Logf("Y07_SHARED_V2_SOURCE count=%d minimum=%t block_gas_limit=%d reserved_gas=%d input_bytes=%d envelope_bytes=%d result_wire_bytes=%d wall_ns=%d cpu_ns=%d mallocs=%d alloc_bytes=%d account_reads=%d account_writes=%d data_reads=%d data_writes=%d storage_reads=%d storage_writes=%d storage_read_bytes=%d storage_write_bytes=%d hashes=%d marshals=%d", count, minimum, blockGasLimit, gasSum, len(w.tx.Data), envelopeBytes, resultBytes, total.wallNS, total.cpuNS, total.mallocs, total.allocBytes, total.counts.accountReads, total.counts.accountWrites, total.counts.dataReads, total.counts.dataWrites, total.counts.storageReads, total.counts.storageWrites, total.counts.storageReadBytes, total.counts.storageWriteBytes, total.counts.hashes, total.counts.marshals)
}

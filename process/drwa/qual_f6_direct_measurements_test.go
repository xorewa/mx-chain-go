package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	integrationtests "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// [DRWASyntheticLifecycle] Only the existing synthetic lifecycle/role
// component is exercised here. No programme authority or gate gas is implied.
func TestQualF6DirectFTAmountMeasurement(t *testing.T) {
	for _, width := range []int{1, 16, 32} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			w := sp235Open(t, core.Fungible)
			require.LessOrEqual(t, width, w.reader.records.maxAmountBytes)
			q := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(8*width)), big.NewInt(1))
			start := time.Now()
			require.NoError(t, w.supply(t, w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, q.Bytes()), 0, q))
			w.refresh(t)
			mintTime := time.Since(start)
			start = time.Now()
			require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, w.holder(), w.token, q.Bytes())))
			moveTime := time.Since(start)
			w.refresh(t)
			output := w.owner.outputs[len(w.owner.outputs)-1]
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, q, w.recordsSupply(t).accounting.liveSupply)
			_, positions := qualSetupKeys()
			for _, address := range [][]byte{w.origin, w.holder()} {
				key, err := w.reader.records.positionKey(w.token, core.Fungible, 0, address)
				require.NoError(t, err)
				leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, positions, w.read(t, positions), [][]byte{key})
				require.NoError(t, err)
				want := big.NewInt(0)
				if bytes.Equal(address, w.holder()) {
					want = q
				}
				require.Equal(t, want, new(big.Int).SetBytes(leaves[0].Value))
				require.Equal(t, want, f6MeasuredToken(t, w.db, address, w.token, w.args.Marshalizer))
			}
			for _, account := range output.OutputAccounts {
				require.Empty(t, account.OutputTransfers)
			}

			// The same full-balance move on the untouched native FT builtin.
			f := routeOperationFixture(t)
			for i, address := range [][]byte{f.source, f.destination} {
				a, err := f.store.GetExistingAccount(address)
				require.NoError(t, err)
				value := big.NewInt(0)
				if i == 0 {
					value = q
				}
				raw, err := f.args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: value})
				require.NoError(t, err)
				require.NoError(t, a.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(routeOperationTokenKey(), raw))
				require.NoError(t, f.store.SaveAccount(a))
			}
			f.input.Arguments[1] = q.Bytes()
			creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(f.args)
			require.NoError(t, err)
			require.NoError(t, creator.CreateBuiltInFunctionContainer())
			require.NoError(t, creator.SetPayableHandler(&routeOperationTestPayable{}))
			fn, err := creator.BuiltInFunctionContainer().Get(f.input.Function)
			require.NoError(t, err)
			s, d, err := f.resolve(f.store, f.input)
			require.NoError(t, err)
			start = time.Now()
			ordinary, err := fn.ProcessBuiltinFunction(s, d, f.input)
			ordinaryTime := time.Since(start)
			require.NoError(t, err)
			require.NoError(t, f.store.SaveAccount(s))
			require.NoError(t, f.store.SaveAccount(d))
			require.Equal(t, vmcommon.Ok, ordinary.ReturnCode)
			require.Equal(t, output.GasRemaining, ordinary.GasRemaining)
			require.Equal(t, big.NewInt(0), f6MeasuredToken(t, f.store, f.source, f.input.Arguments[0], f.args.Marshalizer))
			require.Equal(t, q, f6MeasuredToken(t, f.store, f.destination, f.input.Arguments[0], f.args.Marshalizer))
			roots, _, err := w.owner.Commit()
			require.NoError(t, err)
			reopened := qualReopenSupplyAccounts(t, w.setup, roots[0], nil)
			require.Equal(t, q, f6MeasuredToken(t, reopened, w.holder(), w.token, w.args.Marshalizer))
			reopenedSystem, err := reopened.GetExistingAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			positionRaw, _, err := reopenedSystem.(state.UserAccountHandler).RetrieveValue(positions)
			require.NoError(t, err)
			key, err := w.reader.records.positionKey(w.token, core.Fungible, 0, w.holder())
			require.NoError(t, err)
			leaves, err := reopened.ReadProtectedChildLeaves(core.SystemAccountAddress, positions, positionRaw, [][]byte{key})
			require.NoError(t, err)
			require.Len(t, leaves, 1)
			require.Equal(t, q.Bytes(), leaves[0].Value)
			t.Logf("width=%d amount=%s native mint=%s owned transfer=%s ordinary transfer=%s fixture native gas remaining=%d; timings single component observations, not gate pricing", width, q, mintTime, moveTime, ordinaryTime, output.GasRemaining)
		})
	}
}

func f6MeasuredToken(t *testing.T, db state.AccountsAdapter, address, token []byte, codec interface {
	Unmarshal(interface{}, []byte) error
}) *big.Int {
	t.Helper()
	a, err := db.GetExistingAccount(address)
	require.NoError(t, err)
	raw, _, err := a.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...))
	if errors.Is(err, state.ErrNilTrie) {
		require.Empty(t, a.(state.UserAccountHandler).GetRootHash())
		return big.NewInt(0)
	}
	require.NoError(t, err)
	if len(raw) == 0 {
		return big.NewInt(0)
	}
	var value esdt.ESDigitalToken
	require.NoError(t, codec.Unmarshal(&value, raw))
	return value.Value
}

// [DRWASyntheticLifecycle] The registry is native and persists, the source
// and destination are actual EOAs, and original transaction signing, native
// payment, nonce, fee accumulator and journal are exercised. The registered
// call is intentionally refused at the existing public admission boundary;
// this is NOT a holder-policy denial or a positive regulated public route.
func TestQualF6DirectNativeOriginalFeeOwner(t *testing.T) {
	w := sp235Open(t, core.Fungible)
	coord := w.args.ShardCoordinator.(sharding.Coordinator)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	address, err := pub.ToByteArray()
	require.NoError(t, err)
	for coord.ComputeId(address) != coord.SelfId() {
		key, pub = qualNativeAccountKeyGen.GeneratePair()
		address, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	require.NoError(t, w.supply(t, w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{20}), 0, big.NewInt(20)))
	w.refresh(t)
	a, err := w.db.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(a))
	require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, address, w.token, []byte{12})))
	a, err = w.db.GetExistingAccount(address)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(10000000)))
	ordinary := []byte("OTHER-abcdef")
	require.Len(t, ordinary, len(w.token))
	raw, err := w.args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(4)})
	require.NoError(t, err)
	require.NoError(t, a.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), ordinary...), raw))
	require.NoError(t, w.db.SaveAccount(a))
	registry, err := NewShardRegistry(w.db, coord.SelfId())
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	present, err := registry.ClassifyToken(w.token)
	require.NoError(t, err)
	require.False(t, present)
	// qualLifecycleNew plants only the synthetic marker, without the
	// native enumeration. This fixture replaces that marker (not a
	// historical native record) with an actual registry-delta effect.
	count, err := registry.storedCount()
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, []byte{1}, w.read(t, shardMemberKey(w.token)))
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, shardMemberKey(w.token), nil)
	out, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		Function: RegistryDeltaFunctionName, RecipientAddr: registryDeltaSystemAddress(coord.SelfId()),
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{w.token, make([]byte, 8), make([]byte, 8)}},
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	root, err := w.db.Commit()
	require.NoError(t, err)
	db := qualReopenSupplyAccounts(t, w.setup, root, nil)
	account := func(addr []byte) state.UserAccountHandler {
		t.Helper()
		a, e := db.GetExistingAccount(addr)
		require.NoError(t, e)
		return a.(state.UserAccountHandler)
	}
	systemRoot := bytes.Clone(account(core.SystemAccountAddress).GetRootHash())
	sourceRoot := bytes.Clone(account(address).GetRootHash())
	destinationRoot := bytes.Clone(account(w.holder()).GetRootHash())
	recipientBalance := new(big.Int).Set(account(w.holder()).GetBalance())
	var refusedFee *big.Int
	for round := 0; round < 2; round++ {
		// Reconstruct the registry and native processor from the committed
		// account root, including on the second pass after refusals.
		registry, err = NewShardRegistry(db, coord.SelfId())
		require.NoError(t, err)
		require.NoError(t, registry.BeginExecution())
		present, err = registry.ClassifyToken(w.token)
		require.NoError(t, err)
		require.True(t, present)
		present, err = registry.ClassifyToken(ordinary)
		require.NoError(t, err)
		require.False(t, present)
		ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
		notifier := forking.NewGenericEpochNotifier()
		flags, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, notifier)
		require.NoError(t, err)
		guarded, err := guardian.NewGuardedAccount(w.args.Marshalizer, notifier, qualNativeGuardianDelay)
		require.NoError(t, err)
		locker := &sync.RWMutex{}
		chain := &testscommon.ChainHandlerStub{}
		schedule := qualNativeCreateMockGasScheduleNotifier()
		vms, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPoolWithAdmission(db,
			schedule, qualNativeCreateDefaultVMConfig(), coord, locker, notifier, flags, chain, guarded, NewBuiltInAdmission(NewShardClassification(registry)))
		t.Cleanup(func() {
			require.NoError(t, vms.Close())
			require.NoError(t, hook.Close())
			require.NoError(t, pool.Close())
		})
		fees := postprocess.NewFeeAccumulator()
		execution, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(db, vms, hook, fees, coord, ec.EnableEpochs,
			testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), chain, 0.5, true)
		require.NoError(t, err)
		hdr := &block.HeaderV3{Epoch: ec.EnableEpochs.SupernovaEnableEpoch, Round: 30 + uint64(round), Nonce: 20 + uint64(round), ShardID: coord.SelfId(), TimestampMs: 1000, ChainID: []byte("T")}
		require.NoError(t, hook.SetEpochStartHeader(hdr))
		require.NoError(t, hook.SetCurrentHeader(hdr))
		notifier.CheckEpoch(hdr)
		src := nativeValidation.NativeValidationSource{ProtoMarshalizer: w.args.Marshalizer, SignMarshalizer: qualNativeTxSignMarshalizer,
			Hasher: integrationtests.TestHasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
			Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
			Coordinator: coord, FeeHandler: execution.EconomicsHandler, VerifiedTransactions: &testscommon.WhiteListHandlerStub{},
			ArgsParser: smartContract.NewArgumentParser(), EnableEpochsHandler: flags, ChainID: "T"}
		run := func(token []byte, quantity byte, success bool) {
			t.Helper()
			before := new(big.Int).Set(account(address).GetBalance())
			nonce := account(address).GetNonce()
			beforeFee := new(big.Int).Set(fees.GetAccumulatedFees())
			beforeDeveloper := new(big.Int).Set(fees.GetDeveloperFees())
			tx := &nativeTx.Transaction{SndAddr: address, RcvAddr: w.holder(), Nonce: nonce, Value: big.NewInt(0),
				GasPrice: 10 * execution.EconomicsHandler.MinGasPrice(),
				Data:     []byte(fmt.Sprintf("ESDTTransfer@%x@%02x", token, quantity)), ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
			// Use an ordinary fixture gas limit derived from the
			// actual native schedule and leave non-penalized headroom.
			// This is not a DRWA price or a gate budget.
			builtinGas := schedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
			require.Positive(t, builtinGas)
			tx.GasLimit = execution.EconomicsHandler.ComputeGasLimit(tx) + 2*builtinGas
			signing, e := tx.GetDataForSigning(src.Converter, src.SignMarshalizer, src.TxSignHasher)
			require.NoError(t, e)
			tx.Signature, e = src.Signer.Sign(key, signing)
			require.NoError(t, e)
			auth, e := nativeValidation.AuthenticateLeaseOriginal(src, tx)
			require.NoError(t, e)
			encoded, e := src.ProtoMarshalizer.Marshal(tx)
			require.NoError(t, e)
			require.Equal(t, src.Hasher.Compute(string(encoded)), auth.Hash())
			require.False(t, auth.Guarded())
			require.False(t, auth.Relayed())
			require.NoError(t, execution.TxProc.VerifyTransaction(tx))
			// The actual pre-payment owner must accept the exact original
			// native input without creating a write, even though its
			// registered public execution is withheld downstream.
			function, arguments, e := src.ArgsParser.ParseCallData(string(tx.Data))
			require.NoError(t, e)
			input := &vmcommon.ContractCallInput{Function: function, RecipientAddr: tx.RcvAddr,
				VMInput: vmcommon.VMInput{CallerAddr: tx.SndAddr, CallValue: big.NewInt(0), Arguments: arguments,
					GasPrice: tx.GasPrice, GasProvided: tx.GasLimit - execution.EconomicsHandler.ComputeGasLimit(tx),
					OriginalTxHash: auth.Hash(), CurrentTxHash: auth.Hash(), PrevTxHash: auth.Hash()}}
			preRoot, journal := qualSP224State(t, db)
			prelude, ok := execution.TxProc.(directHolderNativeStateOwner)
			require.True(t, ok)
			require.NoError(t, prelude.CheckDRWADirectHolderPrelude(db, tx, input))
			postRoot, postJournal := qualSP224State(t, db)
			require.Equal(t, preRoot, postRoot)
			require.Equal(t, journal, postJournal)
			intermediate := execution.IntermediateTxProc.(interface {
				GetIntermediateTransactions() []data.TransactionHandler
			})
			beforeResults := len(intermediate.GetIntermediateTransactions())
			code, processErr := execution.TxProc.ProcessTransaction(tx)
			results := intermediate.GetIntermediateTransactions()[beforeResults:]
			for _, result := range results {
				require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetSndAddr()), "no remote source leg")
				require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetRcvAddr()), "no remote destination/return leg")
				if !success {
					require.Zero(t, result.GetValue().Sign(), "no failed value movement")
				}
			}
			delta := new(big.Int).Sub(before, account(address).GetBalance())
			charged := new(big.Int).Sub(fees.GetAccumulatedFees(), beforeFee)
			require.Equal(t, delta, charged, "only native fee owner charges sender")
			require.Positive(t, charged.Sign())

			require.Equal(t, nonce+1, account(address).GetNonce())
			require.Equal(t, recipientBalance, account(w.holder()).GetBalance())
			require.Equal(t, systemRoot, account(core.SystemAccountAddress).GetRootHash())
			if success {
				require.NoError(t, processErr)
				require.Equal(t, vmcommon.Ok, code)
				require.Less(t, charged.Cmp(execution.EconomicsHandler.ComputeTxFee(tx)), 0, "native unused-gas refund")
			} else {
				require.Equal(t, vmcommon.UserError, code)
				require.Equal(t, beforeDeveloper, fees.GetDeveloperFees())
				// The included original is the native failed-transaction
				// output, not a private DRWA dispatcher acknowledgement.
				included := false
				for _, result := range results {
					if original, ok := result.(*nativeTx.Transaction); ok {
						raw, e := src.ProtoMarshalizer.Marshal(original)
						require.NoError(t, e)
						require.Equal(t, encoded, raw)
						included = true
					}
				}
				require.True(t, included)
				log, e := execution.TxLogProc.GetLog(auth.Hash())
				require.NoError(t, e)
				found := false
				for _, event := range log.(*nativeTx.Log).Events {
					if bytes.Equal(event.Identifier, []byte(core.SignalErrorOperation)) {
						require.GreaterOrEqual(t, len(event.Topics), 2)
						if bytes.Equal(token, w.token) {
							require.Contains(t, string(event.Topics[1]), ErrRegulatedTokenOperation.Error())
						} else {
							require.Equal(t, "insufficient funds", string(event.Topics[1]))
						}
						found = true
						t.Logf("native refusal reason: %s", event.Topics[1])
					}
				}
				require.True(t, found)
				require.Equal(t, execution.EconomicsHandler.ComputeTxFee(tx), charged)
				if refusedFee == nil {
					refusedFee = new(big.Int).Set(charged)
				}
				require.Equal(t, refusedFee, charged, "same size, gas and ordinary failed convention")
				require.Equal(t, sourceRoot, account(address).GetRootHash())
				require.Equal(t, destinationRoot, account(w.holder()).GetRootHash())
			}
			require.Equal(t, big.NewInt(12), f6MeasuredToken(t, db, address, w.token, w.args.Marshalizer))
			require.Equal(t, big.NewInt(0), f6MeasuredToken(t, db, w.holder(), w.token, w.args.Marshalizer))
			t.Logf("restart=%d nonce=%d registered=%t success=%t return=%s charged=%s maximum=%s developer delta=%s", round, nonce, bytes.Equal(token, w.token), success, code, charged, execution.EconomicsHandler.ComputeTxFee(tx), new(big.Int).Sub(fees.GetDeveloperFees(), beforeDeveloper))
		}
		run(w.token, 5, false)  // sufficient units; public protected call withheld
		run(ordinary, 5, false) // ordinary insufficient units
		require.Equal(t, big.NewInt(4), f6MeasuredToken(t, db, address, ordinary, w.args.Marshalizer))
		if round == 1 {
			run(ordinary, 1, true)
			require.Equal(t, big.NewInt(3), f6MeasuredToken(t, db, address, ordinary, w.args.Marshalizer))
			require.Equal(t, big.NewInt(1), f6MeasuredToken(t, db, w.holder(), ordinary, w.args.Marshalizer))
		}
		root, err = db.Commit()
		require.NoError(t, err)
		require.Zero(t, db.JournalLen())
		db = qualReopenSupplyAccounts(t, w.setup, root, nil)
		require.Equal(t, systemRoot, account(core.SystemAccountAddress).GetRootHash())
		require.EqualValues(t, 2*(round+1)+round, account(address).GetNonce())
		if round == 0 {
			require.Equal(t, sourceRoot, account(address).GetRootHash())
			require.Equal(t, destinationRoot, account(w.holder()).GetRootHash())
		}
	}
}

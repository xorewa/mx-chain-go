package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	integrationtests "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Fixture host verifies exact observed final bytes and supplies an explicit
// synthetic profile. It is NOT an implemented canonical holder/plane writer
// or native transaction processor. The crypto, native FT/position operation,
// trie accounting and current lifecycle reader are real components.
type directRouteFixtureHost struct {
	t                        *testing.T
	heads                    map[string]directHolderHeads
	deny                     string
	price                    uint64
	preludes, quotes, checks int
}

var directFixtureDenial = errors.New("fixture route policy refused")

func (h *directRouteFixtureHost) IsInterfaceNil() bool { return h == nil }
func (h *directRouteFixtureHost) NativePrelude(_ *nativeTx.Transaction, _ *vmcommon.ContractCallInput, _ *HeaderTimeContext) error {
	h.preludes++
	if h.deny == "prelude" {
		return directFixtureDenial
	}
	return nil
}
func (h *directRouteFixtureHost) GateGas(_ positionTransferBinding, _ *HeaderTimeContext) (uint64, error) {
	h.quotes++
	if h.deny == "price" {
		return 0, directFixtureDenial
	}
	return h.price, nil
}
func (h *directRouteFixtureHost) VerifyForward(_ positionTransferBinding, s, d []byte, sh, dh directHolderHeads, _ *HeaderTimeContext) error {
	h.checks++
	require.Equal(h.t, h.heads[string(s)], sh)
	require.Equal(h.t, h.heads[string(d)], dh)
	if h.deny != "" {
		return directFixtureDenial
	}
	return nil
}

type directRouteFixture struct {
	w       *sp235World
	host    *directRouteFixtureHost
	source  nativeValidation.NativeValidationSource
	tx      *nativeTx.Transaction
	input   *vmcommon.ContractCallInput
	binding positionTransferBinding
}

func directRouteWorld(t *testing.T, quantity ...byte) *directRouteFixture {
	amount := byte(5)
	if len(quantity) != 0 {
		amount = quantity[0]
	}
	t.Helper()
	w := sp235Open(t, core.Fungible)
	// Seed the generated test-key holder under the existing qualification
	// fixture. No production identity, credential or admission is created.
	require.NoError(t, w.supply(t, w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{20}), 0, big.NewInt(20)))
	w.refresh(t)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	holder, err := pub.ToByteArray()
	require.NoError(t, err)
	for w.args.ShardCoordinator.ComputeId(holder) != w.args.ShardCoordinator.SelfId() {
		key, pub = qualNativeAccountKeyGen.GeneratePair()
		holder, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	a, err := w.db.LoadAccount(holder)
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(a))
	require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, holder, w.token, []byte{12})))
	w.refresh(t)
	host := &directRouteFixtureHost{t: t, heads: map[string]directHolderHeads{}, price: 19}
	records := &pendingFinalRecords{codec: w.reader.current.current.codec}
	for _, address := range [][]byte{holder, w.holder()} {
		heads := directHolderHeads{}
		for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
			k, err := HolderDecisionKey(class, w.token, address)
			require.NoError(t, err)
			raw, err := records.encode(pendingFinalCandidate{key: k, body: []byte("synthetic admitted decision"), origin: []byte("fixture origin"), version: 1})
			require.NoError(t, err)
			finalKey, err := records.key("final", k)
			require.NoError(t, err)
			qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, finalKey, raw)
			if class == HolderEligibilityDecision {
				heads.eligibility = raw
			} else {
				heads.financialCrime = raw
			}
		}
		host.heads[string(address)] = heads
	}
	w.refresh(t)
	coord := w.args.ShardCoordinator.(sharding.Coordinator)
	src := nativeValidation.NativeValidationSource{ProtoMarshalizer: w.args.Marshalizer, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: w.reader.current.current.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
		Coordinator: coord, FeeHandler: &economicsmocks.EconomicsHandlerMock{}, VerifiedTransactions: &testscommon.WhiteListHandlerStub{},
		ArgsParser: smartContract.NewArgumentParser(), EnableEpochsHandler: w.args.EnableEpochsHandler.(common.EnableEpochsHandler), ChainID: "T"}
	tx := &nativeTx.Transaction{SndAddr: holder, RcvAddr: w.holder(), Value: big.NewInt(0), GasPrice: 3, GasLimit: 30000,
		Data: []byte(fmt.Sprintf("ESDTTransfer@%x@%02x", w.token, amount)), ChainID: []byte(src.ChainID), Version: core.InitialVersionOfTransaction}
	signing, err := tx.GetDataForSigning(src.Converter, src.SignMarshalizer, src.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = src.Signer.Sign(key, signing)
	require.NoError(t, err)
	raw, err := src.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	hash := src.Hasher.Compute(string(raw))
	in := w.input(core.BuiltInFunctionESDTTransfer, holder, w.holder(), w.token, []byte{amount})
	in.GasPrice = tx.GasPrice
	in.CurrentTxHash = bytes.Clone(hash)
	in.OriginalTxHash = bytes.Clone(hash)
	return &directRouteFixture{w, host, src, tx, in, positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, maxLegs: 1, maxKeys: 2, leafVersion: &w.leafVersion}}
}

func (f *directRouteFixture) run(t *testing.T) (out *vmcommon.VMOutput, gas uint64, err error) {
	t.Helper()
	w := f.w
	op, e := newRouteNativeOperation(w.args, f.input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(t, e)
	route, e := newDirectHolderRoute(w.reader, op, f.source, f.host)
	require.NoError(t, e)
	err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, gas, e = route.executeWithNativeAccounts(owner, w.setup.context, f.tx, f.input, f.binding)
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	return
}

func TestSP250DirectHolderRoute(t *testing.T) {
	f := directRouteWorld(t)
	w := f.w
	out, gas, err := f.run(t)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.EqualValues(t, 19, gas)
	require.EqualValues(t, 20000-19-7, out.GasRemaining)
	// This native, same-shard EOA shape emits no value carrier leg.
	for _, account := range out.OutputAccounts {
		require.Empty(t, account.OutputTransfers)
	}
	require.EqualValues(t, 7, w.position(0, f.tx.SndAddr))
	require.EqualValues(t, 5, w.position(0, f.tx.RcvAddr))
	require.EqualValues(t, 20, w.recordsSupply(t).accounting.liveSupply.Uint64())
	for i, holder := range [][]byte{f.tx.SndAddr, f.tx.RcvAddr} {
		account, e := w.db.GetExistingAccount(holder)
		require.NoError(t, e)
		raw, _, e := account.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...))
		require.NoError(t, e)
		value := &esdt.ESDigitalToken{}
		require.NoError(t, w.args.Marshalizer.Unmarshal(value, raw))
		require.Equal(t, []int64{7, 5}[i], value.Value.Int64())
	}
	require.Equal(t, 1, f.host.preludes)
	require.Equal(t, 1, f.host.quotes)
	require.Equal(t, 1, f.host.checks)
}

func TestSP250DirectHolderRefusals(t *testing.T) {
	for _, scenario := range []string{"source", "destination", "fence", "emergency", "plane", "profile", "prelude", "price", "underfunded", "missing-final", "stale-ceb", "closed", "non-eoa"} {
		t.Run(scenario, func(t *testing.T) {
			f := directRouteWorld(t)
			w := f.w
			switch scenario {
			case "underfunded":
				f.host.price = f.input.GasProvided + 1
			case "missing-final":
				r := &pendingFinalRecords{codec: w.reader.current.current.codec}
				key, err := HolderDecisionKey(HolderFinancialCrimeDecision, w.token, f.tx.RcvAddr)
				require.NoError(t, err)
				k, err := r.key("final", key)
				require.NoError(t, err)
				qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, k, nil)
			case "stale-ceb":
				f.binding.epoch++
			case "closed":
				w.lifecyclePhase("SETUP_SEALED")
			case "non-eoa":
				// The destination is an actual coded native account. The
				// input remains an exact signed native transfer.
				a, err := w.db.GetExistingAccount(f.tx.RcvAddr)
				require.NoError(t, err)
				a.(state.UserAccountHandler).SetCode([]byte{1})
				require.NoError(t, w.db.SaveAccount(a))
			default:
				f.host.deny = scenario
			}
			root, err := w.db.RootHash()
			require.NoError(t, err)
			journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
			out, gas, err := f.run(t)
			require.Error(t, err)
			require.Nil(t, out)
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.db.JournalLen())
			require.Len(t, w.owner.outputs, outputs)
			if scenario == "source" || scenario == "destination" || scenario == "fence" || scenario == "emergency" || scenario == "plane" || scenario == "profile" {
				require.EqualValues(t, 19, gas)
				require.Equal(t, 1, f.host.checks)
			}
		})
	}
}

func TestSP250OrdinaryBuiltinDifferential(t *testing.T) {
	for _, quantity := range []byte{10, 111} {
		for _, contract := range []bool{false, true} {
			var outputs []*vmcommon.VMOutput
			var errs []error
			var roots [][]byte
			for _, classified := range []bool{false, true} {
				f := routeOperationFixture(t)
				f.input.Arguments[1] = []byte{quantity}
				if contract {
					address := bytes.Repeat([]byte{0x34}, 32)
					for i := 0; i < core.NumInitCharactersForScAddress; i++ {
						address[i] = 0
					}
					address[31] = f.destination[31]
					require.True(t, core.IsSmartContractAddress(address))
					account, err := f.store.LoadAccount(address)
					require.NoError(t, err)
					require.NoError(t, f.store.SaveAccount(account))
					f.input.RecipientAddr = address
					f.input.GasPrice = 3
					f.input.Arguments = append(f.input.Arguments, []byte("accept"))
				}
				creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(f.args)
				require.NoError(t, err)
				require.NoError(t, creator.CreateBuiltInFunctionContainer())
				require.NoError(t, creator.SetPayableHandler(&routeOperationTestPayable{}))
				fn, err := creator.BuiltInFunctionContainer().Get(f.input.Function)
				require.NoError(t, err)
				if classified {
					admission := NewBuiltInAdmission(&qualSP225Classifier{})
					require.NoError(t, admission.AdmitBuiltIn(fn, f.input))
				}
				s, r, err := f.resolve(f.store, f.input)
				require.NoError(t, err)
				out, err := fn.ProcessBuiltinFunction(s, r, f.input)
				if err == nil {
					require.NoError(t, f.store.SaveAccount(s))
					require.NoError(t, f.store.SaveAccount(r))
				}
				outputs = append(outputs, out)
				errs = append(errs, err)
				root, err := f.store.RootHash()
				require.NoError(t, err)
				roots = append(roots, root)
			}
			if quantity == 10 {
				require.NoError(t, errs[0])
				require.Equal(t, vmcommon.Ok, outputs[0].ReturnCode)
			}
			require.Equal(t, outputs[0], outputs[1])
			require.Equal(t, errs[0], errs[1])
			require.Equal(t, roots[0], roots[1])
		}
	}
}

func TestSP250DirectRouteStructuralRefusals(t *testing.T) {
	f := directRouteWorld(t)
	w := f.w
	op, err := newRouteNativeOperation(w.args, f.input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(t, err)
	_, err = newDirectHolderRoute(w.reader, op, f.source, nil)
	require.Error(t, err)
	route, err := newDirectHolderRoute(w.reader, op, f.source, f.host)
	require.NoError(t, err)
	require.Error(t, route.authenticate(nil, f.input))
	unsigned := *f.tx
	unsigned.Signature = nil
	require.Error(t, route.authenticate(&unsigned, f.input))
	bad := cloneDirectInput(f.input)
	bad.OriginalTxHash = nil
	require.Error(t, route.authenticate(f.tx, bad))
	bad = cloneDirectInput(f.input)
	bad.Arguments[1] = []byte{1}
	require.Error(t, route.authenticate(f.tx, bad))
	require.Error(t, directEOA(w.db, nil))
	absent := bytes.Repeat([]byte{0x73}, 32)
	absent[31] = f.tx.SndAddr[31]
	require.Error(t, directEOA(w.db, absent))
	// A holder account with code cannot be admitted by the route, even
	// when its address has the ordinary wallet format.
	codeAccount, err := w.db.GetExistingAccount(w.holder())
	require.NoError(t, err)
	codeAccount.(state.UserAccountHandler).SetCode([]byte{1})
	require.NoError(t, w.db.SaveAccount(codeAccount))
	require.Error(t, directEOA(w.db, w.holder()))
	_, err = route.heads(w.token, nil)
	require.Error(t, err)
	// Read/decode fault is not absence or an implicit positive.
	records := &pendingFinalRecords{codec: w.reader.current.current.codec}
	k, err := HolderDecisionKey(HolderEligibilityDecision, w.token, f.tx.SndAddr)
	require.NoError(t, err)
	finalKey, err := records.key("final", k)
	require.NoError(t, err)
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, finalKey, []byte{0xff})
	_, err = route.heads(w.token, f.tx.SndAddr)
	require.Error(t, err)
	g := &directHolderRouteGate{route: route, binding: f.binding, header: w.setup.context, caller: f.tx.SndAddr, recipient: f.tx.RcvAddr}
	_, err = g.Classify(core.BuiltInFunctionESDTTransfer, nil)
	require.Error(t, err)
	require.Error(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, f.tx.SndAddr, nil, nil))
	p := &vmcommon.ParsedESDTTransfers{RcvAddr: bytes.Clone(f.tx.RcvAddr), ESDTTransfers: []*vmcommon.ESDTTransfer{nil}}
	require.Error(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, f.tx.SndAddr, p, nil))
	p.ESDTTransfers[0] = &vmcommon.ESDTTransfer{ESDTTokenName: w.token, ESDTTokenType: uint32(core.Fungible), ESDTValue: big.NewInt(5)}
	require.Error(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, f.tx.SndAddr, p, nil)) // coded destination
	remote := bytes.Repeat([]byte{0x79}, 32)
	for w.args.ShardCoordinator.ComputeId(remote) == w.args.ShardCoordinator.SelfId() {
		remote[31]++
	}
	g.recipient = remote
	p.RcvAddr = remote
	require.Error(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, f.tx.SndAddr, p, nil))
	// With valid EOA endpoints the malformed FINAL source head must deny.
	g.recipient = absent
	p.RcvAddr = absent
	a, err := w.db.LoadAccount(absent)
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(a))
	require.Error(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, f.tx.SndAddr, p, nil))
	root, err := w.db.RootHash()
	require.NoError(t, err)
	err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, _, e := route.execute(owner, w.setup.context, f.tx, nil, f.binding, nil)
		return nil, e
	})
	require.Error(t, err)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}

// Native processor differential at the actual fee accumulator and account
// root, comparing the existing classifier hook with an otherwise stock
// native hook. The only difference between these worlds is classification.
func TestSP250OrdinaryNativeFeeDifferential(t *testing.T) {
	for _, quantity := range []byte{10, 111} {
		t.Run(fmt.Sprint(quantity), func(t *testing.T) {
			type observation struct {
				code                             vmcommon.ReturnCode
				err                              string
				fee, developer, sender, receiver string
				root                             []byte
			}
			world := func(classified bool) observation {
				f := routeOperationFixture(t)
				sender, err := f.store.GetExistingAccount(f.source)
				require.NoError(t, err)
				require.NoError(t, sender.(state.UserAccountHandler).AddToBalance(big.NewInt(10000000)))
				require.NoError(t, f.store.SaveAccount(sender))
				_, err = f.store.Commit()
				require.NoError(t, err)
				ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
				coord := f.args.ShardCoordinator.(sharding.Coordinator)
				notifier := forking.NewGenericEpochNotifier()
				flags, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, notifier)
				require.NoError(t, err)
				guarded, err := guardian.NewGuardedAccount(f.args.Marshalizer, notifier, qualNativeGuardianDelay)
				require.NoError(t, err)
				locker := &sync.RWMutex{}
				chain := &testscommon.ChainHandlerStub{}
				classifier := &qualSP225Classifier{}
				var admission hooks.DRWABuiltInAdmission
				if classified {
					admission = NewBuiltInAdmission(classifier)
				}
				vms, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPoolWithAdmission(f.store,
					qualNativeCreateMockGasScheduleNotifier(), qualNativeCreateDefaultVMConfig(), coord, locker, notifier, flags, chain, guarded, admission)
				t.Cleanup(func() {
					require.NoError(t, vms.Close())
					require.NoError(t, hook.Close())
					require.NoError(t, pool.Close())
				})
				fees := postprocess.NewFeeAccumulator()
				execution, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(f.store, vms, hook, fees, coord, ec.EnableEpochs,
					testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), chain, 0.5, true)
				require.NoError(t, err)
				epoch := ec.EnableEpochs.SupernovaEnableEpoch
				hdr := &block.HeaderV3{Epoch: epoch, Round: 30, Nonce: 20, ShardID: coord.SelfId(), TimestampMs: 1000, ChainID: []byte("T")}
				require.NoError(t, hook.SetEpochStartHeader(hdr))
				require.NoError(t, hook.SetCurrentHeader(hdr))
				notifier.CheckEpoch(hdr)
				tx := &nativeTx.Transaction{SndAddr: f.source, RcvAddr: f.destination, Value: big.NewInt(0),
					GasPrice: execution.EconomicsHandler.MinGasPrice(), GasLimit: 1000000,
					Data: []byte(fmt.Sprintf("ESDTTransfer@%x@%02x", f.input.Arguments[0], quantity)), ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
				code, processErr := execution.TxProc.ProcessTransaction(tx)
				if classified {
					require.NotEmpty(t, classifier.asked)
				}
				if quantity == 10 {
					require.NoError(t, processErr)
					require.Equal(t, vmcommon.Ok, code)
				} else {
					require.NotEqual(t, vmcommon.Ok, code)
				}
				root, err := f.store.RootHash()
				require.NoError(t, err)
				o := observation{code: code, fee: fees.GetAccumulatedFees().String(), developer: fees.GetDeveloperFees().String(),
					sender: f.balance(t, f.source).String(), receiver: f.balance(t, f.destination).String(), root: root}
				if processErr != nil {
					o.err = processErr.Error()
				}
				require.NotEqual(t, "0", o.fee)
				if quantity == 10 {
					require.Equal(t, "90", o.sender)
					require.Equal(t, "30", o.receiver)
				} else {
					require.Equal(t, "100", o.sender)
					require.Equal(t, "20", o.receiver)
				}
				return o
			}
			require.Equal(t, world(false), world(true))
		})
	}
}

func TestSP250DirectHolderInsufficientNativeBalance(t *testing.T) {
	f := directRouteWorld(t, 13)
	root, err := f.w.db.RootHash()
	require.NoError(t, err)
	before := f.w.db.JournalLen()
	out, gas, err := f.run(t)
	require.Error(t, err)
	require.Nil(t, out)
	require.EqualValues(t, 19, gas)
	after, err := f.w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, before, f.w.db.JournalLen())
}

// Q14 + Q50.1 A: absence of either holder's required current records is
// refusal, independent of the other holder's admission. Exercise the actual
// local final-record read, not a policy stub returning an arbitrary error.
// This is the component boundary, not outer transaction fee qualification.
func TestSP250DirectHolderMissingCurrentHeadEitherSide(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
			t.Run(fmt.Sprintf("%s/%v", side, class), func(t *testing.T) {
				f := directRouteWorld(t)
				w := f.w
				holder := f.tx.SndAddr
				if side == "destination" {
					holder = f.tx.RcvAddr
				}
				records := &pendingFinalRecords{codec: w.reader.current.current.codec}
				key, err := HolderDecisionKey(class, w.token, holder)
				require.NoError(t, err)
				finalKey, err := records.key("final", key)
				require.NoError(t, err)
				qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, finalKey, nil)
				root, err := w.db.RootHash()
				require.NoError(t, err)
				journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
				out, gas, err := f.run(t)
				require.ErrorIs(t, err, errDirectHolderRoute)
				require.Nil(t, out)
				require.EqualValues(t, f.host.price, gas)
				require.Zero(t, f.host.checks)
				after, err := w.db.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.db.JournalLen())
				require.Len(t, w.owner.outputs, outputs)
				require.EqualValues(t, 12, w.position(0, f.tx.SndAddr))
				require.Zero(t, w.position(0, f.tx.RcvAddr))
			})
		}
	}
}

// Same real native processor graph as the ordinary fee differential. The
// prelude is a read-only state check; no DRWA effect or positive fee/refund
// claim is made until the complete native execution owner is integrated.
func TestQualF6DirectHolderPreludeRealNativeEconomics(t *testing.T) {
	f := routeOperationFixture(t)
	db, ok := f.store.AccountsAdapter.(*state.AccountsDB)
	require.True(t, ok)
	account, err := f.store.GetExistingAccount(f.source)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(10000000)))
	require.NoError(t, f.store.SaveAccount(account))
	_, err = f.store.Commit()
	require.NoError(t, err)
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	coord := f.args.ShardCoordinator.(sharding.Coordinator)
	notifier := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, notifier)
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(f.args.Marshalizer, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	locker := &sync.RWMutex{}
	chain := &testscommon.ChainHandlerStub{}
	vms, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPoolWithAdmission(db,
		qualNativeCreateMockGasScheduleNotifier(), qualNativeCreateDefaultVMConfig(), coord, locker, notifier, flags, chain, guarded, nil)
	t.Cleanup(func() {
		require.NoError(t, vms.Close())
		require.NoError(t, hook.Close())
		require.NoError(t, pool.Close())
	})
	fees := postprocess.NewFeeAccumulator()
	execution, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(db, vms, hook, fees, coord, ec.EnableEpochs,
		testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), chain, 0.5, true)
	require.NoError(t, err)
	hdr := &block.HeaderV3{Epoch: ec.EnableEpochs.SupernovaEnableEpoch, Round: 30, Nonce: 20, ShardID: coord.SelfId(), TimestampMs: 1000, ChainID: []byte("T")}
	require.NoError(t, hook.SetEpochStartHeader(hdr))
	require.NoError(t, hook.SetCurrentHeader(hdr))
	notifier.CheckEpoch(hdr)
	owner, ok := execution.TxProc.(directHolderNativeStateOwner)
	require.True(t, ok)
	tx := &nativeTx.Transaction{SndAddr: f.source, RcvAddr: f.destination, Value: big.NewInt(0),
		GasPrice: execution.EconomicsHandler.MinGasPrice(), GasLimit: 1000000,
		Data: []byte(fmt.Sprintf("ESDTTransfer@%x@0a", f.input.Arguments[0])), ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
	input := *f.input
	input.Arguments = [][]byte{bytes.Clone(f.input.Arguments[0]), {10}}
	input.GasPrice = tx.GasPrice
	input.CallValue = big.NewInt(0)
	input.GasProvided = tx.GasLimit - execution.EconomicsHandler.ComputeGasLimit(tx)
	bindHash := func() {
		h, e := core.CalculateHash(integrationtests.TestMarshalizer, integrationtests.TestHasher, tx)
		require.NoError(t, e)
		input.CurrentTxHash, input.OriginalTxHash, input.PrevTxHash = h, h, h
	}
	bindHash()
	root, journal := qualSP224State(t, f.store)
	require.NoError(t, execution.TxProc.VerifyTransaction(tx))
	require.NoError(t, owner.CheckDRWADirectHolderPrelude(db, tx, &input))
	tx.Nonce++
	bindHash()
	require.ErrorIs(t, execution.TxProc.VerifyTransaction(tx), process.ErrHigherNonceInTransaction)
	require.ErrorIs(t, owner.CheckDRWADirectHolderPrelude(db, tx, &input), process.ErrHigherNonceInTransaction)
	after, afterJournal := qualSP224State(t, f.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Zero(t, fees.GetAccumulatedFees().Sign())
	require.Zero(t, fees.GetDeveloperFees().Sign())
}

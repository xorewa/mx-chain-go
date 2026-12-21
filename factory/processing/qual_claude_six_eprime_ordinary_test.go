package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// Owner entry 331, option E', on the repository's WASM ordinary differential
// harness (qualCWNode): the DRWA deployment's execution shard as
// newShardBlockProcessor builds it for the three user-originated native
// originals - the classified synthetic profile, so the creator reserves
// DRWASupplyChange and both holder decisions (drwaShardRegistry.go); the
// state-free and execution classifications drwaNativeCarrierTxTypes and
// drwaExecutionTxTypes give; the production original owner
// (newDRWANativeDirectHolderOwner), which binds its selector; the original
// owner in the smart-contract processor and the native validation source in
// the transaction processor; the production registry, in which the token
// qualCWRegulated is a member through the production registration and delta
// (qualCWRegister). It is compared with the same harness built without DRWA.

func qualSixESyntheticCandidate(t *testing.T) *factoryCore.DRWAConfigurationCandidate {
	t.Helper()
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 596000\n")
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(qualS1EffectiveConfigs(t), path,
		sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	return candidate
}

// qualSixEHooks: see the file comment. owner receives the installed owner.
func qualSixEHooks(owner **drwa.NativeDirectHolderOwner) qualCWHooks {
	return qualSixEHooksOf(owner, true)
}

// qualSixEHooksOf is qualSixEHooks on the classified synthetic profile, or,
// with synthetic false, on a DRWA deployment that is not the synthetic
// profile (qualS1OverlayCandidate). The creator then reserves only
// DRWASupplyChange (drwaShardRegistry.go:63; the holder decisions are
// synthetic-only, :68-69).
func qualSixEHooksOf(owner **drwa.NativeDirectHolderOwner, synthetic bool) qualCWHooks {
	hk, d := qualCWDRWAHooks()
	hk.install = func(t *testing.T, pcf *processComponentsFactory, store *state.AccountsDB, builtIns vmcommon.BuiltInFunctionContainer) {
		if synthetic {
			pcf.drwaConfigurationCandidate = qualSixESyntheticCandidate(t)
		} else {
			pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
		}
		pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
		records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
		pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{RecordBytes: 4096,
			FieldBytes: 2048, RoleBytes: 64, Members: 8, AggregateBytes: 1 << 16, Records: records, RetainedBytes: retainedBytes,
			NewRecordsPerEpoch: newRecordsPerEpoch}}
		require.True(t, pcf.isDRWADeployment())
		handler, err := pcf.installDRWAShardRegistry(store, builtIns)
		require.NoError(t, err)
		require.NotNil(t, handler)
		d.handler = handler
		for _, name := range qualSixEOriginals {
			_, err = builtIns.Get(name)
			if synthetic || name == drwa.NativeInitialSupplyFunctionName {
				require.NoError(t, err, "the creator reserves %s", name)
			} else {
				require.Error(t, err, "the holder decisions are synthetic-only: %s", name)
			}
		}
	}
	afterVM := hk.afterVM
	hk.afterVM = func(t *testing.T, pcf *processComponentsFactory, hook *hooks.BlockChainHookImpl, store *state.AccountsDB) {
		afterVM(t, pcf, hook, store)
		// TEST ONLY native validation inputs from this factory's providers
		// (as c2j_first_open_value_factory_test.go). No key signs anything.
		pcf.drwaNativeValidationSource = &nativeValidation.NativeValidationSource{
			ProtoMarshalizer: pcf.coreData.InternalMarshalizer(), SignMarshalizer: &marshal.JsonMarshalizer{},
			Hasher: pcf.coreData.Hasher(), TxSignHasher: keccak.NewKeccak(),
			KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: &ed25519sig.Ed25519Signer{},
			Converter: pcf.coreData.AddressPubKeyConverter(), VersionChecker: versioning.NewTxVersionChecker(1),
			Coordinator: pcf.bootstrapComponents.ShardCoordinator(), FeeHandler: pcf.coreData.EconomicsData(),
			VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: smartContract.NewArgumentParser(),
			EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(), ChainID: "qualcw",
		}
		require.NoError(t, pcf.drwaNativeValidationSource.CheckCompleteForLeaseAuthentication())
		require.NotNil(t, pcf.drwaShardTokenClassifier())
		pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{hex.EncodeToString(bytes.Repeat([]byte{9}, 32))}
		pcf.config.BuiltInFunctions.DNSV2Addresses = []string{hex.EncodeToString(bytes.Repeat([]byte{8}, 32))}
	}
	hk.scProcessor = func(t *testing.T, n *qualCWShard, args scrCommon.ArgsNewSmartContractProcessor) process.SmartContractProcessorFacade {
		stateFree, err := n.pcf.drwaNativeCarrierTxTypes(args.TxTypeHandler, n.builtIns)
		require.NoError(t, err)
		args.TxTypeHandler = n.pcf.drwaExecutionTxTypes(stateFree)
		require.False(t, args.TxTypeHandler == stateFree)
		parser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
		require.NoError(t, err)
		installed, err := n.pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, n.builtIns, parser)
		require.NoError(t, err)
		require.NotNil(t, installed)
		*owner = installed
		args.DRWADirectHolderOwner = installed
		contracts, err := processorV2.NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		return contracts
	}
	hk.txArgs = func(t *testing.T, n *qualCWShard, args *nativeValidation.ArgsNewTxProcessor) {
		args.TxTypeHandler = n.pcf.drwaExecutionTxTypes(args.TxTypeHandler)
		// The processor's retained source holds its own native codec,
		// hasher, converter, checker, coordinator, fees and flags.
		source := *n.pcf.drwaNativeValidationSource
		source.ProtoMarshalizer, source.SignMarshalizer, source.Hasher = args.Marshalizer, args.SignMarshalizer, args.Hasher
		source.Converter, source.VersionChecker, source.Coordinator = args.PubkeyConv, args.TxVersionChecker, args.ShardCoordinator
		source.FeeHandler, source.EnableEpochsHandler = args.EconomicsFee, args.EnableEpochsHandler
		args.DRWAOriginalSource = &source
		// The account guardians a case configures (qualSixEGuardians); no
		// other account has one, as with the harness's default stub.
		args.GuardianChecker = &guardianMocks.GuardedAccountHandlerStub{
			GetActiveGuardianCalled: func(account vmcommon.UserAccountHandler) ([]byte, error) {
				return bytes.Clone(qualSixEGuardians[string(account.AddressBytes())]), nil
			},
		}
	}
	return hk
}

// qualSixEGuardians: the active guardian of an account a case guards.
var qualSixEGuardians = map[string][]byte{}

var qualSixEOriginals = []string{drwa.NativeInitialSupplyFunctionName, drwa.NativeHolderEligibilityFunction, drwa.NativeHolderFinancialCrimeFunction}

func qualSixEU64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

// qualSixEFrame is the canonical native Batch frame of the fields.
func qualSixEFrame(t *testing.T, fields ...[]byte) []byte {
	t.Helper()
	raw, err := batch.New(fields...).Marshal()
	require.NoError(t, err)
	return raw
}

// qualSixEBody is a structurally complete record of the original naming the
// token: the first-supply action record (19 fields) or a holder decision
// record (14 / 9 fields).
func qualSixEBody(t *testing.T, name, token string) []byte {
	t.Helper()
	holder := bytes.Clone(qualCWUser2)
	commitment := bytes.Repeat([]byte{0x09}, 32)
	switch name {
	case drwa.NativeInitialSupplyFunctionName:
		fields := [][]byte{[]byte("DRWA/SUPPLY_ACTION/experimental1"), {1}, []byte(core.BuiltInFunctionESDTLocalMint), []byte(token)}
		for len(fields) < 19 {
			fields = append(fields, qualSixEU64(uint64(len(fields))))
		}
		return qualSixEFrame(t, fields...)
	case drwa.NativeHolderEligibilityFunction:
		return qualSixEFrame(t, []byte(token), holder, qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), []byte{1}, []byte{1}, []byte{1},
			[]byte{0}, []byte{0}, qualSixEU64(10), qualSixEU64(20), commitment, qualSixEU64(1))
	default:
		return qualSixEFrame(t, []byte(token), holder, qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), []byte{1}, qualSixEU64(30),
			commitment, qualSixEU64(1))
	}
}

// qualSixEData: "garbage" (names no token) or a record naming the token.
func qualSixEData(t *testing.T, name, kind string) string {
	t.Helper()
	if kind == "garbage" {
		return name + "@01@02"
	}
	return name + "@" + hex.EncodeToString(qualSixEBody(t, name, kind)) + "@0a"
}

type qualSixEOutcome struct {
	Deploy, Call, Transfer, Self qualSixReservedOutcome
}

// qualSixERun: deploy an ordinary contract whose endpoint has the name, call
// it with the data, transfer with the data to another user, and self-call
// with the data.
func qualSixERun(t *testing.T, n *qualCWShard, name, data string) qualSixEOutcome {
	t.Helper()
	step, contract := qualSixReservedDeploy(t, n, name)
	out := qualSixEOutcome{Deploy: qualSixReservedObserve(t, n, step, contract)}
	require.Equal(t, vmcommon.Ok.String(), step.Code, "%s: an ordinary contract may name an endpoint %s (%s)", n.pcf.isDRWADeployment(), name, step.Err)
	call := &transaction.Transaction{Nonce: n.nonce(qualCWUser1), Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: contract,
		GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1, Data: []byte(data)}
	out.Call = qualSixReservedObserve(t, n, n.execute("call/"+name, call), contract)
	transfer := &transaction.Transaction{Nonce: n.nonce(qualCWUser1), Value: big.NewInt(3), SndAddr: qualCWUser1, RcvAddr: qualCWUser2,
		GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1, Data: []byte(data)}
	out.Transfer = qualSixReservedObserve(t, n, n.execute("transfer/"+name, transfer), nil)
	self := &transaction.Transaction{Nonce: n.nonce(qualCWUser1), Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: qualCWUser1,
		GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1, Data: []byte(data)}
	out.Self = qualSixReservedObserve(t, n, n.execute("self/"+name, self), nil)
	return out
}

func qualSixEPair(t *testing.T, epoch uint32) (*qualCWShard, *qualCWShard, *drwa.NativeDirectHolderOwner) {
	t.Helper()
	return qualSixEPairOf(t, epoch, true)
}

// qualSixEPairOf is qualSixEPair on the given profile (qualSixEHooksOf).
func qualSixEPairOf(t *testing.T, epoch uint32, synthetic bool) (*qualCWShard, *qualCWShard, *drwa.NativeDirectHolderOwner) {
	t.Helper()
	var owner *drwa.NativeDirectHolderOwner
	plain := qualCWNode(t, qualCWHooks{})
	deployed := qualCWRegister(t, qualCWNode(t, qualSixEHooksOf(&owner, synthetic)))
	require.NotNil(t, owner)
	qualSixReservedAt(t, plain, epoch)
	qualSixReservedAt(t, deployed, epoch)
	return plain, deployed, owner
}

// Every operation whose data names no token or an ordinary (unregistered)
// token is upstream-identical: code, error, emitted results, logs and the
// accounts, against the node without DRWA, before (epoch 11) and at (epoch
// 12) enforcement.
func TestQualClaudeSixEPrimeOrdinaryOperationsAreUpstreamIdentical(t *testing.T) {
	for _, epoch := range []uint32{11, 12} {
		for _, name := range qualSixEOriginals {
			for _, kind := range []string{"garbage", qualCWOrdinaryA} {
				t.Run(fmt.Sprintf("epoch%d/%s/%s", epoch, name, kind), func(t *testing.T) {
					plain, deployed, _ := qualSixEPair(t, epoch)
					data := qualSixEData(t, name, kind)
					want, got := qualSixERun(t, plain, name, data), qualSixERun(t, deployed, name, data)
					t.Logf("plain=%s deployed=%s", qualCWJSON(t, want), qualCWJSON(t, got))
					require.True(t, qualSixReservedSame(want.Deploy, got.Deploy), "deploy")
					require.True(t, qualSixReservedSame(want.Call, got.Call), "method call")
					require.True(t, qualSixReservedSame(want.Transfer, got.Transfer), "transfer")
					require.True(t, qualSixReservedSame(want.Self, got.Self), "self-call")
				})
			}
		}
	}
}

// A call naming the registered token is selected as the original on the
// DRWA node (both classifications: its built-in) and refused there by the
// DRWA route, never with the block-stopping vm.ErrDRWAExecution; the node
// without DRWA has no such original. The ordinary data of the same names
// stays upstream's on the same node.
func TestQualClaudeSixEPrimeRegisteredTokenIsSelected(t *testing.T) {
	for _, epoch := range []uint32{11, 12} {
		for _, name := range qualSixEOriginals {
			t.Run(fmt.Sprintf("epoch%d/%s", epoch, name), func(t *testing.T) {
				plain, deployed, owner := qualSixEPair(t, epoch)
				registered := qualSixEData(t, name, qualCWRegulated)
				ordinary := qualSixEData(t, name, qualCWOrdinaryA)
				selfCall := func(data string) *transaction.Transaction {
					return &transaction.Transaction{Nonce: deployed.nonce(qualCWUser1), Value: big.NewInt(0), SndAddr: qualCWUser1,
						RcvAddr: qualCWUser1, GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1, Data: []byte(data)}
				}
				require.True(t, owner.RegulatedOriginalCall(selfCall(registered)))
				require.True(t, owner.NamesOriginalToken(selfCall(registered)))
				require.False(t, owner.RegulatedOriginalCall(selfCall(ordinary)))
				require.True(t, owner.NamesOriginalToken(selfCall(ordinary)))
				execution := deployed.pcf.drwaNativeCarrierTypes
				stateFree := execution.(interface{ StateFree() process.TxTypeHandler }).StateFree()
				for _, classifier := range []process.TxTypeHandler{execution, stateFree} {
					first, second, _ := classifier.ComputeTransactionType(selfCall(registered))
					require.Equal(t, process.BuiltInFunctionCall, first)
					require.Equal(t, process.BuiltInFunctionCall, second)
				}
				first, _, _ := execution.ComputeTransactionType(selfCall(ordinary))
				require.Equal(t, process.MoveBalance, first)
				first, _, _ = stateFree.ComputeTransactionType(selfCall(ordinary))
				require.Equal(t, process.BuiltInFunctionCall, first, "the state-free gas classification counts it in full")

				// The block's evaluated header, as the block processor begins it.
				_, end, err := qualSP224Evaluate(t, deployed.hook, qualSP224Header(0, epoch, 440, 1234567))
				if epoch < 12 {
					require.ErrorIs(t, err, drwa.ErrHeaderTimeBeforeEnforcement)
				} else {
					require.NoError(t, err)
				}
				before := qualSixReservedObserve(t, deployed, deployed.observe("before", vmcommon.Ok, nil), nil)
				got := qualSixReservedObserve(t, deployed, deployed.execute("self/"+name, selfCall(registered)), nil)
				end()
				want := qualSixReservedObserve(t, plain, plain.execute("self/"+name, &transaction.Transaction{Nonce: plain.nonce(qualCWUser1),
					Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: qualCWUser1, GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit,
					Version: 1, Data: []byte(registered)}), nil)
				t.Logf("registered self-call: plain=%s deployed=%s", qualCWJSON(t, want), qualCWJSON(t, got))
				require.Equal(t, vmcommon.Ok.String(), want.Code, "the node without DRWA: an ordinary move balance with data")
				require.False(t, qualSixReservedSame(want, got), "the DRWA node selects the original")
				require.NotContains(t, got.Err, vm.ErrDRWAExecution.Error(), "never the block-stopping class")
				require.Equal(t, before.Other, got.Other, "no other account changes")
				if epoch < 12 && name == drwa.NativeInitialSupplyFunctionName {
					// Not enforced: the supply route does not select it
					// (selectInitialSetupSupply, EnforcedAt). It takes the
					// built-in path and the reserved built-in's public refusal:
					// an ordinary failed transaction, nonce +1, the full fee.
					require.Equal(t, vmcommon.UserError.String(), got.Code)
					require.Equal(t, process.ErrFailedTransaction.Error(), got.Err)
					fee := new(big.Int).SetUint64(qualCWGasLimit * qualCWGasPrice)
					balance, _ := new(big.Int).SetString(strings.Split(before.Caller, "/")[0], 10)
					require.Equal(t, new(big.Int).Sub(balance, fee).String()+"/03", got.Caller)
					require.Contains(t, strings.Join(got.Logs, ";"), hex.EncodeToString([]byte("DRWA not enabled")))
					return
				}
				// Selected and refused before any write: the unsigned original
				// does not authenticate (drwaOriginalValidation.go).
				require.Equal(t, vmcommon.UserError.String(), got.Code)
				require.Equal(t, "transaction is not executable and gas will not be consumed: DRWA lease-bound original not authenticated at execution", got.Err)
				require.Zero(t, got.Results)
				require.Empty(t, got.Logs)
				require.Equal(t, before.Caller, got.Caller, "nonce and balance unchanged")
			})
		}
	}
}

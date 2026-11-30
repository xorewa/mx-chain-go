package processing

import (
	"bytes"
	"errors"
	"math/big"
	"reflect"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-18, the adversarial half of the issuer-isolation gate (Part A §13.2
// L6176-6206; Lane S's case list evidence/sp2_18_adversarial_s_20261130/
// CASE_LIST.md, dca0d106...). Each case asserts that an attempt to reach the
// regulated token B through an ordinary route is refused, or that a native
// operation behaves exactly as on the node without DRWA.
//
// The world: the production shard VM factory (as qualSP225ShardNode) with the
// sender holding a balance and the local roles of the regulated token B
// (qualSP225Regulated) and of an ordinary token A (qualSP225Ordinary); the
// registry source classifies B as regulated (it stands for the finalized
// registry import). The built-in container here differs from qualSP225's
// in one input only: the guardian built-ins are active (SetGuardianFlag) and
// run over the REAL guarded-account handler (process/guardian), on an epoch
// notifier the test moves.

const qualSP218SGuardianDelay = 2

type qualSP218SNode struct {
	*qualSP225Shard
	epochs interface {
		CheckEpoch(header data.HeaderHandler)
	}
}

func qualSP218SNodeNew(t *testing.T, deployment bool) *qualSP218SNode {
	t.Helper()
	var source *qualSP225RegistrySource
	if deployment {
		source = &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	store := qualSP225ShardStore(t, sender)
	pcf := qualSP225Factory(t, 0, deployment, store, integrationtests.CreateInMemoryShardAccountsDB())
	if source != nil {
		pcf.drwaShardRegistrySource = source
	}
	epochs := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, epochs, qualSP218SGuardianDelay)
	require.NoError(t, err)
	gas := make(map[string]map[string]uint64)
	for name, value := range map[string]interface{}{"BaseOperationCost": vmcommon.BaseOperationCost{}, "BuiltInCost": vmcommon.BuiltInCost{}} {
		gas[name] = make(map[string]uint64)
		typ := reflect.TypeOf(value)
		for i := 0; i < typ.NumField(); i++ {
			gas[name][typ.Field(i).Name] = 7
		}
	}
	creator, err := vmBuiltins.NewBuiltInFunctionsCreator(vmBuiltins.ArgsCreateBuiltInFunctionContainer{
		Accounts: store, Marshalizer: &marshal.GogoProtoMarshalizer{}, ShardCoordinator: pcf.bootstrapComponents.ShardCoordinator(),
		MapDNSAddresses: map[string]struct{}{}, MapDNSV2Addresses: map[string]struct{}{}, GasMap: gas,
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(vmBuiltins.SaveToSystemAccountFlag, vmBuiltins.SendAlwaysFlag,
			vmBuiltins.ESDTNFTImprovementV1Flag, vmBuiltins.EGLDInESDTMultiTransferFlag, vmBuiltins.CheckTransferFlag,
			vmBuiltins.CheckCorrectTokenIDForTransferRoleFlag, vmBuiltins.SetGuardianFlag),
		GuardedAccountHandler: guarded, MaxNumOfAddressesForTransferRole: 100, ConfigAddress: bytes.Repeat([]byte{9}, 32),
	})
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	factory, err := pcf.createVMFactoryShard(store, &testscommon.MissingTrieNodesNotifierStub{}, creator.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, creator.NFTStorageHandler(),
		creator.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, creator.SetPayableHandler(hook))
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5}))
	n := &qualSP218SNode{qualSP225Shard: &qualSP225Shard{pcf: pcf, store: store, hook: hook, source: source, sender: sender, another: another},
		epochs: epochs}
	n.epoch(12)
	return n
}

func (n *qualSP218SNode) epoch(e uint32) { n.epochs.CheckEpoch(&block.Header{Epoch: e}) }

// account returns what the native guardian operations change on an account:
// its data trie root (the guardians' record lives there), its code metadata
// (the guarded bit), its nonce and balance.
func (n *qualSP218SNode) account(t *testing.T, address []byte) [][]byte {
	t.Helper()
	account, err := n.store.GetExistingAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	return [][]byte{user.GetRootHash(), user.GetCodeMetadata(), new(big.Int).SetUint64(user.GetNonce()).Bytes(), user.GetBalance().Bytes()}
}

func (n *qualSP218SNode) system(t *testing.T) []byte {
	t.Helper()
	account, err := n.store.GetExistingAccount(core.SystemAccountAddress)
	if errors.Is(err, state.ErrAccNotFound) {
		return nil
	}
	require.NoError(t, err)
	return account.(state.UserAccountHandler).GetRootHash()
}

// G1-G5, G7 on the issuer of B (an account holding and administering the
// regulated token) and on a plain account: setup, gas insufficiency, guard
// before and after the activation epoch, replacement while guarded with and
// without the current guardian, unguard. On the DRWA node the same call in
// the same pre-state gives the same output, error, account state and logs as
// on the node without DRWA, and no DRWA record moves (L2008-2015, L6197-6199).
func TestQualSP218SGuardianOperationsAreNativeOnTheRegulatedIssuer(t *testing.T) {
	qualSP218SGuardianSequence(t, "")
}

// G9: the same sequence with the regulated token's lifecycle record planted,
// alike on both nodes, in its sealed phase and in the closure phases the
// product names (WIND_DOWN_SEALED, RETIRED: authorityConstitution.go). A
// guardian operation is not blocked by it and stays equal to the node
// without DRWA. The plane FAIL_SAFE state is not planted: no product code
// writes or reads one (the name occurs only in matrix-model tests).
func TestQualSP218SGuardianOperationsAreNotBlockedByAClosedLifecycle(t *testing.T) {
	for _, phase := range []string{"SETUP_SEALED", "WIND_DOWN_SEALED", "RETIRED"} {
		t.Run(phase, func(t *testing.T) { qualSP218SGuardianSequence(t, phase) })
	}
}

func qualSP218SPlantLifecycle(t *testing.T, n *qualSP218SNode, phase string) {
	t.Helper()
	account, err := n.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	key := append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), drwaBuilders.Frame([]byte(qualSP225Regulated))...)
	require.NoError(t, user.SaveKeyValue(key, drwaBuilders.Frame([]byte(qualSP225Regulated), drwaBuilders.U64(1), []byte(phase))))
	require.NoError(t, n.store.SaveAccount(user))
	_, err = n.store.Commit()
	require.NoError(t, err)
}

func qualSP218SGuardianSequence(t *testing.T, planted string) {
	guardianA, guardianB := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	uid := []byte("synthetic-guardian-service")
	type step struct {
		name     string
		epoch    uint32
		function string
		args     [][]byte
		gas      uint64
		guardian []byte
	}
	steps := []step{
		{"set guardian with gas below its cost", 12, core.BuiltInFunctionSetGuardian, [][]byte{guardianA, uid}, 3, nil},
		{"set guardian", 12, core.BuiltInFunctionSetGuardian, [][]byte{guardianA, uid}, 1000000, nil},
		{"guard before the guardian is active", 12, core.BuiltInFunctionGuardAccount, nil, 1000000, nil},
		{"guard after the activation epoch", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionGuardAccount, nil, 1000000, nil},
		{"guard again", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionGuardAccount, nil, 1000000, nil},
		{"replace while guarded without the guardian", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionSetGuardian, [][]byte{guardianB, uid}, 1000000, nil},
		{"replace at once co-signed by the guardian", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionSetGuardian, [][]byte{guardianB, uid}, 1000000, guardianA},
		{"unguard with gas below its cost", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionUnGuardAccount, nil, 3, guardianB},
		{"unguard", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionUnGuardAccount, nil, 1000000, guardianB},
		{"set a delayed replacement while unguarded", 12 + qualSP218SGuardianDelay, core.BuiltInFunctionSetGuardian, [][]byte{guardianA, uid}, 1000000, nil},
		{"guard after the delayed replacement is active", 12 + 2*qualSP218SGuardianDelay, core.BuiltInFunctionGuardAccount, nil, 1000000, nil},
	}
	for _, who := range []string{"the issuer of the regulated token", "a plain account"} {
		t.Run(who, func(t *testing.T) {
			enabled, native := qualSP218SNodeNew(t, true), qualSP218SNodeNew(t, false)
			if planted != "" {
				qualSP218SPlantLifecycle(t, enabled, planted)
				qualSP218SPlantLifecycle(t, native, planted)
			}
			actor := enabled.sender
			if who == "a plain account" {
				// An account with no token at all, created alike on both nodes.
				actor = bytes.Repeat([]byte{3}, 32)
				for _, n := range []*qualSP218SNode{enabled, native} {
					account, err := n.store.LoadAccount(actor)
					require.NoError(t, err)
					require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1000)))
					require.NoError(t, n.store.SaveAccount(account))
					_, err = n.store.Commit()
					require.NoError(t, err)
				}
			}
			systemBefore := enabled.system(t)
			oks, fails := 0, 0
			for _, s := range steps {
				var outputs [2]*vmcommon.VMOutput
				var errs [2]error
				for i, n := range []*qualSP218SNode{enabled, native} {
					n.epoch(s.epoch)
					call := n.call(s.function, actor, s.args...)
					call.CallerAddr, call.GasProvided, call.TxGuardian = bytes.Clone(actor), s.gas, bytes.Clone(s.guardian)
					outputs[i], errs[i] = n.hook.ProcessBuiltInFunction(call)
					_, err := n.store.Commit()
					require.NoError(t, err)
				}
				require.Equal(t, errs[1], errs[0], "%s: %s", who, s.name)
				require.Equal(t, outputs[1], outputs[0], "%s: %s", who, s.name)
				require.NotErrorIs(t, errs[0], vm.ErrDRWAExecution, "%s: %s", who, s.name)
				require.NotErrorIs(t, errs[0], drwa.ErrRegulatedTokenOperation, "%s: %s", who, s.name)
				require.Equal(t, native.account(t, actor), enabled.account(t, actor), "%s: %s", who, s.name)
				require.Equal(t, systemBefore, enabled.system(t), "%s: %s: no DRWA record moves", who, s.name)
				if errs[0] == nil {
					oks++
				} else {
					fails++
				}
			}
			// The sequence exercises both outcomes; which steps succeed is the
			// native rule's, asserted only by the equality above.
			require.Positive(t, oks, who)
			require.Positive(t, fails, who)
			t.Logf("SP2-18 guardian sequence on %s: %d steps succeeded, %d refused natively, identical on both nodes", who, oks, fails)
		})
	}
}

// R2: a multi-transfer with a leg of the ordinary token A and a leg of the
// regulated token B is refused whole on the DRWA node: the A leg is not
// applied either. On the node without DRWA (where B is an ordinary token) both
// legs apply - the difference IS the regulated classification, nothing else.
func TestQualSP218SMixedMultiTransferWithARegulatedLegIsRefusedWhole(t *testing.T) {
	for _, order := range [][]string{{qualSP225Ordinary, qualSP225Regulated}, {qualSP225Regulated, qualSP225Ordinary}} {
		enabled, native := qualSP218SNodeNew(t, true), qualSP218SNodeNew(t, false)
		args := func(n *qualSP218SNode) *vmcommon.ContractCallInput {
			return n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{2},
				[]byte(order[0]), []byte{0}, big.NewInt(10).Bytes(), []byte(order[1]), []byte{0}, big.NewInt(10).Bytes())
		}
		root, err := enabled.store.RootHash()
		require.NoError(t, err)
		output, denied := enabled.hook.ProcessBuiltInFunction(args(enabled))
		require.ErrorIs(t, denied, drwa.ErrRegulatedTokenOperation, "%v", order)
		require.NotErrorIs(t, denied, vm.ErrDRWAExecution, "%v", order)
		require.Nil(t, output)
		require.Zero(t, enabled.store.JournalLen(), "%v: nothing written", order)
		after, err := enabled.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		for _, token := range order {
			require.EqualValues(t, 100, enabled.balance(t, enabled.sender, token), "%v: %s not moved", order, token)
			require.Zero(t, enabled.balance(t, enabled.another, token), "%v: %s not received", order, token)
		}
		_, err = native.hook.ProcessBuiltInFunction(args(native))
		require.NoError(t, err, "%v: on the node without DRWA both legs apply", order)
	}
}

// R7: the regulated token's transfer by a GUARDED issuer, with its guardian's
// co-signature, is refused exactly as without a guardian - a guardian
// signature gives no regulated-token effect (L2011-2014).
func TestQualSP218SGuardianSignatureGivesNoRegulatedEffect(t *testing.T) {
	n := qualSP218SNodeNew(t, true)
	g := bytes.Repeat([]byte{7}, 32)
	for _, s := range []struct {
		epoch    uint32
		function string
		args     [][]byte
	}{{12, core.BuiltInFunctionSetGuardian, [][]byte{g, []byte("synthetic-guardian-service")}}, {12 + qualSP218SGuardianDelay, core.BuiltInFunctionGuardAccount, nil}} {
		n.epoch(s.epoch)
		_, err := n.hook.ProcessBuiltInFunction(n.call(s.function, n.sender, s.args...))
		require.NoError(t, err)
		_, err = n.store.Commit()
		require.NoError(t, err)
	}
	for route, call := range n.routes(qualSP225Regulated) {
		call.TxGuardian = bytes.Clone(g)
		root, err := n.store.RootHash()
		require.NoError(t, err)
		output, denied := n.hook.ProcessBuiltInFunction(call)
		require.ErrorIs(t, denied, drwa.ErrRegulatedTokenOperation, route)
		require.NotErrorIs(t, denied, vm.ErrDRWAExecution, route)
		require.Nil(t, output, route)
		after, err := n.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after, route)
	}
	require.EqualValues(t, 100, n.balance(t, n.sender, qualSP225Regulated))
	// And the ordinary token's routes under the same guardian still apply.
	for route, call := range n.routes(qualSP225Ordinary) {
		call.TxGuardian = bytes.Clone(g)
		_, err := n.hook.ProcessBuiltInFunction(call)
		require.NoError(t, err, route)
	}
}

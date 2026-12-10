package processing

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// SP2-35 through the installed hook of a shard node built by the production
// shard VM factory, with the real pinned built-ins and a real account store.
// Six regulated and six ordinary identifiers, one per family the native
// type item distinguishes (NFT, SFT, Meta and dynamic variants), each with the items of nonces 1, 2
// and 3 on the sender. The registry source stands for the finalized-registry
// import, as in the SP2-25 tests. Inert fixtures.

var qualSP235Families = map[string]core.ESDTType{"NFT": core.NonFungibleV2, "SFT": core.SemiFungible, "META": core.MetaFungible, "DNFT": core.DynamicNFT, "DSFT": core.DynamicSFT, "DMETA": core.DynamicMeta}

func qualSP235Token(regulated bool, family string) string {
	if regulated {
		return "RWA" + family + "-abcdef"
	}
	return "ORD" + family + "-abcdef"
}

func qualSP235Quantity(family string) int64 {
	if family == "NFT" || family == "DNFT" {
		return 1
	}
	return 5
}

type qualSP235Shard struct {
	*qualSP225Shard
}

// qualSP235ShardNode builds the node and creates the items natively, in a
// block before DRWA's enforcement point, so that an enabled node and a node
// without DRWA start from the same committed state.
func qualSP235ShardNode(t *testing.T, deployment bool) *qualSP235Shard {
	t.Helper()
	return qualSP235ShardNodeWithCoordinator(t, deployment, nil)
}

func qualSP235ShardNodeWithCoordinator(t *testing.T, deployment bool, coordinator sharding.Coordinator) *qualSP235Shard {
	t.Helper()
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	shardID := uint32(0)
	if coordinator != nil {
		shardID = coordinator.SelfId()
		sender[31] = byte(shardID)
		require.Equal(t, shardID, coordinator.ComputeId(sender))
	}
	store := integrationtests.CreateInMemoryShardAccountsDB()
	marshaller := &marshal.GogoProtoMarshalizer{}
	account, err := store.LoadAccount(sender)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	source := &qualSP225RegistrySource{regulated: map[string]bool{}}
	for family := range qualSP235Families {
		source.regulated[qualSP235Token(true, family)] = true
		for _, regulated := range []bool{true, false} {
			roles, marshalErr := marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate),
				[]byte(core.ESDTRoleNFTAddQuantity), []byte(core.ESDTRoleNFTBurn), []byte(core.ESDTRoleNFTAddURI), []byte(core.ESDTRoleNFTUpdateAttributes)}})
			require.NoError(t, marshalErr)
			require.NoError(t, user.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier+qualSP235Token(regulated, family)), roles))
		}
	}
	require.NoError(t, store.SaveAccount(user))
	_, err = store.Commit()
	require.NoError(t, err)

	pcf := qualSP225Factory(t, shardID, deployment, store, integrationtests.CreateInMemoryShardAccountsDB())
	if coordinator != nil {
		pcf.bootstrapComponents.(*qualG25Bootstrap).coordinator = coordinator
	}
	if deployment {
		pcf.drwaShardRegistrySource = source
	}
	gas := make(map[string]map[string]uint64)
	for name, value := range map[string]interface{}{"BaseOperationCost": vmcommon.BaseOperationCost{}, "BuiltInCost": vmcommon.BuiltInCost{}} {
		gas[name] = make(map[string]uint64)
		typ := reflect.TypeOf(value)
		for i := 0; i < typ.NumField(); i++ {
			gas[name][typ.Field(i).Name] = 7
		}
	}
	builtIns, err := vmBuiltins.NewBuiltInFunctionsCreator(vmBuiltins.ArgsCreateBuiltInFunctionContainer{
		Accounts: store, Marshalizer: marshaller, ShardCoordinator: pcf.bootstrapComponents.ShardCoordinator(),
		MapDNSAddresses: map[string]struct{}{}, MapDNSV2Addresses: map[string]struct{}{}, GasMap: gas,
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(vmBuiltins.SaveToSystemAccountFlag, vmBuiltins.SendAlwaysFlag,
			vmBuiltins.ESDTNFTImprovementV1Flag, vmBuiltins.EGLDInESDTMultiTransferFlag, vmBuiltins.CheckTransferFlag,
			vmBuiltins.CheckCorrectTokenIDForTransferRoleFlag, vmBuiltins.DynamicEsdtFlag, vmBuiltins.ValueLengthCheckFlag),
		GuardedAccountHandler: &guardianMocks.GuardedAccountHandlerStub{}, MaxNumOfAddressesForTransferRole: 100, ConfigAddress: bytes.Repeat([]byte{9}, 32),
	})
	require.NoError(t, err)
	require.NoError(t, builtIns.CreateBuiltInFunctionContainer())
	factory, err := pcf.createVMFactoryShard(store, &testscommon.MissingTrieNodesNotifierStub{}, builtIns.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
		builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtIns.SetPayableHandler(hook))
	n := &qualSP235Shard{&qualSP225Shard{pcf: pcf, store: store, hook: hook, source: source, sender: sender, another: another}}

	types := builtIns.ESDTGlobalSettingsHandler().(vmcommon.GlobalMetadataHandler)
	require.NoError(t, hook.SetCurrentHeader(&block.Header{ShardID: shardID, Epoch: 11, Round: 440, Nonce: 4}))
	for family, tokenType := range qualSP235Families {
		for _, regulated := range []bool{true, false} {
			token := qualSP235Token(regulated, family)
			require.NoError(t, types.SetTokenType(qualSP225TokenKey(token), uint32(tokenType)))
			for nonce := byte(1); nonce <= 3; nonce++ {
				output, createErr := hook.ProcessBuiltInFunction(n.create(token, qualSP235Quantity(family)))
				require.NoError(t, createErr, token)
				require.Equal(t, [][]byte{{nonce}}, output.ReturnData, token)
			}
		}
	}
	_, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, hook.SetCurrentHeader(&block.Header{ShardID: shardID, Epoch: 12, Round: 440, Nonce: 5}))
	return n
}

func (n *qualSP235Shard) create(token string, quantity int64) *vmcommon.ContractCallInput {
	return n.call(core.BuiltInFunctionESDTNFTCreate, n.sender, []byte(token), big.NewInt(quantity).Bytes(), []byte("name"), nil, nil, nil, []byte("uri"))
}

func qualSP235Nonce(nonce uint64) []byte { return new(big.Int).SetUint64(nonce).Bytes() }

// item reads one holder's quantity of one nonce.
func (n *qualSP235Shard) item(t *testing.T, address []byte, token string, nonce uint64) int64 {
	t.Helper()
	account, err := n.store.GetExistingAccount(address)
	if errors.Is(err, state.ErrAccNotFound) {
		return 0
	}
	require.NoError(t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue(append(qualSP225TokenKey(token), qualSP235Nonce(nonce)...))
	require.NoError(t, err)
	if len(raw) == 0 {
		return 0
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(value, raw))
	return value.Value.Int64()
}

// operations are the nonce-bearing calls of one identifier for one nonce.
func (n *qualSP235Shard) operations(token string, nonce uint64) map[string]*vmcommon.ContractCallInput {
	id, one := qualSP235Nonce(nonce), []byte{1}
	system := func(function string) *vmcommon.ContractCallInput {
		input := n.call(function, n.sender, append([]byte(token), id...))
		input.CallerAddr = bytes.Clone(core.ESDTSCAddress)
		return input
	}
	return map[string]*vmcommon.ContractCallInput{
		"add_quantity":      n.call(core.BuiltInFunctionESDTNFTAddQuantity, n.sender, []byte(token), id, one),
		"burn":              n.call(core.BuiltInFunctionESDTNFTBurn, n.sender, []byte(token), id, one),
		"transfer":          n.call(core.BuiltInFunctionESDTNFTTransfer, n.sender, []byte(token), id, one, n.another),
		"multi_transfer":    n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, one, []byte(token), id, one),
		"add_uri":           n.call(core.BuiltInFunctionESDTNFTAddURI, n.sender, []byte(token), id, []byte("uri2")),
		"update_attributes": n.call(core.BuiltInFunctionESDTNFTUpdateAttributes, n.sender, []byte(token), id, []byte("attributes")),
		"freeze_one_item":   system(core.BuiltInFunctionESDTFreeze),
		"unfreeze_one_item": system(core.BuiltInFunctionESDTUnFreeze),
		"wipe_one_item":     system(core.BuiltInFunctionESDTWipe),
	}
}

// Every nonce of a regulated identifier meets the same decision on the public
// built-in dispatch: denied before any effect, whether the nonce exists, is
// zero, is the next one or is the maximum.
func TestQualSP235InstalledShardEveryNonceOfARegulatedIdentifierIsDeniedAlike(t *testing.T) {
	node := qualSP235ShardNode(t, true)
	for family := range qualSP235Families {
		token := qualSP235Token(true, family)
		denied := func(label string, input *vmcommon.ContractCallInput) {
			t.Helper()
			root, err := node.store.RootHash()
			require.NoError(t, err, label)
			root = bytes.Clone(root)
			journal := node.store.JournalLen()
			output, err := node.hook.ProcessBuiltInFunction(input)
			require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation, label)
			require.Nil(t, output, label)
			require.Zero(t, node.store.JournalLen(), label)
			require.Equal(t, journal, node.store.JournalLen(), label)
			after, err := node.store.RootHash()
			require.NoError(t, err, label)
			require.Equal(t, root, after, label)
		}
		for _, nonce := range []uint64{0, 1, 2, 3, 4, math.MaxUint64} {
			for name, input := range node.operations(token, nonce) {
				if nonce == 0 && (name == "freeze_one_item" || name == "unfreeze_one_item" || name == "wipe_one_item") {
					continue // without nonce bytes this is the token-wide call of SP2-25's tests
				}
				denied(family+"/"+name, input)
			}
		}
		denied(family+"/create", node.create(token, 1))
		denied(family+"/several nonces in one multi-transfer", node.call(core.BuiltInFunctionMultiESDTNFTTransfer, node.sender, node.another, []byte{3},
			[]byte(token), []byte{1}, []byte{1}, []byte(token), []byte{2}, []byte{1}, []byte(token), []byte{3}, []byte{1}))
		ordinary := qualSP235Token(false, family)
		for label, legs := range map[string][][]byte{
			"ordinary first":  {[]byte(ordinary), {1}, {1}, []byte(token), {2}, {1}},
			"regulated first": {[]byte(token), {2}, {1}, []byte(ordinary), {1}, {1}},
		} {
			denied(family+"/a regulated and an ordinary leg, "+label, node.call(core.BuiltInFunctionMultiESDTNFTTransfer, node.sender,
				append([][]byte{node.another, {2}}, legs...)...))
		}
		for nonce := uint64(1); nonce <= 3; nonce++ {
			require.Equal(t, qualSP235Quantity(family), node.item(t, node.sender, token, nonce))
			require.Zero(t, node.item(t, node.another, token, nonce))
			require.Equal(t, qualSP235Quantity(family), node.item(t, node.sender, ordinary, nonce), "the ordinary leg of a mixed batch is not applied")
		}
	}
	root, err := node.store.RootHash()
	require.NoError(t, err)
	committed, err := node.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, committed)
}

// INV-0: an ordinary NFT, SFT and Meta token on a node with all of this
// installed gives the output, error, gas and committed state of a node without
// DRWA, for create, added quantity, transfer, multi-transfer over several
// nonces and burn.
func TestQualSP235InstalledShardOrdinaryNonceFamiliesEqualTheNodeWithoutDRWA(t *testing.T) {
	enabled, native := qualSP235ShardNode(t, true), qualSP235ShardNode(t, false)
	start, err := enabled.store.RootHash()
	require.NoError(t, err)
	nativeStart, err := native.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, start, "both nodes start from the same committed state")

	for family := range qualSP235Families {
		token := qualSP235Token(false, family)
		calls := func(n *qualSP235Shard) []*vmcommon.ContractCallInput {
			list := []*vmcommon.ContractCallInput{
				n.create(token, qualSP235Quantity(family)), n.create(token, 0),
				n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{3},
					[]byte(token), []byte{3}, []byte{1}, []byte(token), []byte{1}, []byte{1}, []byte(token), []byte{2}, []byte{1}),
				n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{2},
					[]byte(token), []byte{4}, []byte{1}, []byte(token), []byte{9}, []byte{1}),
			}
			for _, nonce := range []uint64{0, 1, 2, 4, 5, math.MaxUint64} {
				ops := n.operations(token, nonce)
				for _, name := range []string{"add_quantity", "transfer", "burn", "add_uri", "update_attributes"} {
					list = append(list, ops[name])
				}
			}
			return list
		}
		expected, actual := calls(native), calls(enabled)
		succeeded := 0
		for i := range expected {
			want, nativeErr := native.hook.ProcessBuiltInFunction(expected[i])
			got, enabledErr := enabled.hook.ProcessBuiltInFunction(actual[i])
			require.Equal(t, nativeErr, enabledErr, "%s call %d %s", family, i, expected[i].Function)
			require.Equal(t, want, got, "%s call %d %s", family, i, expected[i].Function)
			if nativeErr == nil {
				succeeded++
			}
		}
		require.Greater(t, succeeded, 4, "%s: the ordinary effects really happened", family)
		require.Less(t, succeeded, len(expected), "%s: native refusals are compared too", family)
	}
	require.Positive(t, enabled.source.asked)
	nativeRoot, err := native.store.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.store.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot)
	require.NotEqual(t, start, enabledRoot)
}

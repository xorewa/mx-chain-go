package processing

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// The inventory the owner asked for (decision entry 74, decision 2): every
// operation a transaction can reach on an execution shard for a regulated
// token before its first OPEN, and whether it can open an effect whose origin
// is the shard. The list is not typed here: it is every built-in function in
// the processing container of a shard node built by the production factory.
// Each is called through the installed hook, DRWA enforced for the block in
// execution, by a user account, naming a token that is a member of the
// shard's registry. Every function must fall in exactly one class:
//
//   - account: an account function that names no token (the hook's own list);
//     it is no token operation and is not constrained here;
//   - protected: one of the calls only the metachain ESDT system contract may
//     make (registry delta, admin leg, lifecycle seal, bootstrap state, setup
//     phase); the reserved supply-original name also refuses every generic
//     invocation because only the authenticated original owner may invoke
//     its separate supply dependency. No generic call writes anything;
//   - refused: every other function — a native token built-in — is refused
//     for a regulated token before its first native effect and nothing is
//     written.
//
// A built-in added later to the container fails this test until it is
// classified. The test establishes what is reachable at this head; it is not
// a demonstration for the rows that will admit regulated token operations on
// a shard (the protected supply operation, the value effects): those rows
// add their operations here with their effect accounting.
// qualSP238SAuthorityBounds gives the node the bounds of the authority bodies
// of an admitted initial-programme limit set, with which the production
// installer also adds the bootstrap-state and the activation-state calls: the
// container of a shard as a configured deployment has it.
func qualSP238SAuthorityBounds(pcf *processComponentsFactory) {
	limits := &pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
}

func TestQualSP238SPreOpenShardOperationInventory(t *testing.T) {
	n := qualSP238SShardNode(t, true, qualSP238SAuthorityBounds)
	require.NoError(t, n.handler.BeginExecution())
	token := []byte(qualSP222Fresh)
	delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err := n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err)
	defer end()
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))

	protected := map[string]bool{drwa.RegistryDeltaFunctionName: true, drwa.AdminEffectFunctionName: true,
		drwa.LifecycleSealFunctionName: true, drwa.SetupPhaseFunctionName: true,
		drwa.BootstrapStateFunctionName: true, drwa.ActivationStateFunctionName: true, drwa.NativeInitialSupplyFunctionName: true}
	account := map[string]bool{core.BuiltInFunctionClaimDeveloperRewards: true, core.BuiltInFunctionChangeOwnerAddress: true,
		core.BuiltInFunctionSetUserName: true, "DeleteUserName": true, core.BuiltInFunctionSaveKeyValue: true,
		core.BuiltInFunctionSetGuardian: true, core.BuiltInFunctionGuardAccount: true, core.BuiltInFunctionUnGuardAccount: true,
		core.BuiltInFunctionMigrateDataTrie: true}

	var names []string
	for name := range n.builtIns.Keys() {
		names = append(names, name)
	}
	sort.Strings(names)
	require.Len(t, names, 49, "the node's whole built-in container, with the seven protected calls")
	// The callers a built-in call can have on a shard: a user account, and a
	// smart contract of this shard (the VM executes a contract's built-in
	// call through this same hook entry), each in every call type the native
	// processor and the VM use for built-ins.
	contract := append(make([]byte, 8), append([]byte{5, 0}, bytes.Repeat([]byte{3}, 22)...)...)
	require.True(t, core.IsSmartContractAddress(contract))
	callers := map[string][]byte{"a user account": n.sender, "a contract of this shard": contract}
	callTypes := map[string]vmData.CallType{"direct": vmData.DirectCall, "asynchronous": vmData.AsynchronousCall,
		"callback": vmData.AsynchronousCallBack, "transfer and execute": vmData.ESDTTransferAndExecute}
	classes := map[string][]string{}
	calls := 0
	for _, name := range names {
		if account[name] {
			classes["account"] = append(classes["account"], name)
			continue
		}
		class := ""
		for callerLabel, caller := range callers {
			for typeLabel, callType := range callTypes {
				input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0),
					CallType: callType, GasProvided: 100000000, Arguments: [][]byte{token, big.NewInt(10).Bytes(), token, big.NewInt(10).Bytes()},
					CurrentTxHash: []byte("inventory transaction")}, RecipientAddr: bytes.Clone(caller), Function: name}
				if name == core.BuiltInFunctionMultiESDTNFTTransfer {
					// Its own argument form: destination, count, then token, nonce, value.
					input.Arguments = [][]byte{n.another, {1}, token, {0}, big.NewInt(10).Bytes()}
				}
				root, rootErr := n.store.RootHash()
				require.NoError(t, rootErr)
				journal := n.store.JournalLen()
				output, callErr := n.hook.ProcessBuiltInFunction(input)
				calls++
				require.Error(t, callErr, "%s by %s, %s: a call naming a regulated token", name, callerLabel, typeLabel)
				require.Nil(t, output, name)
				after, rootErr := n.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, root, after, "%s by %s, %s wrote nothing", name, callerLabel, typeLabel)
				require.Equal(t, journal, n.store.JournalLen(), "%s by %s, %s wrote nothing", name, callerLabel, typeLabel)
				now := "refused"
				switch {
				case protected[name]:
					now = "protected"
				case errors.Is(callErr, drwa.ErrRegulatedTokenOperation):
				default:
					t.Fatalf("%s by %s, %s is in no class: %v", name, callerLabel, typeLabel, callErr)
				}
				require.True(t, class == "" || class == now, "%s: one class for every caller and call type", name)
				class = now
			}
		}
		classes[class] = append(classes[class], name)
	}
	require.Equal(t, (len(names)-len(account))*len(callers)*len(callTypes), calls)
	for class, members := range classes {
		t.Logf("INVENTORY %s (%d): %v", class, len(members), members)
	}
	require.Len(t, classes["protected"], len(protected), "every protected call of this node is in the container and refuses a user")
	require.Len(t, classes["account"], len(account))
	// The node's native token built-ins at this head, pinned: a function
	// added to or taken from the container changes this list.
	require.Equal(t, []string{"ESDTAddMetadata", "ESDTBurn", "ESDTDeleteMetadata", "ESDTFreeze", "ESDTLocalBurn", "ESDTLocalMint",
		"ESDTMetaDataRecreate", "ESDTMetaDataUpdate", "ESDTModifyCreator", "ESDTModifyRoyalties", "ESDTNFTAddQuantity", "ESDTNFTAddURI",
		"ESDTNFTBurn", "ESDTNFTCreate", "ESDTNFTCreateRoleTransfer", "ESDTNFTTransfer", "ESDTNFTUpdateAttributes", "ESDTPause",
		"ESDTSetBurnRoleForAll", "ESDTSetLimitedTransfer", "ESDTSetNewURIs", "ESDTSetRole", "ESDTSetTokenType", "ESDTTransfer",
		"ESDTTransferRoleAddAddress", "ESDTTransferRoleDeleteAddress", "ESDTUnFreeze", "ESDTUnPause", "ESDTUnSetBurnRoleForAll",
		"ESDTUnSetLimitedTransfer", "ESDTUnSetRole", "ESDTWipe", "MultiESDTNFTTransfer"}, classes["refused"])
	// No token operation of this node opens anything on the shard: the
	// token's accumulator does not exist before the shard's setup
	// initialization, and no call above created it or any open-effect item.
	require.Empty(t, qualSP237Value(t, n, append([]byte(core.ProtectedKeyPrefix+"DRWA@openEffects@"), qualSP237Frame(t, n, token)...)))
}

// The hook's entry is the only place of the node that executes a built-in
// function for a transaction or a contract: every other call of a built-in's
// ProcessBuiltinFunction in product source is one of DRWA's own protected
// paths (the destination of a protected admin leg, which authenticates the
// metachain's envelope first, the burn-for-all normalisation of a
// registration, and the uninstalled private metadata operation under the
// original lifecycle/header and mandatory schema/role/PA proof owner).
// A new direct call fails this test until it is accounted for. The metadata
// component does not advance public admission or admit any metadata policy.
func TestQualSP238SBuiltInsAreExecutedOnlyThroughTheHookOrAProtectedPath(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]bool{}
	require.NoError(t, filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			// DEFECTS 51: an entry that vanishes during the walk - another package's
			// test creates and deletes its own directories while packages run in
			// parallel - is skipped; only a not-exist error, only for a path other
			// than the root, only for an entry that is not a Go file. Every other
			// walk error stays fatal.
			if path != root && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "func (") {
				continue
			}
			if strings.Contains(trimmed, ".ProcessBuiltinFunction(") {
				relative, _ := filepath.Rel(root, path)
				found[filepath.ToSlash(relative)] = true
			}
		}
		return nil
	}))
	require.Equal(t, map[string]bool{
		"process/smartContract/hooks/blockChainHook.go": true,
		"process/drwa/adminEffectDestination.go":        true,
		"process/drwa/burnForAllAbsence.go":             true,
		"process/drwa/metadataNativeMutation.go":        true,
	}, found)
}

// The shard side of the fatal-class rule (owner decision entry 77, point 2,
// A: "no transaction content may produce it"). The built-in admission of an
// enforced shard returns the fatal class (vm.ErrDRWAExecution) in three
// places: a function the route inventory does not know, a classifier that
// cannot answer, and a native transfer entry that went past the probe. This
// sweep puts to the hook, for EVERY function of the node's container
// (account functions included), the argument contents a sender or a contract
// is free to write, and requires that none ends in the fatal class and none
// writes. What it does not vary: the node's own state (a registry that
// cannot be read is not transaction content).
func TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard(t *testing.T) {
	n := qualSP238SShardNode(t, true, qualSP238SAuthorityBounds)
	require.NoError(t, n.handler.BeginExecution())
	token := []byte(qualSP222Fresh)
	delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err := n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err)
	defer end()
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))

	long := bytes.Repeat([]byte{0xab}, 3000)
	ten := big.NewInt(10).Bytes()
	contents := map[string][][]byte{
		"no arguments":                         nil,
		"one empty argument":                   {{}},
		"three empty arguments":                {{}, {}, {}},
		"one byte":                             {{0}},
		"four bytes":                           {{0}, {1}, {2}, {3}},
		"a long argument":                      {long},
		"three long arguments":                 {long, long, long},
		"the regulated token alone":            {token},
		"the regulated token and a value":      {token, ten},
		"the regulated token, nonce and value": {token, {1}, ten, n.another},
		"the regulated token with nonce bytes": {append(bytes.Clone(token), 0, 1), ten},
		"the token in lower case":              {bytes.ToLower(token), ten},
		"the ticker without its suffix":        {token[:bytes.IndexByte(token, '-')], ten},
		"the token with a longer suffix":       {append(bytes.Clone(token), 'a'), ten},
		"an unregistered token":                {[]byte("OTHER-abcdef"), ten},
		"an unregistered token, then ours":     {[]byte("OTHER-abcdef"), ten, token, ten},
		"no identifier, then the token":        {{0xff, 0xfe}, token, ten},
		"a destination, a count and the token": {n.another, {1}, token, {0}, ten},
		"a count larger than the arguments":    {n.another, {9}, token, {0}, ten},
		"a zero count":                         {n.another, {0}, token, {0}, ten},
		"a destination that is no address":     {{1, 2, 3}, {1}, token, {0}, ten},
		"twelve arguments":                     {token, ten, token, ten, token, ten, token, ten, token, ten, token, ten},
	}
	contract := append(make([]byte, 8), append([]byte{5, 0}, bytes.Repeat([]byte{3}, 22)...)...)
	callers := map[string][]byte{"a user account": n.sender, "a contract of this shard": contract}
	callTypes := map[string]vmData.CallType{"direct": vmData.DirectCall, "asynchronous": vmData.AsynchronousCall,
		"callback": vmData.AsynchronousCallBack, "transfer and execute": vmData.ESDTTransferAndExecute}
	names := 0
	outcomes := map[string]int{}
	for name := range n.builtIns.Keys() {
		names++
		for content, arguments := range contents {
			for callerLabel, caller := range callers {
				for typeLabel, callType := range callTypes {
					for _, value := range []int64{0, 1} {
						label := fmt.Sprintf("%s / %s / %s / %s / value %d", name, content, callerLabel, typeLabel, value)
						input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(value),
							CallType: callType, GasProvided: 100000000, CurrentTxHash: []byte("sweep transaction")},
							RecipientAddr: bytes.Clone(caller), Function: name}
						for _, argument := range arguments {
							input.Arguments = append(input.Arguments, bytes.Clone(argument))
						}
						snapshot := n.store.JournalLen()
						_, callErr := n.hook.ProcessBuiltInFunction(input)
						if errors.Is(callErr, vm.ErrDRWAExecution) {
							t.Errorf("%s: the fatal class: %v", label, callErr)
						}
						switch {
						case callErr == nil:
							outcomes["executed"]++
						case errors.Is(callErr, drwa.ErrRegulatedTokenOperation):
							outcomes["refused as a regulated token operation"]++
						default:
							outcomes["refused by the function"]++
						}
						// Each call stands alone, as its transaction's journal
						// would leave it.
						require.NoError(t, n.store.RevertToSnapshot(snapshot), label)
					}
				}
			}
		}
	}
	require.Equal(t, 49, names, "the node's whole container, with the seven protected calls")
	for outcome, count := range outcomes {
		t.Logf("%d calls — %s", count, outcome)
	}
	require.NotZero(t, outcomes["refused as a regulated token operation"])
	require.NotZero(t, outcomes["executed"], "the control: content that names no regulated token keeps its native path")
}

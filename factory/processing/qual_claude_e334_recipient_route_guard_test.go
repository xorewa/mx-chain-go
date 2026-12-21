package processing

import (
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Entry 334 guard. The cross-shard DRWA recipient route is closed in
// production: the native direct-holder owner is built without its direct
// source, value funding, recipient source-effect and recipient resource
// owners (drwaDirectHolderOwner.go), so a cross-shard regulated original is
// refused at its source before any debit (process/drwa/nativeDirectFTSource.go
// L227-230; regression qual_claude_p0_cross_shard_regulated_test.go) and the
// recipient's native evidence read (process/drwa/directHolderNativeOwner.go
// L491-493) is never reached.
//
// The recipient read is not ready for the route: it keeps the uniform 8 KiB
// frame, and RECIPIENT/DECISION.md (evidence/f_lanes/claude-ext5-20261218)
// lists what must exist first: per-type uniform bounds that are priced and fit
// a round at the per-block maximum, a deterministic evidence acquisition path,
// and the L3799 pending state with a named redrive authority, funder and
// exactly-once protection. Binding any of the four owners in production code
// fails these tests, so installing the route cannot happen silently: change
// them only together with those prerequisites.
var claudeE334RouteOwners = []string{"DirectSource", "ValueFunding", "RecipientSourceEffect", "RecipientResources"}

const claudeE334RouteMessage = "the cross-shard DRWA recipient route is being installed; entry 334 requires priced uniform recipient bounds, deterministic evidence acquisition and the L3799 redrive first (RECIPIENT/DECISION.md)"

func TestQualClaudeE334RecipientRouteStaysClosedInProductionWiring(t *testing.T) {
	n := qualSP238SShardNode(t, true)
	pcf := n.pcf
	pcf.bootstrapComponents = &qualCWBootstrap{coordinator: pcf.bootstrapComponents.ShardCoordinator()}
	source := &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: pcf.coreData.InternalMarshalizer(), SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: pcf.coreData.Hasher(), TxSignHasher: keccak.NewKeccak(),
		KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: &ed25519sig.Ed25519Signer{},
		Converter: pcf.coreData.AddressPubKeyConverter(), VersionChecker: versioning.NewTxVersionChecker(1),
		Coordinator: pcf.bootstrapComponents.ShardCoordinator(), FeeHandler: pcf.coreData.EconomicsData(),
		VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(), ChainID: "inert-chain",
	}
	require.NoError(t, source.CheckCompleteForLeaseAuthentication())
	pcf.drwaNativeValidationSource = source
	require.NoError(t, pcf.bindDRWASetupShardTime(n.hook, n.store))
	pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{hex.EncodeToString(n.sender)}
	pcf.config.BuiltInFunctions.DNSV2Addresses = []string{hex.EncodeToString(n.another)}
	transferParser, err := parsers.NewESDTTransferParser(pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	// The production builder the block processor creator calls
	// (blockProcessorCreator.go L336).
	owner, err := pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, n.builtIns, transferParser)
	require.NoError(t, err)
	require.NotNil(t, owner)
	args := reflect.ValueOf(owner).Elem().FieldByName("args")
	require.True(t, args.IsValid())
	for _, name := range claudeE334RouteOwners {
		field := args.FieldByName(name)
		require.True(t, field.IsValid(), name)
		require.True(t, field.IsNil(), "%s is bound: %s", name, claudeE334RouteMessage)
	}
}

// No non-test production source binds one of the four owners: neither a
// keyed ArgsNativeDirectHolderOwner literal nor an assignment to the field.
func TestQualClaudeE334NoProductionCodeBindsTheRecipientRoute(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	owners := map[string]bool{}
	for _, name := range claudeE334RouteOwners {
		owners[name] = true
	}
	var found []string
	scanned := 0
	for _, dir := range []string{"factory", "process", "node", "cmd", "epochStart", "vm", "state", "genesis"} {
		err = filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			set := token.NewFileSet()
			file, e := parser.ParseFile(set, path, nil, 0)
			if e != nil {
				return e
			}
			scanned++
			ast.Inspect(file, func(node ast.Node) bool {
				switch x := node.(type) {
				case *ast.CompositeLit:
					if !claudeE334IsOwnerArgs(x.Type) {
						return true
					}
					for _, element := range x.Elts {
						kv, ok := element.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if key, ok := kv.Key.(*ast.Ident); ok && owners[key.Name] {
							found = append(found, set.Position(kv.Pos()).String())
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && owners[sel.Sel.Name] {
							found = append(found, set.Position(sel.Pos()).String())
						}
					}
				}
				return true
			})
			return nil
		})
		require.NoError(t, err)
	}
	require.Greater(t, scanned, 1000, "the production tree was scanned")
	require.Empty(t, found, claudeE334RouteMessage)
}

func claudeE334IsOwnerArgs(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "ArgsNativeDirectHolderOwner"
	case *ast.SelectorExpr:
		return x.Sel.Name == "ArgsNativeDirectHolderOwner"
	}
	return false
}

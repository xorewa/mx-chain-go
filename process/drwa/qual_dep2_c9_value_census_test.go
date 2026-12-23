package drwa

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// Candidate-bound operation-site census, not a terminal history producer.
// Pin the enclosing function and full call expression; the two alarm calls
// are unrelated three-argument calls, retained so a new site in any product
// package cannot silently enter this census. The owning proof bodies are
// also pinned, so moving an operation within a function requires review.
func TestQualDep2C9ValueOperationCensus(t *testing.T) {
	proofBodies := map[string]bool{
		"(*delayedBlockBroadcaster).SetHeaderForValidator":          true,
		"(*delayedBlockBroadcaster).scheduleValidatorBroadcast":     true,
		"(*AdminEffects).ReadPreOpenEffectInventory":                true,
		"(*AdminEffects).Acknowledge":                               true,
		"(*AdminEffects).Open":                                      true,
		"(*nativeValueSourceAccounting).recordPendingSourceReceipt": true,
		"(*nativeValueSourceAccounting).reserve":                    true,
		"(*nativeValueSourceAccounting).verifyOpen":                 true,
		"(*emergencyReplication).ReadPreOpenEffectInventory":        true,
		"bindDirectFTTerminalResult":                                true,
		"boundDirectFTTerminalOriginal":                             true,
		"(*FinalityImport).readRecipientDirectFTItemsFromHeldTrie":  true,
		"(*OpenEffects).Add":                                        true,
		"(*OpenEffects).Initialize":                                 true,
		"(*OpenEffects).OpenEffects":                                true,
		"(*OpenEffects).Read":                                       true,
		"(*OpenEffects).Remove":                                     true,
		"(*SetupOperations).BindNativePreOpenValueInventory":        true,
		"(*SetupOperations).verifyPreOpenInventory":                 true,
		"(*valueEffectCompletion).complete":                         true,
	}
	var got []string
	f09ProductFiles(t, func(raw []byte) bool { return true }, func(path string, raw []byte) {
		file, err := parser.ParseFile(token.NewFileSet(), path, raw, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			name := f09FunctionName(t, decl)
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Name.Name == "ReadPreOpenEffectInventory" {
					got = append(got, "reader "+path+" "+name)
				}
				if proofBodies[name] {
					got = append(got, fmt.Sprintf("proof %s %s %x", path, name, sha256.Sum256([]byte(f09Print(t, fn)))))
				}
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch selector.Sel.Name {
				case "Add", "Remove":
					if len(call.Args) != 3 {
						return true
					}
				case "BindNativePreOpenValueInventory", "ReadPreOpenEffectInventory":
				default:
					return true
				}
				got = append(got, "call "+path+" "+name+" "+f09Print(t, call))
				return true
			})
		}
	})
	sort.Strings(got)
	require.Equal(t, []string{
		"call consensus/broadcast/delayedBroadcast.go (*delayedBlockBroadcaster).SetHeaderForValidator dbb.alarm.Add(dbb.headerAlarmExpired, duration, alarmID)",
		"call consensus/broadcast/delayedBroadcast.go (*delayedBlockBroadcaster).scheduleValidatorBroadcast dbb.alarm.Add(dbb.alarmExpired, a.duration, a.id)",
		"call process/drwa/adminEffectOrigin.go (*AdminEffects).Acknowledge a.open.Remove(o.TokenID, effectID, o.Commitment)",
		"call process/drwa/adminEffectOrigin.go (*AdminEffects).Open a.open.Add(request.TokenID, effectID, commitment)",
		"call process/drwa/directHolderNativeOwner.go (*nativeValueSourceAccounting).reserve b.effects.Add(identity.token, identity.effect, identity.commitment)",
		"call process/drwa/setupNativeValueHistory.go (*SetupOperations).BindNativeSetupValueHistory s.BindNativePreOpenValueInventory(value)",
		"call process/drwa/setupOpenControlEvidence.go (*SetupOperations).verifyPreOpenInventory owner.ReadPreOpenEffectInventory(bytes.Clone(token), epoch, bytes.Clone(hash))",
		"call process/drwa/valueEffectCompletion.go (*valueEffectCompletion).complete v.effects.Remove(identity.token, identity.effect, identity.commitment)",
		"proof consensus/broadcast/delayedBroadcast.go (*delayedBlockBroadcaster).SetHeaderForValidator 5e136ce7cc47792875230c8be8089f0865298b046b1a2a75971223c45d5f2241",
		"proof consensus/broadcast/delayedBroadcast.go (*delayedBlockBroadcaster).scheduleValidatorBroadcast b88961eb2f27d681a639a494d461f1c329843dca2dccc7434cfa4aed748b43cb",
		// Lane I item 3 (Y02 High 1): the current-body read's store error is
		// classified before the content check (keepNodeLocalFault); the
		// operation sites are unchanged. Round 57: its five helper-read
		// returns keep the read's class (keepNodeLocalFault); nothing else
		// changed.
		"proof process/drwa/adminEffectHistory.go (*AdminEffects).ReadPreOpenEffectInventory ae700a4db8036e2e6f73a42ab4d8f3060931d5bc298bbef8661451dac0eeadd1",
		"proof process/drwa/adminEffectOrigin.go (*AdminEffects).Acknowledge 57db72f704febfbaf600bd6f2337fd966e1864d4476562a10fd619ec83c37448",
		"proof process/drwa/adminEffectOrigin.go (*AdminEffects).Open 5e096f16d46d716e0bada15e3822ce403b72f2b5f21d48ccb96b5417de9d002f",
		// Reprinted by f09Print after the expected-readback codec cause is
		// retained. The operation site and rollback boundary are unchanged.
		"proof process/drwa/directHolderNativeOwner.go (*nativeValueSourceAccounting).recordPendingSourceReceipt d69e93bfa9661676e89fc438abf824f4adeb184bd93b36d7b3697a13819e4c96",
		"proof process/drwa/directHolderNativeOwner.go (*nativeValueSourceAccounting).reserve 07f7a3d7b2f96e47200d2844af506321bf703a109b1be8825db192646673fae0",
		"proof process/drwa/directHolderNativeOwner.go (*nativeValueSourceAccounting).verifyOpen 778386aa8f9aa012f6ffe95fb511a5975eb6bd8c905a0c28325a84d1de0a261a",
		// Lane I (R56 reconcile class 6, step 1): its five read-error returns
		// keep the read's class (keepNodeLocalFault); nothing else changed.
		"proof process/drwa/emergencyHistory.go (*emergencyReplication).ReadPreOpenEffectInventory 732bdb5f72a257e3ee02ecf6a0da36d1f03cb23cfcf593aae1814304b049c5bc",
		"proof process/drwa/nativeDirectFTTerminalPhysical.go bindDirectFTTerminalResult 3b2a32d6840b93811e2f88b51e041cf65dfaa79dd36a0c23decba88d60d324fa",
		"proof process/drwa/nativeDirectFTTerminalPhysical.go boundDirectFTTerminalOriginal a0edf6ceea753fbc4c0eab29ad48b30a4a29b4745bbadb6e0d4ac6efdcccaadc",
		"proof process/drwa/nativeRecipientHeldTrie.go (*FinalityImport).readRecipientDirectFTItemsFromHeldTrie 4ffb348a3b33d9c94cf24a05411a5367e232d26f8ee50f00f71ceff5d14160b7",
		// Round 57: the one helper-read return keeps the read's class
		// (keepNodeLocalFault); nothing else changed.
		"proof process/drwa/openEffectAccumulator.go (*OpenEffects).Add 3a30ad97b090b487903555521201f5d5abbf0da155c2108addc998b69c547f6f",
		"proof process/drwa/openEffectAccumulator.go (*OpenEffects).Initialize 3e707377794bc9a47e9596bc015224948181832f6e2f4cc834146b3468612244",
		"proof process/drwa/openEffectAccumulator.go (*OpenEffects).OpenEffects f2dd746ce74550b6f392e6e4c5073c2574f91bd4c0f785e4ecf5d650048766d2",
		"proof process/drwa/openEffectAccumulator.go (*OpenEffects).Read f71b88c0a76424cc5c5ca75b6244d52a2226cdded05e701a1e8a06a9677d20c1",
		"proof process/drwa/openEffectAccumulator.go (*OpenEffects).Remove 4aa29f79fb48f7c19a83740ce0dab0c3882a25b2812b0c4b32918789d7969605",
		"proof process/drwa/setupOpenControlEvidence.go (*SetupOperations).BindNativePreOpenValueInventory d1aa7ad8ba8127d0ed1a258306b327438f7e06486b7b84bf760f6bcee05e1a4b",
		// Round 57: the pre-open inventory read's error keeps its class
		// (keepNodeLocalFault); nothing else changed.
		"proof process/drwa/setupOpenControlEvidence.go (*SetupOperations).verifyPreOpenInventory a82f2cef1bf68610a2fda081fd09117e5857ce9fd901da6c04e85835d0e7e231",
		"proof process/drwa/valueEffectCompletion.go (*valueEffectCompletion).complete eeca82dc356ebaa9ceaa48e20d233d56e33d334b2eeaaefaeca8387a2dd1b82e",
		"reader process/drwa/adminEffectHistory.go (*AdminEffects).ReadPreOpenEffectInventory",
		"reader process/drwa/emergencyHistory.go (*emergencyReplication).ReadPreOpenEffectInventory",
		"reader process/drwa/setupNativeValueHistory.go (*nativePreOpenValueHistory).ReadPreOpenEffectInventory",
	}, got, "changed operation site or proof owner requires independent review")
}

func dep2C9StateUnchanged(t *testing.T, store qualSP224Store, read func()) {
	t.Helper()
	before, journal := qualSP224State(t, store)
	before = bytes.Clone(before)
	read()
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after, "protected root after individual call")
	require.Equal(t, journal, afterJournal, "protected journal after individual call")
}

// The established component fixture reaches a credited seal; the callback
// returns before any value inventory is installed or OPEN is performed.
func TestQualDep2C9ValueInventoryRemainsIndependent(t *testing.T) {
	f1SetupThroughOpenWithInventoryCheck(t, false, []byte("preserve-and-close"), nil, nil,
		func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, _ func(string)) {
			token, hash := o.i.token, o.m.ceb.hash
			require.Nil(t, o.ops.preOpenOwners)
			dep2C9StateUnchanged(t, o.accounts, func() {
				items, err := o.ops.control.PreOpenControlInventory(token, 1, hash)
				require.NoError(t, err)
				require.Len(t, items, 7)
				for _, item := range items {
					require.Equal(t, []uint32{0, 1, 2}, item.Targets)
					require.Len(t, item.ApplicationCommitment, 32)
				}
			})
			dep2C9StateUnchanged(t, o.accounts, func() {
				require.ErrorIs(t, o.ops.verifyPreOpenInventory(token, 1, hash), errSetupControlCompletion)
			})
			dep2C9StateUnchanged(t, o.accounts, func() {
				require.ErrorIs(t, o.ops.BindNativePreOpenValueInventory(nil), errSetupControlCompletion)
				require.Nil(t, o.ops.preOpenOwners)
			})
			dep2C9StateUnchanged(t, o.accounts, func() {
				require.NoError(t, o.m.origin.VerifyOpenSupplyState(token, 1, hash))
			})
		})
}

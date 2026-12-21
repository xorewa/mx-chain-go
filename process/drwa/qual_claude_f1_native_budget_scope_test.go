package drwa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// F-1 sweep pin, per function (FINAL_REVIEW N-3): the per-role
// native-history budget (nativeRecordBytes, from NativeHistory.Bytes) may
// bound only the registration ACK hold and its terminal reconciliation, the
// node-local evidence reads of this package, plus its definition. A new use
// anywhere else, or another use inside these files, fails.
func TestQualClaudeF1NativeRecordBytesOnlyOnNodeLocalPaths(t *testing.T) {
	allowed := map[string]int{
		"finalityImport.go:FinalityImport.nativeRecordBytes":                                         2, // definition
		"registrationAckShardApplication.go:registrationAckShardApplication.holdPendingItem":         2,
		"registrationAckShardApplication.go:registrationAckShardApplication.verifyApplicationRoot":   1,
		"registrationAckShardTerminal.go:registrationAckShardApplication.reconcileTerminalReference": 2,
		"registrationAckShardTerminal.go:registrationAckShardApplication.verifyCurrentTerminal":      1,
	}
	require.Equal(t, allowed, claudeN3FunctionUses(t, "nativeRecordBytes", "NativeRecordBytes"),
		"nativeRecordBytes used outside the node-local evidence functions")
}

// FINAL_REVIEW N-2/N-3: every node-local cause of the INITIAL plane, the
// shard history cursor and the prior trie is made at its source.
//
// Coordinator ruling on N-2 (by cause): every node-local cause of the INITIAL
// plane's shard branch is split at its source (qual_claude_n2_plane_cause_test.go).
// Error classes step 2 (lane I): the sites are the vm creators
// (vm/drwaErrorClass.go: DRWAStoreFault S1, DRWALocalRecordFault S2,
// DRWAContextChanged S3, DRWAConfigFault S4) and the one remaining
// nativeHistoryNodeLocal (the replay, retired by lane I item 3 below). The
// flattening sites that used the
// retired keepNodeLocal now use keepNodeLocalFault, and the retired
// nativeInitialStateRead is DRWAStoreFault (rule P), so they leave this map:
// readNativeInitialMinimum 8 -> 4, verifyNativeInitialShardHistoryData 4 -> 3,
// bindNativeShardNetworkGenesis 3 -> 1, activeProfileParams and
// terminalD2Preimage out; nativeInitialCandidate in (the prior trie read's
// classifier argument).
// Lane I2 (entry 316, the holder wrong-direction class): three S3 sites are
// added at source: the prior reader's captured-block mismatch, the writer
// authority's repeat of the ingress header read, and the read-only
// verification's mutation (verifyReadOnlyNativeState, both returns).
// Lane I2 I1 migration (TestQualLaneI2DirectProducerTwoTierPin): every
// direct vm.ErrDRWAExecution of a DRWA-owned file is now the vm creator of
// its BLAST_RADIUS class (evidence i2/BLAST_RADIUS_PRODUCERS.tsv), so every
// node-local creator site of process/drwa is in this map; no class changed.
// Lane I item 3 (sub-lane A, rule W): the selected-meta replay classes every
// return at its source in the factory and the plane propagates the class
// (keepNodeLocalFault); nativeHistoryNodeLocal is retired. A cause the replay
// did not class (neither a class nor its ErrFinalityImport refusal) stays
// node-local by the default rule (one DRWALocalRecordFault), so
// verifyNativeInitialPlane stays 3 (two DRWAContextChanged sites, that one).
// Lane I item 3 (Y02 High 2, the ACK terminal observer): the observer's read
// of the final tuple's own header and writer record is classed at its source
// (registrationAckCommittedRecordsRead: the header miss;
// registrationAckWriterRecordFault: a writer record the writer has
// published), each one DRWALocalRecordFault.
// Lane I item 3 (Y02 High 1, TestQualLaneI3Item3StoreErrorsClassifiedBeforeMapping):
// the storer reads of this node's own original transaction (unit and record),
// the historical remote body unit and the native payload units are classed at
// source; NativeDirectFTSourceRetainedGas's rule F split gives its read error
// and its empty record each their own record fault (6 -> 7).
func TestQualClaudeN2SelectedHistoryEntryWrapsNodeLocal(t *testing.T) {
	require.Equal(t, map[string]int{
		"directHolderNativeOwner.go:NativeDirectHolderOwner.CheckIncomingValueSCR":                            3,
		"directHolderNativeOwner.go:NativeDirectHolderOwner.ExecuteOriginal":                                  2,
		"directHolderNativeOwner.go:NativeDirectHolderOwner.authenticateDestinationOriginal":                  11,
		"directHolderNativeOwner.go:NativeDirectHolderOwner.directFTTerminalCandidate":                        3,
		"directHolderNativeOwner.go:NativeDirectHolderOwner.executeOriginalBatch":                             1,
		"directHolderRoute.go:directHolderRoute.executeInNativeJournal":                                       1,
		"emergencyHeadFunction.go:EmergencyHeadFunction.ProcessBuiltinFunction":                               2,
		"holderNativeDecisionOriginal.go:NativeDirectHolderOwner.ExecuteHolderDecisionOriginal":               5,
		"holderNativePriorState.go:holderPriorReader.withNativeSystemTrieMode":                                2,
		"holderNativePriorState.go:holderPriorReader.withPriorSystemTrieModeRead":                             1,
		"holderNativePriorState.go:holderPriorRootError":                                                      1,
		"holderNativeWriterAuthority.go:holderAuthorityHeader":                                                1,
		"holderStartupStoreCheck.go:FinalityImport.checkHolderStoreAtStartup":                                 1,
		"holderStartupStoreCheck.go:FinalityImport.verifyHolderStoreRecords":                                  3,
		"initialProgrammeGenesis.go:ResultAccountReader.readInitialProgrammeItem":                             2,
		"leaseOperations.go:registrationNativeLease.RunDRWALeaseOperation":                                    3,
		"nativeClassification.go:BuiltInAdmission.AdmitBuiltIn":                                               3,
		"nativeClassification.go:MetaClassification.BeginExecution":                                           1,
		"nativeClassification.go:MetaClassification.BindNative":                                               1,
		"nativeClassification.go:MetaClassification.Committed":                                                1,
		"nativeClassification.go:MetaClassification.RolledBack":                                               2,
		"nativeClassification.go:builtInIdentifiers":                                                          3,
		"nativeDirectFTRecipientCredit.go:NativeDirectHolderOwner.executeNativeDirectFTRecipientCredit":       1,
		"nativeDirectFTRecipientRefund.go:NativeDirectHolderOwner.bindNativeDirectFTRecipientRefund":          2,
		"nativeDirectFTRecipientReturn.go:NativeDirectHolderOwner.ExecuteDestinationReturn":                   3,
		"nativeDirectFTRecipientTerminal.go:NativeDirectHolderOwner.executeNativeDirectFTRecipientSettlement": 3,
		"nativeDirectFTSource.go:NativeDirectHolderOwner.executeOriginalDirectFTSource":                       1,
		"nativeDirectFTSourceCompletion.go:NativeDirectHolderOwner.completeNativeDirectFTSourceEffect":        1,
		"nativeDirectFTSourceEconomics.go:NativeDirectHolderOwner.MarkNativeDirectFTSourceFeePaid":            1,
		"nativeDirectFTCompletionOriginal.go:readNativeDirectFTOriginalBytes":                                 2,
		"nativeDirectFTSourceEconomics.go:NativeDirectHolderOwner.NativeDirectFTSourceRetainedGas":            7,
		"nativeDirectFTSourceTerminal.go:NativeDirectHolderOwner.ExecuteSourceTerminal":                       4,
		"nativeDirectFTSourceTerminalResources.go:NativeDirectFTSourceTerminalResources.SourceTerminalBounds": 1,
		"nativeDirectFTSourceTerminalResources.go:NewNativeDirectFTSourceTerminalResources":                   1,
		"nativeInitialActiveProfile.go:FinalityImport.readNativeInitialMinimum":                               4,
		"nativeInitialCarriedSpill.go:initialCarriedSpillFault":                                               1,
		"nativeInitialHistoryAvailability.go:initialHistoryUnavailable":                                       1,
		"nativeInitialPlane.go:FinalityImport.bindInitialDeployment":                                          1,
		"nativeInitialPlane.go:FinalityImport.bindNativeShardNetworkGenesis":                                  1,
		"nativeInitialPlane.go:FinalityImport.nativeInitialCandidate":                                         1,
		"nativeInitialPlane.go:FinalityImport.verifyNativeInitialPlane":                                       3,
		"nativeInitialPlane.go:FinalityImport.verifyNativeInitialProtection":                                  1,
		"nativeInitialPlane.go:FinalityImport.verifyNativeInitialSelectedState":                               1,
		"nativeInitialPlane.go:FinalityImport.verifyNativeShardInitialLocalGenesis":                           1,
		"nativeInitialPlane.go:holderPriorReader.recheckNativePrior":                                          8,
		"nativeInitialShardCheckpoint.go:FinalityImport.afterShardCheckpointStep":                             1,
		"nativeInitialShardCheckpoint.go:FinalityImport.loadShardCheckpoint":                                  4,
		"nativeInitialShardCheckpoint.go:FinalityImport.saveShardCheckpoint":                                  2,
		"nativeInitialShardCursor.go:FinalityImport.loadShardHistoryCursor":                                   3,
		"nativeInitialShardCursor.go:FinalityImport.saveShardHistoryCursor":                                   1,
		"nativeInitialShardCursor.go:nativeInitialShardMetaReader.readShardPending":                           2,
		"nativeInitialShardCursor.go:nativeInitialShardMetaReader.resume":                                     4,
		"nativeInitialShardHistory.go:FinalityImport.verifyNativeInitialShardHistoryData":                     3,
		"nativeInitialShardHistory.go:nativeInitialShardMetaReader.read":                                      2,
		"nativeInitialSupplyOwner.go:NativeDirectHolderOwner.executeInitialSetupSupply":                       1,
		"nativeLocalValueGasPartition.go:verifyNativeLocalValueGasPartition":                                  2,
		"nativeRecipientApplication.go:NativeDirectHolderOwner.ExecuteDestinationSettlement":                  7,
		// Lane I item 3 (Y02 High 1): the executing block's metablock
		// reference that this node cannot read or check.
		"nativeRecipientOriginal.go:FinalityImport.recipientMetaChain": 1,
		// Lane I item 3: the recipient pool reads of B's members (a pool
		// entry that is not the member or a miniblock miss; an unwired pool).
		"nativeRecipientOriginal.go:recipientPoolFault":               1,
		"nativeRecipientOriginal.go:recipientPoolUnwired":             1,
		"nativeRemoteBody.go:FinalityImport.readHistoricalRemoteBody": 1,
		// Lane I item 3: the two units and, for an I/O error, the two records.
		"nativeSCRPayloads.go:ResultAccountReader.readNativePayloads":         4,
		"registrationAckSelection.go:registrationAckCommittedRecordsRead":     1,
		"registrationAckShardApplication.go:registrationAckWriterRecordFault": 1,
		// Round 57: a retained source header this node cannot decode or
		// that fails its own digest is this node's record fault.
		"registrationAckSourceRetention.go:RegistrationAckWitnessService.acquireRetainedRegistrationSource": 1,
		"registrationAdmission.go:verifyReadOnlyNativeState":                                                2,
		"registrationCandidate.go:registrationCandidate.WithDRWANativeCall":                                 9,
		"registrationCandidate.go:registrationCandidate.rejectUnadmittedNativeRegistration":                 3,
		"registrationCandidate.go:registrationNativeLease.BindCall":                                         7,
		"registrationCandidate.go:registrationNativeLease.DRWARegistration":                                 2,
		"registrationCandidate.go:registrationNativeLease.RetainDRWABootstrapIntent":                        2,
		"registrationCandidate.go:registrationNativeLease.VerifyCall":                                       2,
		"registrationCandidate.go:registrationNativeLease.VerifyTransaction":                                4,
		"registrationCandidate.go:registrationNativeLease.check":                                            4,
		"registrySettlement.go:registrySettlement.requireReady":                                             1,
		"retainedMetaAncestry.go:VerifyRetainedMetaAncestry":                                                5,
	}, claudeN3FunctionUses(t, "DRWAStoreFault", "DRWALocalRecordFault", "DRWAContextChanged", "DRWAConfigFault", "nativeHistoryNodeLocal"),
		"a transaction-path site that reads the selected history or the active profile must keep the node-local class")
	require.Empty(t, claudeN3FunctionUses(t, "nativeHistoryNodeLocal"), "no whole-reader wrap is left (rule W)")
	require.Empty(t, claudeN3FunctionUses(t, "keepNodeLocal", "nativeInitialStateRead", "NativeHistoryNodeLocal", "stopNodeLocal"), "retired helpers")
	// The plane propagates the replay's class at its one call site.
	require.Equal(t, 1, strings.Count(claudeLaneIPlaneSource(t), "keepNodeLocalFault(selectedErr, ErrFinalityImport)"))
}

func claudeN3FunctionUses(t *testing.T, selectors ...string) map[string]int {
	t.Helper()
	wanted := map[string]bool{}
	for _, name := range selectors {
		wanted[name] = true
	}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	uses := map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "nativeHistoryNodeLocal.go" {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		require.NoError(t, err)
		for _, decl := range f.Decls {
			key := name + ":<package>"
			if fd, ok := decl.(*ast.FuncDecl); ok {
				key = name + ":" + fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) == 1 {
					recv := fd.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					if id, ok := recv.(*ast.Ident); ok {
						key = name + ":" + id.Name + "." + fd.Name.Name
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if wanted[x.Sel.Name] {
						uses[key]++
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && wanted[id.Name] {
						uses[key]++
					}
				}
				return true
			})
		}
	}
	return uses
}

func claudeLaneIPlaneSource(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("nativeInitialPlane.go")
	require.NoError(t, err)
	return string(src)
}

// Ruling on N-2: in this package the selected-meta predecessor source is
// called only by verifyNativeInitialPlane, which propagates the class of its
// failure through keepNodeLocalFault (pinned above). A new caller fails this
// pin.
func TestQualClaudeN2SelectedMetaPredecessorOnlyCaller(t *testing.T) {
	require.Equal(t, map[string]int{
		"nativeInitialPlane.go:FinalityImport.verifyNativeInitialPlane": 1,
	}, claudeN3FunctionUses(t, "NativeSelectedMetaPredecessor"))
}

// N-2 follow-up ruling: vm.ErrDRWANativeWorkPending is produced only at the
// resumable progress-cursor sources. In this package that is the INITIAL shard
// history walk; the factory pins its own producers. Lane I item 3 (Y02
// High 2): the ACK observer's final-tuple writer record that the writer has
// not yet published (registrationAckWriterRecordFault).
func TestQualClaudeN2NativeWorkPendingProducers(t *testing.T) {
	require.Equal(t, map[string]int{
		"nativeInitialShardHistory.go:nativeInitialShardMetaReader.verify":    1,
		"registrationAckShardApplication.go:registrationAckWriterRecordFault": 1,
		// Lane I item 3: a result or transaction of B not (yet) in this
		// node's pool; each block attempt requests it again.
		"nativeRecipientOriginal.go:recipientPoolMiss": 1,
	}, claudeN3FunctionUses(t, "nativeWorkPending", "NativeWorkPending"))
	require.Equal(t, map[string]int{
		"nativeInitialShardHistory.go:FinalityImport.verifyNativeInitialShardHistoryData": 1,
		// N-1 composition: pending is never a node-local stop, and a refusal
		// site keeps it (TestQualClaudeN1PendingWorkComposesWithNodeLocalRefusal).
		// Error classes steps 1-2: nodeLocalFault and keepNodeLocalFault are
		// thin wrappers of vm.ClassOfDRWAError and vm.DRWAKeepClass, which
		// hold the pending exclusion (vm/drwaErrorClass_test.go).
	}, claudeN3FunctionUses(t, "ErrDRWANativeWorkPending"), "the consumers here are the retry log and the N-1 rule")
}

// The three INITIAL-profile sites resolved onto S1's N-1 helper keep the
// node-local class through keepNodeLocalFault (cherry-pick of b2b6c72828a);
// S1 uses the helper at further sites in the same functions.
func TestQualClaudeN2ProfileSitesUseTheN1Helper(t *testing.T) {
	uses := claudeN3FunctionUses(t, "keepNodeLocalFault")
	for _, key := range []string{
		"holderCurrentC01Policy.go:NativeHolderPolicy.verifyCurrentC01DirectProfile",
		"nativeDirectPositionContext.go:nativeDirectPositionProfileBounds.DirectPositionBounds",
		"nativeInitialSupplyResources.go:classifiedInitialSupplyResources.InitialSupplyResources",
	} {
		require.Positive(t, uses[key], key)
	}
}

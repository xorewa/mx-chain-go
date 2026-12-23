package processing

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-24: inventory the production consumers of typed evaluated-header time,
// canonical historical coordinates, and the native executing-block owner.
// This is additional to (not a relaxation of) the single-clock test. New
// consumers must be classified and their owning binding reviewed.
func TestQualF2SP224TimeConsumerInventory(t *testing.T) {
	root := filepath.Join("..", "..")
	typed := map[string]bool{}
	historical := map[string]bool{}
	executing := map[string]bool{}
	for _, dir := range []string{"process/drwa", "factory/processing"} {
		require.NoError(t, filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				// As in the global single-clock inventory: other tests can
				// remove temporary non-Go directories during a parallel walk.
				if path != filepath.Join(root, dir) && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
					return nil
				}
				return err
			}
			if entry.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				(dir == "factory/processing" && !strings.HasPrefix(entry.Name(), "drwa")) {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					switch x.Name {
					case "HeaderTimeContext", "HeaderTimeSource", "HeaderMilliseconds":
						typed[relative] = true
					}
				case *ast.CallExpr:
					// The factory's sole handover returns the typed source
					// without repeating the type name at each consumer.
					if identifier, ok := x.Fun.(*ast.Ident); ok && identifier.Name == "drwaHeaderTimeSource" {
						typed[relative] = true
					}
					if selector, ok := x.Fun.(*ast.SelectorExpr); ok {
						if selector.Sel.Name == "drwaHeaderTimeSource" || selector.Sel.Name == "SetHeaderTimeSource" || selector.Sel.Name == "ExecutionCoordinates" {
							typed[relative] = true
						}
						switch selector.Sel.Name {
						case "GetEpoch", "GetRound", "GetTimestampMs", "GetTimeStamp":
							historical[relative] = true
						case "ExecutingBlock":
							executing[relative] = true
						}
					}
				}
				return true
			})
			return nil
		}))
	}
	names := func(flags map[string]bool) []string {
		out := make([]string, 0, len(flags))
		for path := range flags {
			out = append(out, path)
		}
		sort.Strings(out)
		return out
	}
	// Every exact-set entry also needs a reviewed owner/binding disposition in
	// the maintained inventory. A source-only list can otherwise pass while
	// the documentary consumer contract silently omits a new file.
	inventory, err := os.ReadFile(filepath.Join(root, "docs", "drwa", "SP2-24_TIME_INVENTORY.md"))
	require.NoError(t, err)
	for _, group := range []map[string]bool{typed, historical, executing} {
		for _, path := range names(group) {
			require.Contains(t, string(inventory), filepath.Base(path), "unclassified time consumer: %s", path)
		}
	}
	// Existing bindings are recorded in SP2-24_TIME_INVENTORY.md.
	// SP2-64 (f6d00374cf, 35dfaadffd): activeProfileParams.go consumes
	// typed durations and EvaluatedHeaderTimeContext through the original
	// native HeaderTimeSource. The exact census below is source-derived.
	// Entry 275 C4 adds the committed C01 policy reader: its source-policy
	// read uses the same HolderDecisionAdmission evaluated header source;
	// D01 currentization remains on the independently authenticated native gate.
	// S04: d01EnrollmentDependencyManifest.go:19,32,119-147,240-251
	// binds the same typed evaluated context to the held enrollment manifest.
	// C7 consumes the enclosing activation lease's evaluated context for
	// both native inception heads. It introduces no clock or header source.
	require.Equal(t, strings.Fields(`
factory/processing/drwaClassification.go
factory/processing/drwaD01SelectedHistory.go
factory/processing/drwaFinalityImport.go
factory/processing/drwaHeaderTime.go
factory/processing/drwaHolderOriginalHistory.go
factory/processing/drwaInitialActiveProfile.go
factory/processing/drwaNativeAcceptedHistory.go
factory/processing/drwaNativeWindowRetention.go
factory/processing/drwaPhaseDrivers.go
factory/processing/drwaSetup.go
process/drwa/activationClassHost.go
process/drwa/activationHost.go
process/drwa/activationIngress.go
process/drwa/activationRecords.go
process/drwa/activeProfileParams.go
process/drwa/administrativeTransfer.go
process/drwa/administrativeTransferHosts.go
process/drwa/administrativeTransferSourceObservation.go
process/drwa/admissionWithdrawal.go
process/drwa/authorityConstitution.go
process/drwa/authoritySetVersion.go
process/drwa/bootstrapAuthorityPurpose.go
process/drwa/bootstrapProofMechanics.go
process/drwa/certificateContract.go
process/drwa/claimAttributionContinuity.go
process/drwa/currentLifecycle.go
process/drwa/d01CanonicalOrigin.go
process/drwa/d01EnrollmentAssessment.go
process/drwa/d01EnrollmentDependencyManifest.go
process/drwa/d01HolderEnrollment.go
process/drwa/d01NativeCurrentization.go
process/drwa/d01OwnedFinality.go
process/drwa/directHolderNativeHost.go
process/drwa/directHolderNativeOwner.go
process/drwa/directHolderNativePrelude.go
process/drwa/directHolderRoute.go
process/drwa/emergencyAuthority.go
process/drwa/evaluatedHeaderTime.go
process/drwa/finalityImport.go
process/drwa/governedActionRecords.go
process/drwa/governedActionTime.go
process/drwa/headertime/evaluatedHeaderTime.go
process/drwa/holderCurrentAuthorityMaterial.go
process/drwa/holderCurrentC01Policy.go
process/drwa/holderCurrentLineage.go
process/drwa/holderDecisionAdmission.go
process/drwa/holderDecisionCarrierHandoff.go
process/drwa/holderDestinationFactors.go
process/drwa/holderFinalDecisionReader.go
process/drwa/holderNativeClassProof.go
process/drwa/holderNativeClearance.go
process/drwa/holderNativeCurrentControl.go
process/drwa/holderNativeDecisionIngress.go
process/drwa/holderNativeHistoricalData.go
process/drwa/holderNativeInstallation.go
process/drwa/holderNativePriorState.go
process/drwa/holderNativeRegistry.go
process/drwa/holderNativeSuccessAssociation.go
process/drwa/holderNativeSuccessBinding.go
process/drwa/holderNativeSuccessData.go
process/drwa/holderNativeWriter.go
process/drwa/holderNativeWriterAuthority.go
process/drwa/leaseOperations.go
process/drwa/m14AdmissionCarrier.go
process/drwa/metaControlPriorState.go
process/drwa/metadataNativeMutation.go
process/drwa/nativeC7CurrentPhase.go
process/drwa/nativeClassification.go
process/drwa/nativeDirectFTRecipientRefund.go
process/drwa/nativeDirectFTRecipientResources.go
process/drwa/nativeDirectFTRecipientTerminal.go
process/drwa/nativeDirectFTRefundCompletionHost.go
process/drwa/nativeDirectFTRefundPosition.go
process/drwa/nativeDirectFTSource.go
process/drwa/nativeDirectFTSourceCarrierOwner.go
process/drwa/nativeDirectFTSourceCompletion.go
process/drwa/nativeDirectFTSuccessCompletionHost.go
process/drwa/nativeDirectPositionContext.go
process/drwa/nativeInitialActiveProfile.go
process/drwa/nativeInitialCheckpointExtension.go
process/drwa/nativeInitialPlane.go
process/drwa/nativeInitialShardHistory.go
process/drwa/nativeInitialSupplyActionPolicy.go
process/drwa/nativeInitialSupplyIngress.go
process/drwa/nativeInitialSupplyOwner.go
process/drwa/nativeInitialSupplyPhysical.go
process/drwa/nativeInitialSupplyResources.go
process/drwa/nativeLifecycleReceipt.go
process/drwa/nativePlanePriorState.go
process/drwa/nativePrivateProducerFactory.go
process/drwa/nativeRecipientApplication.go
process/drwa/nativeSupplyCurrentPolicy.go
process/drwa/nativeSupplyEmergency.go
process/drwa/nativeSupplyRetainedState.go
process/drwa/networkPlaneRepairObservation.go
process/drwa/openRedemptionControl.go
process/drwa/paidTerminalReconciliation.go
process/drwa/phaseDrivers.go
process/drwa/privilegedStageCurrent.go
process/drwa/programmeAuthorityInstallation.go
process/drwa/programmeRecoveryRecords.go
process/drwa/protectedAdmission.go
process/drwa/reconciliationReadback.go
process/drwa/registrationAdmission.go
process/drwa/registrationAdmissionDecisionIngress.go
process/drwa/registrationApproval.go
process/drwa/registrationCancellation.go
process/drwa/registrationCandidate.go
process/drwa/registrationEnrolmentIngress.go
process/drwa/registrationIngress.go
process/drwa/registrationIntentIngress.go
process/drwa/registrationRecords.go
process/drwa/registrationVerifier.go
process/drwa/registrationWithdrawalIngress.go
process/drwa/requalificationNativeHost.go
process/drwa/requalificationRecords.go
process/drwa/rootNativeCommittedHistory.go
process/drwa/rootNativeFenceReader.go
process/drwa/rootNativeSelectedSource.go
process/drwa/rootR04Methods.go
process/drwa/routeAdmission.go
process/drwa/scopedAdmissionRecords.go
process/drwa/scopedReadmission.go
process/drwa/scopedReadmissionBody.go
process/drwa/scopedReadmissionHistory.go
process/drwa/scopedReadmissionNative.go
process/drwa/setupCurrentHost.go
process/drwa/setupDrivers.go
process/drwa/setupInitialization.go
process/drwa/setupLifecycle.go
process/drwa/setupLocalState.go
process/drwa/setupNativeInception.go
process/drwa/setupOperations.go
process/drwa/setupShard.go
process/drwa/setupTransitionHost.go
process/drwa/sourceGrantRecords.go
process/drwa/supplyNativeOperation.go
process/drwa/supplyProgrammeNativeState.go
process/drwa/supplyProgrammePolicy.go
process/drwa/supplyVerifiedOperation.go
process/drwa/syntheticControllerNativeCorrespondence.go
process/drwa/syntheticFirstSupplyProgramme.go
process/drwa/syntheticHolderNativePolicy.go
process/drwa/syntheticHoldingsAssessment.go
process/drwa/syntheticInitialSupplyActionSelection.go
process/drwa/syntheticSupplyReconciliation.go
process/drwa/terminalAttestationWriter.go
process/drwa/terminalReconciliationFinal.go
process/drwa/terminalReconciliationWriter.go
process/drwa/terminalRetirementCommit.go
process/drwa/transferAuthorization.go
`), names(typed))
	// Not a second consensus clock: history comparisons, genesis identity and
	// the single producer of the actual evaluated coordinate.
	// SP2-22 (94f6a98e9a) native window retention uses hash-checked
	// origin, evaluated and settled header coordinates; (835fd9e0de)
	// registry settlement reads the importer's existing activation coordinate.
	// EXT-3 reopens the exact native writer header and verifies its
	// epoch and hash through the existing window owner before pruning.
	// S04 canonicalMetaShardResult.go:53,74 use native proof/header
	// epoch/round coordinates for historical admission, not validity time.
	// S04: canonicalResult.go:483,513 uses the same historical activation
	// predicate for the R1-selected enrollment path; no new time consumer.
	// EXT-2 compares pinned original genesis coordinates against native headers.
	require.Equal(t, strings.Fields(`
factory/processing/drwaD01SelectedHistory.go
factory/processing/drwaGenesisEpochRestartState.go
factory/processing/drwaNativeAcceptedHistory.go
factory/processing/drwaNativeWindowInstall.go
factory/processing/drwaNativeWindowRetention.go
factory/processing/drwaNetworkIdentityStartup.go
factory/processing/drwaOriginalGenerationCapture.go
factory/processing/drwaOriginalGenerationProvenance.go
factory/processing/drwaPersistedAcceptedHistory.go
factory/processing/drwaRegistrationAckAnchorRetention.go
factory/processing/drwaRegistrationAckFinalizedHistory.go
factory/processing/drwaRetainedProtectedCheckpoints.go
factory/processing/drwaSelectedMetaReplay.go
factory/processing/drwaSelectedMetaResume.go
process/drwa/canonicalMetaShardResult.go
process/drwa/canonicalResult.go
process/drwa/d01OwnedFinality.go
process/drwa/deploymentIdentity.go
process/drwa/finalityImport.go
process/drwa/headertime/evaluatedHeaderTime.go
process/drwa/initialProgrammeGenesis.go
process/drwa/nativeBootstrapIntentOutcome.go
process/drwa/nativeInitialPlane.go
process/drwa/nativeInitialShardCursor.go
process/drwa/nativeInitialShardHistory.go
process/drwa/nativeMetaResultObservation.go
process/drwa/nativeRecipientHeldTrie.go
process/drwa/nativeRecipientOriginal.go
process/drwa/nativeResultCarrier.go
process/drwa/nativeSelectedMetaContext.go
process/drwa/nativeSupplyPositionLocator.go
process/drwa/nativeTransactionProjection.go
process/drwa/registrationAckRetention.go
process/drwa/registrationAckSelection.go
process/drwa/registrationAckShardApplication.go
process/drwa/registrationAckShardTerminal.go
process/drwa/registrationAckSourceRetention.go
process/drwa/registrySettlement.go
process/drwa/sourceReceipt.go
`), names(historical))
	// Existing hash-checked owner of the block in execution, including
	// resource-accounting epochs. No current validity-window comparison
	// may be derived from historical evidence or these budget coordinates.
	// Administrative history uses this coordinate for its initial retained
	// record's budget charge, not for a second validity clock.
	require.Equal(t, strings.Fields(`
process/drwa/adminEffectHistory.go
process/drwa/adminEffectOrigin.go
process/drwa/burnForAllReadiness.go
process/drwa/carrierEmergencyReserve.go
process/drwa/carrierFunding.go
process/drwa/convergenceCanonicalHost.go
process/drwa/d01EnrollmentReplicaContext.go
process/drwa/dependencyRetention.go
process/drwa/emergencyHistory.go
process/drwa/emergencyReplicaHistory.go
process/drwa/emergencyReplication.go
process/drwa/nativeDirectFTPaidIndexCanonical.go
process/drwa/nativeInitialCheckpointExtension.go
process/drwa/nativeInitialShardHistory.go
process/drwa/nativeLifecycleReceiptEvidence.go
process/drwa/registrationAckShardApplication.go
process/drwa/registrationEffectsOwner.go
process/drwa/scopedReadmissionHistory.go
process/drwa/setupAdminMutationFence.go
process/drwa/sourceReceipt.go
process/drwa/supplyEvidence.go
process/drwa/terminalAttestationCanonicalRead.go
`), names(executing))
}

package core

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// SP2-19 E05 (Lane S): the polarity of the retained configuration predicates
// at the boundary their clause names. Part A §2.3 E05 L603-615 ("At or before
// DRWAEnforcementEnableEpoch"; GlobalMintBurnFlag "is false"); Plan W01 L474
// ("bind actual predicates/polarity ... reject GlobalMintBurnFlag=true at
// enforcement and incompatible epoch/round combinations before configuration
// admission"). The existing matrix (TestQualDRWALoadedConfigurationPrerequisite
// Denials) denies each field one epoch AFTER enforcement and admits the shipped
// value well before it; neither pins "at": an admission that checked one epoch
// early would pass both. Here each field set to the enforcement epoch itself is
// admitted, and one epoch later is denied BY ITS OWN predicate (the error names
// it), so no other refusal can stand in for it.
var qualSP219SBoundaryFields = []struct {
	field string
	// what the refusal one epoch after enforcement names
	names string
}{
	{"ESDTEnableEpoch", string(common.ESDTFlag)},
	{"MetaESDTSetEnableEpoch", string(common.MetaESDTSetFlag)},
	{"GlobalMintBurnDisableEpoch", string(common.GlobalMintBurnFlag) + "=false"},
	{"NFTStopCreateEnableEpoch", string(common.NFTStopCreateFlag)},
	{"SetGuardianEnableEpoch", string(common.SetGuardianFlag)},
	{"EGLDInMultiTransferEnableEpoch", string(common.EGLDInESDTMultiTransferFlag)},
	{"ManagedCryptoAPIsEnableEpoch", string(common.ManagedCryptoAPIsFlag)},
	{"ESDTMultiTransferEnableEpoch", string(common.ESDTNFTImprovementV1Flag)},
	{"SCProcessorV2EnableEpoch", string(common.SCProcessorV2Flag)},
	{"RelayedTransactionsV3EnableEpoch", string(common.RelayedTransactionsV3Flag)},
	{"RelayedTransactionsV3FixESDTTransferEnableEpoch", string(common.RelayedTransactionsV3FixESDTTransferFlag)},
	{"FixRelayedBaseCostEnableEpoch", string(common.FixRelayedBaseCostFlag)},
	{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", string(common.FixRelayedMoveBalanceToNonPayableSCFlag)},
}

func TestQualSP219SE05PrerequisitesHoldAtTheEnforcementEpochItself(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	for _, c := range qualSP219SBoundaryFields {
		for _, value := range []uint32{3, 4} {
			t.Run(fmt.Sprintf("%s=%d", c.field, value), func(t *testing.T) {
				paths, overlay := qualDRWALoadedFiles(t)
				qualDRWAReplaceLoaded(t, paths.Epoch, "\n    "+c.field+" = 1", fmt.Sprintf("\n    %s = %d", c.field, value))
				candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
				if value == 3 {
					require.NoError(t, err, "at the enforcement epoch the relation holds")
					require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
					epochs, _ := candidate.ActivationInventory()
					require.Equal(t, uint32(3), epochs[c.field], "the loaded value is the one checked")
					return
				}
				require.ErrorContains(t, err, c.names, "denied by its own predicate")
				require.Nil(t, candidate)
			})
		}
	}
	// DynamicESDTEnableEpoch is also bound by owner entry 51 (<= ESDTEnableEpoch):
	// at the enforcement epoch together with ESDTEnableEpoch it is admitted;
	// after it, the entry-51 relation refuses first and names the field.
	for _, value := range []uint32{3, 4} {
		t.Run(fmt.Sprintf("DynamicESDTEnableEpoch=ESDTEnableEpoch=%d", value), func(t *testing.T) {
			paths, overlay := qualDRWALoadedFiles(t)
			qualDRWAReplaceLoaded(t, paths.Epoch, "\n    DynamicESDTEnableEpoch = 1", fmt.Sprintf("\n    DynamicESDTEnableEpoch = %d", value))
			qualDRWAReplaceLoaded(t, paths.Epoch, "\n    ESDTEnableEpoch = 1", fmt.Sprintf("\n    ESDTEnableEpoch = %d", value))
			candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
			if value == 3 {
				require.NoError(t, err)
				require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
				return
			}
			require.ErrorContains(t, err, string(common.DynamicESDTFlag))
		})
	}
}

// Supernova (E05 L603, L613; Plan L474 "incompatible epoch/round combinations"):
// with enforcement at the Supernova epoch itself the configuration is admitted
// and a block is enforced only from the Supernova round; with enforcement one
// epoch before Supernova it is refused by the Supernova predicate itself.
func TestQualSP219SE05SupernovaAtAndBeforeEnforcement(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	paths, overlay := qualDRWALoadedFiles(t)
	require.NoError(t, os.WriteFile(overlay, []byte("DRWAEnforcementEnableEpoch = 2\n"), 0600))
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
	require.NoError(t, err, "enforcement at the Supernova epoch")
	require.NoError(t, candidate.CheckEnforcedBlock(2, 440))
	epochs, rounds := candidate.ActivationInventory()
	require.EqualError(t, candidate.CheckEnforcedBlock(2, 439), "DRWA is inactive for epoch 2 round 439", "the epoch-on/round-off window enforces nothing")
	afterEpochs, afterRounds := candidate.ActivationInventory()
	require.Equal(t, epochs, afterEpochs)
	require.Equal(t, rounds, afterRounds)

	before, beforeOverlay := qualDRWALoadedFiles(t)
	require.NoError(t, os.WriteFile(beforeOverlay, []byte("DRWAEnforcementEnableEpoch = 1\n"), 0600))
	refused, err := LoadDRWAConfigurationCandidate(before, beforeOverlay, support)
	require.ErrorContains(t, err, string(common.SupernovaFlag), "refused by the Supernova predicate itself")
	require.Nil(t, refused)
}

// The rows E05 asks to record and bind rather than require (L611
// ESDTMetadataContinuousCleanupEnableEpoch "record and test its actual
// activation"; L616 effective node configuration; L621 inventory completeness
// over transitive consumers - a READING for rows 18-21, which no approved
// clause names): the candidate's inventory carries each one's LOADED value -
// the shipped value as control, and a moved value as loaded - and moving it
// remains admissible when the changed native schedule is compatible.
func TestQualSP219SE05RecordedRowsCarryTheirLoadedValues(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	for field, shipped := range map[string]uint32{
		"ESDTMetadataContinuousCleanupEnableEpoch":         1,
		"FixDataTrieLeafValidationEnableEpoch":             1,
		"FixCorrectSmallIntAndGasLimitsEnableEpoch":        2,
		"OutputRollbackOnDestContextEnableEpoch":           2,
		"KeepReturnDataOnAsyncTransferCallbackEnableEpoch": 2,
	} {
		t.Run(field, func(t *testing.T) {
			paths, overlay := qualDRWALoadedFiles(t)
			control, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
			require.NoError(t, err)
			epochs, _ := control.ActivationInventory()
			require.Equal(t, shipped, epochs[field], "control: the shipped value")

			moved, movedOverlay := qualDRWALoadedFiles(t)
			qualDRWAReplaceLoaded(t, moved.Epoch, fmt.Sprintf("\n    %s = %d", field, shipped), fmt.Sprintf("\n    %s = 7", field))
			if field == "ESDTMetadataContinuousCleanupEnableEpoch" {
				// Keep the recorded native schedule coherent while moving this value.
				qualDRWAReplaceLoaded(t, moved.Epoch, "\n    OptimizeNFTStoreEnableEpoch = 1", "\n    OptimizeNFTStoreEnableEpoch = 7")
			}
			candidate, err := LoadDRWAConfigurationCandidate(moved, movedOverlay, support)
			require.NoError(t, err, "compatible native schedule remains admitted")
			require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
			epochs, _ = candidate.ActivationInventory()
			require.Equal(t, uint32(7), epochs[field], "the loaded value is recorded")
		})
	}
}

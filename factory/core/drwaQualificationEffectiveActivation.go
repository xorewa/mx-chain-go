package core

import (
	"reflect"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
)

// QualificationEffectiveActivation projects the actual core handlers selected
// by the processing factory and the same retained candidate that its
// native consumers use. It does not select a coordinate for a block or change
// any admission or native decision. The observation is of configuration only.
func (c *DRWAConfigurationCandidate) QualificationEffectiveActivation(epochs common.EnableEpochsHandler, rounds common.EnableRoundsHandler) *d16qualification.EffectiveActivationEvidence {
	if c == nil || check.IfNil(epochs) || check.IfNil(rounds) {
		return nil
	}
	expectedEpochs, expectedRounds := c.ActivationInventory()
	if !reflect.DeepEqual(expectedEpochs, epochs.GetAllEnableEpochs()) || !reflect.DeepEqual(expectedRounds, rounds.GetAllEnableRounds()) {
		return nil
	}
	epoch := c.EnforcementEpoch()
	round := rounds.GetActivationRound(common.SupernovaRoundFlag)
	out := &d16qualification.EffectiveActivationEvidence{
		EnforcementEpoch: epoch, SupernovaEpoch: epochs.GetActivationEpoch(common.SupernovaFlag),
		SupernovaRound: round, RelayedV3Selected: c.support.RelayedV3,
		ProcessorV1Supported:       c.support.ProcessorV1,
		SCProcessorV2Epoch:         epochs.GetActivationEpoch(common.SCProcessorV2Flag),
		SCProcessorV2AtEnforcement: epochs.IsFlagEnabledInEpoch(common.SCProcessorV2Flag, epoch),
		JointPredicateAtCoordinate: epoch >= c.enforcement && common.IsAsyncExecutionEnabledForEpochAndRound(epochs, rounds, epoch, round),
		ConsumerAcceptsCoordinate:  c.CheckEnforcedBlock(epoch, round) == nil,
	}
	for _, selected := range []struct {
		flag  nativeCore.EnableEpochFlag
		field string
	}{
		{common.RelayedTransactionsV3Flag, "RelayedTransactionsV3EnableEpoch"},
		{common.RelayedTransactionsV3FixESDTTransferFlag, "RelayedTransactionsV3FixESDTTransferEnableEpoch"},
		{common.FixRelayedBaseCostFlag, "FixRelayedBaseCostEnableEpoch"},
		{common.FixRelayedMoveBalanceToNonPayableSCFlag, "FixRelayedMoveBalanceToNonPayableSCEnableEpoch"},
	} {
		flag := selected.flag
		if !epochs.IsFlagDefined(flag) {
			return nil
		}
		out.RelayFlags = append(out.RelayFlags, d16qualification.EffectiveEpochFlag{
			Name: string(flag), ConfigField: selected.field, ActivationEpoch: epochs.GetActivationEpoch(flag),
			EnabledAtEnforcement: epochs.IsFlagEnabledInEpoch(flag, epoch),
		})
	}
	return out
}

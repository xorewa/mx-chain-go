package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestY20OrdinaryNonACKConfiguredNodeMatchesUpstream(t *testing.T) {
	upstream := y20OrdinaryNonACKCall(t, createDefaultEeiArgs())
	owner := &y05NameOnlyDriver{publicClassifier: &publicClassifier{}}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	node := y20OrdinaryNonACKCall(t, args)
	require.Equal(t, string(upstream), string(node), "return code, text, gas, refund, logs and state match upstream")
	require.Equal(t, 1, owner.classified)
	require.Zero(t, owner.driven)
}

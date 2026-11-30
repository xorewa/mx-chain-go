package node_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/factory"
	factorymock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/stretchr/testify/require"
)

type ordinaryConsensusHolder struct {
	factory.ConsensusComponentsHandler
	err error
}

func (h *ordinaryConsensusHolder) CheckSubcomponents() error { return h.err }
func (h *ordinaryConsensusHolder) IsInterfaceNil() bool      { return h == nil }

func TestQualSP218OrdinaryNodeConsensusComponentHolder(t *testing.T) {
	holder := &ordinaryConsensusHolder{}
	n, err := node.NewNode(node.WithConsensusComponents(holder))
	require.NoError(t, err)
	require.Same(t, holder, n.GetConsensusComponents())

	_, err = node.NewNode(node.WithConsensusComponents(nil))
	require.EqualError(t, err, "error applying option: "+node.ErrNilStatusComponents.Error())

	expected := errors.New("ordinary component not initialized")
	_, err = node.NewNode(node.WithConsensusComponents(&ordinaryConsensusHolder{err: expected}))
	require.EqualError(t, err, "error applying option: "+expected.Error())
}

func TestQualSP218OrdinaryHeartbeatReadbackBeforeMonitor(t *testing.T) {
	n, err := node.NewNode()
	require.NoError(t, err)
	require.NotNil(t, n.GetHeartbeats())
	require.Empty(t, n.GetHeartbeats())

	n, err = node.NewNode(node.WithHeartbeatV2Components(&factorymock.HeartbeatV2ComponentsStub{}))
	require.NoError(t, err)
	require.NotNil(t, n.GetHeartbeats())
	require.Empty(t, n.GetHeartbeats())
}

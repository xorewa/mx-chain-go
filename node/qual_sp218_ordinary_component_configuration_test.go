package node_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/factory"
	factorymock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/node"
	nodemock "github.com/multiversx/mx-chain-go/node/mock/factory"
	commonfactory "github.com/multiversx/mx-chain-go/testscommon/factory"
	mainfactory "github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/stretchr/testify/require"
)

// This tests ordinary node component assembly without starting any component.
func TestQualSP218OrdinaryComponentConfiguration(t *testing.T) {
	core := &nodemock.CoreComponentsMock{}
	bootstrap := &mainfactory.BootstrapComponentsStub{}
	statusCore := &commonfactory.StatusCoreComponentsStub{}
	crypto := &nodemock.CryptoComponentsMock{}
	data := &nodemock.DataComponentsMock{}
	network := &nodemock.NetworkComponentsMock{}
	process := &factorymock.ProcessComponentsMock{}
	state := &commonfactory.StateComponentsMock{}
	status := &ordinaryStatusComponent{}
	heartbeat := &factorymock.HeartbeatV2ComponentsStub{}
	n, err := node.NewNode(node.WithCoreComponents(core), node.WithBootstrapComponents(bootstrap), node.WithStatusCoreComponents(statusCore), node.WithCryptoComponents(crypto), node.WithDataComponents(data), node.WithNetworkComponents(network), node.WithProcessComponents(process), node.WithStateComponents(state), node.WithStatusComponents(status), node.WithHeartbeatV2Components(heartbeat), node.WithImportMode(true))
	require.NoError(t, err)
	require.Same(t, core, n.GetCoreComponents())
	require.Same(t, bootstrap, n.GetBootstrapComponents())
	require.Same(t, statusCore, n.GetStatusCoreComponents())
	require.Same(t, crypto, n.GetCryptoComponents())
	require.Same(t, data, n.GetDataComponents())
	require.Same(t, network, n.GetNetworkComponents())
	require.Same(t, process, n.GetProcessComponents())
	require.Same(t, state, n.GetStateComponents())
	require.Same(t, status, n.GetStatusComponents())
	require.Same(t, heartbeat, n.GetHeartbeatV2Components())
	require.True(t, n.IsInImportMode())
	require.NoError(t, n.ApplyOptions(node.WithImportMode(false)))
	require.False(t, n.IsInImportMode())
	require.False(t, n.IsInterfaceNil())
}

// Only these two methods participate in the detached constructor; no live component is started.
type ordinaryStatusComponent struct {
	factory.StatusComponentsHandler
}

func (s *ordinaryStatusComponent) CheckSubcomponents() error { return nil }
func (s *ordinaryStatusComponent) IsInterfaceNil() bool      { return s == nil }

// A component may report an ordinary local initialization error. This is a
// detached constructor contract, not a transaction or execution admission.
var errOrdinaryComponent = errors.New("ordinary component unavailable")

type failingOrdinaryCore struct{ factory.CoreComponentsHandler }

func (f *failingOrdinaryCore) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryCore) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryBootstrap struct {
	factory.BootstrapComponentsHandler
}

func (f *failingOrdinaryBootstrap) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryBootstrap) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryStatusCore struct {
	factory.StatusCoreComponentsHandler
}

func (f *failingOrdinaryStatusCore) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryStatusCore) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryCrypto struct {
	factory.CryptoComponentsHandler
}

func (f *failingOrdinaryCrypto) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryCrypto) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryData struct{ factory.DataComponentsHandler }

func (f *failingOrdinaryData) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryData) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryNetwork struct {
	factory.NetworkComponentsHandler
}

func (f *failingOrdinaryNetwork) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryNetwork) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryProcess struct {
	factory.ProcessComponentsHandler
}

func (f *failingOrdinaryProcess) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryProcess) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryState struct{ factory.StateComponentsHandler }

func (f *failingOrdinaryState) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryState) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryStatus struct {
	factory.StatusComponentsHandler
}

func (f *failingOrdinaryStatus) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryStatus) IsInterfaceNil() bool      { return f == nil }

type failingOrdinaryHeartbeatV2 struct {
	factory.HeartbeatV2ComponentsHandler
}

func (f *failingOrdinaryHeartbeatV2) CheckSubcomponents() error { return errOrdinaryComponent }
func (f *failingOrdinaryHeartbeatV2) IsInterfaceNil() bool      { return f == nil }

func TestQualSP218OrdinaryComponentConfigurationError(t *testing.T) {
	tests := []struct {
		name   string
		option node.Option
	}{
		{"Core", node.WithCoreComponents(&failingOrdinaryCore{})},
		{"Bootstrap", node.WithBootstrapComponents(&failingOrdinaryBootstrap{})},
		{"StatusCore", node.WithStatusCoreComponents(&failingOrdinaryStatusCore{})},
		{"Crypto", node.WithCryptoComponents(&failingOrdinaryCrypto{})},
		{"Data", node.WithDataComponents(&failingOrdinaryData{})},
		{"Network", node.WithNetworkComponents(&failingOrdinaryNetwork{})},
		{"Process", node.WithProcessComponents(&failingOrdinaryProcess{})},
		{"State", node.WithStateComponents(&failingOrdinaryState{})},
		{"Status", node.WithStatusComponents(&failingOrdinaryStatus{})},
		{"HeartbeatV2", node.WithHeartbeatV2Components(&failingOrdinaryHeartbeatV2{})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, err := node.NewNode(tc.option)
			require.ErrorContains(t, err, errOrdinaryComponent.Error())
			require.Nil(t, n)
		})
	}
}

func TestQualSP218OrdinaryComponentConfigurationMissing(t *testing.T) {
	tests := []struct {
		name   string
		option node.Option
	}{
		{"core", node.WithCoreComponents(nil)},
		{"bootstrap", node.WithBootstrapComponents(nil)},
		{"statusCore", node.WithStatusCoreComponents(nil)},
		{"crypto", node.WithCryptoComponents(nil)},
		{"data", node.WithDataComponents(nil)},
		{"network", node.WithNetworkComponents(nil)},
		{"process", node.WithProcessComponents(nil)},
		{"state", node.WithStateComponents(nil)},
		{"status", node.WithStatusComponents(nil)},
		{"heartbeat", node.WithHeartbeatV2Components(nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, err := node.NewNode(tc.option)
			require.Error(t, err)
			require.Nil(t, n)
		})
	}
}

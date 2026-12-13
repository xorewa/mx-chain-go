package network

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/secp256k1"
	"github.com/multiversx/mx-chain-crypto-go/signing/secp256k1/singlesig"
	"github.com/multiversx/mx-chain-go/p2p"
	p2pConfig "github.com/multiversx/mx-chain-go/p2p/config"
	p2pFactory "github.com/multiversx/mx-chain-go/p2p/factory"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

type x20DeliveryDebugger struct {
	closed            atomic.Bool
	touchedAfterClose atomic.Bool
}

func (d *x20DeliveryDebugger) AddIncomingMessage(string, uint64, bool) {
	if d.closed.Load() {
		d.touchedAfterClose.Store(true)
	}
}
func (d *x20DeliveryDebugger) AddOutgoingMessage(string, uint64, bool) {}
func (d *x20DeliveryDebugger) Close() error                            { d.closed.Store(true); return nil }
func (d *x20DeliveryDebugger) IsInterfaceNil() bool                    { return d == nil }

func TestDRWAOriginalGenerationDebuggerOwnershipOnTransportError(t *testing.T) {
	debugger := &x20DeliveryDebugger{}
	failure := errors.New("transport refused debugger replacement")
	messenger := &p2pmocks.MessengerStub{
		SetDebuggerCalled: func(next p2p.Debugger) error {
			require.Same(t, debugger, next)
			return failure
		},
	}
	holder := networkComponentsHolder{netMessenger: messenger}
	require.ErrorIs(t, holder.setStartupDebugger(debugger), failure)
	require.Nil(t, holder.startupDebugger)
	require.False(t, debugger.closed.Load())

	messenger.SetDebuggerCalled = nil
	require.NoError(t, holder.setStartupDebugger(debugger))
	messenger.SetDebuggerCalled = func(next p2p.Debugger) error {
		require.NotNil(t, next)
		require.NotSame(t, debugger, next)
		return failure
	}
	require.ErrorIs(t, holder.detachStartupDebugger(), failure)
	require.Same(t, debugger, holder.startupDebugger)
	require.False(t, debugger.closed.Load())

	messenger.SetDebuggerCalled = nil
	require.NoError(t, holder.detachStartupDebugger())
	require.Nil(t, holder.startupDebugger)
	require.True(t, debugger.closed.Load())
}

func TestDRWAOriginalGenerationLateNativeDeliverySkipsClosedDebugger(t *testing.T) {
	for _, role := range []struct {
		name    string
		network p2p.NetworkType
	}{{"main", p2p.MainNetwork}, {"archive", p2p.FullArchiveNetwork}} {
		t.Run(role.name, func(t *testing.T) {
			deliveryStarted := make(chan struct{})
			releaseDelivery := make(chan struct{})
			release := sync.OnceFunc(func() { close(releaseDelivery) })
			defer release()
			ratingObserved := make(chan struct{}, 1)
			keys := signing.NewKeyGenerator(secp256k1.NewSecp256k1())
			key, _ := keys.GeneratePair()
			messenger, err := p2pFactory.NewNetworkMessenger(p2pFactory.ArgsNetworkMessenger{
				Marshaller: &marshal.GogoProtoMarshalizer{},
				P2pConfig: p2pConfig.P2PConfig{
					Node: p2pConfig.NodeConfig{
						Port:            "0",
						Transports:      p2pConfig.P2PTransportConfig{TCP: p2pConfig.P2PTCPTransport{ListenAddress: p2p.LocalHostListenAddrWithIp4AndTcp}},
						ResourceLimiter: p2pConfig.P2PResourceLimiterConfig{Type: p2p.DefaultWithScaleResourceLimiter},
					},
					Sharding: p2pConfig.ShardingConfig{Type: p2p.NilListSharder},
				},
				SyncTimer:             &p2pFactory.LocalSyncTimer{},
				PreferredPeersHolder:  &p2pmocks.PeersHolderStub{},
				PeersRatingHandler:    &p2pmocks.PeersRatingHandlerStub{IncreaseRatingCalled: func(core.PeerID) { ratingObserved <- struct{}{} }},
				ConnectionWatcherType: p2p.ConnectionWatcherTypePrint,
				P2pPrivateKey:         key,
				P2pKeyGenerator:       keys,
				P2pSingleSigner:       &singlesig.Secp256k1Signer{},
				NetworkType:           role.network,
				Logger:                logger.GetOrCreate("drwa/test"),
			})
			require.NoError(t, err)
			closed := false
			t.Cleanup(func() {
				if !closed {
					require.NoError(t, messenger.Close())
				}
			})

			holder := networkComponentsHolder{netMessenger: messenger}
			probe := &x20DeliveryDebugger{}
			// Exercise the production holder against a real retained delivery.
			// With the reviewed parent the native messenger owns the probe.
			if startup, ok := any(&holder).(interface{ setStartupDebugger(p2p.Debugger) error }); ok {
				require.NoError(t, startup.setStartupDebugger(probe))
			} else {
				require.NoError(t, messenger.SetDebugger(probe))
			}
			owner := &networkComponents{closeFunc: func() {}}
			if role.network == p2p.MainNetwork {
				owner.mainNetworkHolder = holder
			} else {
				owner.fullArchiveNetworkHolder = holder
			}
			const topic = "original-delivery"
			require.NoError(t, messenger.CreateTopic(topic, false))
			require.NoError(t, messenger.RegisterMessageProcessor(topic, "test", &p2pmocks.MessageProcessorStub{
				ProcessReceivedMessageCalled: func(p2p.MessageP2P, core.PeerID, p2p.MessageHandler) ([]byte, error) {
					close(deliveryStarted)
					<-releaseDelivery
					return []byte("accepted"), nil
				},
			}))
			require.NoError(t, messenger.SendToConnectedPeer(topic, []byte("direct to this messenger"), messenger.ID()))
			select {
			case <-deliveryStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("native direct delivery did not copy and invoke its processor")
			}

			require.NoError(t, owner.Close())
			closed = true
			require.True(t, probe.closed.Load())
			release()
			select {
			case <-ratingObserved:
			case <-time.After(5 * time.Second):
				t.Fatal("native direct delivery did not reach its postprocessor tail")
			}
			require.False(t, probe.touchedAfterClose.Load())
		})
	}
}

package network_test

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	libp2p "github.com/multiversx/mx-chain-communication-go/p2p"
	libp2pCrypto "github.com/multiversx/mx-chain-communication-go/p2p/libp2p/crypto"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/network"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

type x64R50AbsentOriginalKey struct {
	mainFactory.CryptoComponentsHolder
}

func TestQualX64R50OriginalSeederRejectsOwnPeerBeforeOpeningTransport(t *testing.T) {
	args := componentsMock.GetNetworkFactoryArgs()
	args.DRWAOriginalStartup = true
	privateKey, err := libp2pCrypto.ConvertPrivateKeyToLibp2pPrivateKey(args.CryptoComponents.P2pPrivateKey())
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(privateKey)
	require.NoError(t, err)
	args.MainP2pConfig.KadDhtPeerDiscovery.InitialPeerList = []string{"/ip4/127.0.0.1/tcp/10000/p2p/" + id.String()}
	factory, err := network.NewNetworkComponentsFactory(args)
	require.NoError(t, err)
	owner, err := factory.Create()
	require.Nil(t, owner)
	require.ErrorIs(t, err, libp2p.ErrInvalidConfig)
	require.ErrorContains(t, err, id.String())
}

func (*x64R50AbsentOriginalKey) P2pPrivateKey() crypto.PrivateKey { return nil }

func TestQualX64R50OriginalSeederRejectsMissingIdentityBeforeOpeningTransport(t *testing.T) {
	args := componentsMock.GetNetworkFactoryArgs()
	args.DRWAOriginalStartup = true
	args.MainP2pConfig.KadDhtPeerDiscovery.InitialPeerList = []string{"/ip4/127.0.0.1/tcp/10000/p2p/other"}
	args.CryptoComponents = &x64R50AbsentOriginalKey{CryptoComponentsHolder: args.CryptoComponents}
	factory, err := network.NewNetworkComponentsFactory(args)
	require.NoError(t, err)
	owner, err := factory.Create()
	require.Nil(t, owner)
	require.ErrorIs(t, err, libp2pCrypto.ErrNilPrivateKey)
}

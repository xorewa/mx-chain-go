package network_test

import (
	"net"
	"strconv"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	libp2pCrypto "github.com/multiversx/mx-chain-communication-go/p2p/libp2p/crypto"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/network"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationNetworkFactoryCreatesBothTransports(t *testing.T) {
	for _, mode := range []struct {
		name     string
		original bool
	}{{"original", true}, {"ordinary", false}} {
		t.Run(mode.name, func(t *testing.T) {
			args := componentsMock.GetNetworkFactoryArgs()
			args.DRWAOriginalStartup = mode.original
			args.NodeOperationMode = common.FullArchiveMode
			args.FullArchiveP2pConfig = args.MainP2pConfig
			factory, err := network.NewNetworkComponentsFactory(args)
			require.NoError(t, err)
			managed, err := network.NewManagedNetworkComponents(factory)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, managed.Close()) })

			require.NoError(t, managed.Create())
			require.NoError(t, managed.CheckSubcomponents())
			main, archive := managed.NetworkMessenger(), managed.FullArchiveNetworkMessenger()
			require.NotEmpty(t, main.Addresses())
			require.NotEmpty(t, archive.Addresses())
			require.NotEqual(t, main.Addresses(), archive.Addresses())
			require.NoError(t, managed.Close())
			require.Nil(t, managed.NetworkMessenger())
			require.Nil(t, managed.FullArchiveNetworkMessenger())
		})
	}
}

func TestDRWAOriginalGenerationNetworkFactoryClosesPartialListeners(t *testing.T) {
	for _, failure := range []struct {
		name, errorText string
	}{
		{"archive constructor", "for the full archive network holder"},
		{"archive self-seeder", "is in the initial peer list"},
		{"antiflood configuration", "cache type"},
	} {
		t.Run(failure.name, func(t *testing.T) {
			args := componentsMock.GetNetworkFactoryArgs()
			args.DRWAOriginalStartup = true
			args.NodeOperationMode = common.FullArchiveMode
			args.FullArchiveP2pConfig = args.MainP2pConfig
			reserve := func() *net.TCPListener {
				listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				require.NoError(t, err)
				return listener
			}
			main, archive := reserve(), reserve()
			mainAddress, archiveAddress := main.Addr().(*net.TCPAddr), archive.Addr().(*net.TCPAddr)
			args.MainP2pConfig.Node.Port = strconv.Itoa(mainAddress.Port)
			args.FullArchiveP2pConfig.Node.Port = strconv.Itoa(archiveAddress.Port)
			require.NoError(t, main.Close())
			require.NoError(t, archive.Close())

			switch failure.name {
			case "archive constructor":
				args.FullArchiveP2pConfig.Node.Port = "invalid"
			case "archive self-seeder":
				key, err := libp2pCrypto.ConvertPrivateKeyToLibp2pPrivateKey(args.CryptoComponents.P2pPrivateKey())
				require.NoError(t, err)
				id, err := peer.IDFromPrivateKey(key)
				require.NoError(t, err)
				args.FullArchiveP2pConfig.KadDhtPeerDiscovery.InitialPeerList = []string{"/p2p/" + id.String()}
			case "antiflood configuration":
				args.MainConfig.PeerHonesty.Type = "invalid"
			}
			factory, err := network.NewNetworkComponentsFactory(args)
			require.NoError(t, err)
			owner, err := factory.Create()
			if owner != nil {
				require.NoError(t, owner.Close())
			}
			require.ErrorContains(t, err, failure.errorText)
			for _, address := range []*net.TCPAddr{mainAddress, archiveAddress} {
				listener, err := net.ListenTCP("tcp4", address)
				if assert.NoError(t, err, "partially constructed listener must close") {
					assert.NoError(t, listener.Close())
				}
			}
		})
	}
}

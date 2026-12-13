package network_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	libp2pCrypto "github.com/multiversx/mx-chain-communication-go/p2p/libp2p/crypto"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/network"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type x50CoreHolder struct {
	process.CoreComponentsHolder
	h common.AntifloodConfigsHandler
}

type x50ArchiveRefusingCryptoHolder struct {
	mainFactory.CryptoComponentsHolder
	validKey             crypto.PrivateKey
	calls                int
	beforeArchiveRefusal func()
}

func (holder *x50ArchiveRefusingCryptoHolder) P2pPrivateKey() crypto.PrivateKey {
	holder.calls++
	if holder.calls == 1 {
		return holder.validKey
	}
	holder.beforeArchiveRefusal()
	return nil
}

func TestX50OriginalNetworkClosesMainTransportWhenArchivePrivateKeyIsInvalid(t *testing.T) {
	args := componentsMock.GetNetworkFactoryArgs()
	args.DRWAOriginalStartup = true
	args.NodeOperationMode = common.FullArchiveMode
	args.FullArchiveP2pConfig = args.MainP2pConfig

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	address := listener.Addr().(*net.TCPAddr)
	args.MainP2pConfig.Node.Port = strconv.Itoa(address.Port)
	require.NoError(t, listener.Close())
	cryptoHolder := &x50ArchiveRefusingCryptoHolder{
		CryptoComponentsHolder: args.CryptoComponents,
		validKey:               args.CryptoComponents.P2pPrivateKey(),
		beforeArchiveRefusal: func() {
			connection, dialErr := net.DialTimeout("tcp4", address.String(), 2*time.Second)
			require.NoError(t, dialErr, "main transport must be listening before archive-key refusal")
			require.NoError(t, connection.Close())
		},
	}
	args.CryptoComponents = cryptoHolder

	factory, err := network.NewNetworkComponentsFactory(args)
	require.NoError(t, err)
	owner, err := factory.Create()
	require.Nil(t, owner)
	require.ErrorIs(t, err, libp2pCrypto.ErrNilPrivateKey)
	require.Equal(t, 2, cryptoHolder.calls, "main holder must consume the valid key before archive refusal")

	rebound, listenErr := net.ListenTCP("tcp4", address)
	if assert.NoError(t, listenErr, "main listener must close after archive key refusal") {
		assert.NoError(t, rebound.Close())
	}
}

func TestX50OriginalNetworkClosesBothTransportsWhenOutputAntifloodConstructionFails(t *testing.T) {
	invalidConfig := testscommon.GetDefaultAntifloodConfig().ConfigsByRound[0]
	invalidConfig.Cache = config.CacheConfig{Type: "invalid"}
	enabledReads := 0
	handler := &testscommon.AntifloodConfigsHandlerStub{
		IsEnabledCalled: func() bool {
			enabledReads++
			return enabledReads > 1
		},
		GetCurrentConfigCalled: func() config.AntifloodConfigByRound { return invalidConfig },
	}

	args := componentsMock.GetNetworkFactoryArgs()
	args.CoreComponents = x50CoreHolder{CoreComponentsHolder: args.CoreComponents, h: handler}
	args.DRWAOriginalStartup = true
	args.NodeOperationMode = common.FullArchiveMode
	args.FullArchiveP2pConfig = args.MainP2pConfig
	reserve := func() *net.TCPListener {
		listener, listenErr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		return listener
	}
	main, archive := reserve(), reserve()
	mainAddress, archiveAddress := main.Addr().(*net.TCPAddr), archive.Addr().(*net.TCPAddr)
	args.MainP2pConfig.Node.Port = strconv.Itoa(mainAddress.Port)
	args.FullArchiveP2pConfig.Node.Port = strconv.Itoa(archiveAddress.Port)
	require.NoError(t, main.Close())
	require.NoError(t, archive.Close())

	factory, err := network.NewNetworkComponentsFactory(args)
	require.NoError(t, err)
	owner, err := factory.Create()
	require.Nil(t, owner)
	require.ErrorContains(t, err, "cache type")
	require.Equal(t, 2, enabledReads, "disabled input antiflood must succeed before enabled output is refused")
	for _, address := range []*net.TCPAddr{mainAddress, archiveAddress} {
		listener, listenErr := net.ListenTCP("tcp4", address)
		if assert.NoError(t, listenErr, "partially constructed listener must close") {
			assert.NoError(t, listener.Close())
		}
	}
}

func (holder x50CoreHolder) AntifloodConfigsHandler() common.AntifloodConfigsHandler {
	return holder.h
}

func TestX50OriginalNetworkClosesBothTransportsWhenInputAntifloodConstructionFails(t *testing.T) {
	badConfig := testscommon.GetDefaultAntifloodConfig().ConfigsByRound[0]
	badConfig.Cache = config.CacheConfig{Type: "invalid"}
	handler := &testscommon.AntifloodConfigsHandlerStub{
		IsEnabledCalled:        func() bool { return true },
		GetCurrentConfigCalled: func() config.AntifloodConfigByRound { return badConfig },
	}

	args := componentsMock.GetNetworkFactoryArgs()
	args.CoreComponents = x50CoreHolder{CoreComponentsHolder: args.CoreComponents, h: handler}
	args.DRWAOriginalStartup = true
	args.NodeOperationMode = common.FullArchiveMode
	args.FullArchiveP2pConfig = args.MainP2pConfig
	reserve := func() *net.TCPListener {
		listener, listenErr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		return listener
	}
	main, archive := reserve(), reserve()
	mainAddress, archiveAddress := main.Addr().(*net.TCPAddr), archive.Addr().(*net.TCPAddr)
	args.MainP2pConfig.Node.Port = strconv.Itoa(mainAddress.Port)
	args.FullArchiveP2pConfig.Node.Port = strconv.Itoa(archiveAddress.Port)
	require.NoError(t, main.Close())
	require.NoError(t, archive.Close())

	factory, err := network.NewNetworkComponentsFactory(args)
	require.NoError(t, err)
	owner, err := factory.Create()
	require.Nil(t, owner)
	require.ErrorContains(t, err, "cache type")
	for _, address := range []*net.TCPAddr{mainAddress, archiveAddress} {
		listener, listenErr := net.ListenTCP("tcp4", address)
		if assert.NoError(t, listenErr, "partially constructed listener must close") {
			assert.NoError(t, listener.Close())
		}
	}
}

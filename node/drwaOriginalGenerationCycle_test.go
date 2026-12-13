package node

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type x20RetireFunc func() error

func (closeOwner x20RetireFunc) Close() error { return closeOwner() }

func TestDRWAOriginalGenerationCycleClosesBothListenersBeforeSharedOwners(t *testing.T) {
	type listenerOwner struct {
		listener net.Listener
		done     chan error
	}
	var network []listenerOwner
	for range 2 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				err = conn.Close()
			}
			done <- err
		}()
		network = append(network, listenerOwner{listener, done})
	}

	cause, secondary := errors.New("original capture failed"), errors.New("status close failed")
	var order []string
	err := closeDRWAOriginalGenerationCycle(cause, x20RetireFunc(func() error {
		for _, owner := range network {
			require.NoError(t, owner.listener.Close())
		}
		order = append(order, "network")
		return nil
	}), x20RetireFunc(func() error {
		for _, owner := range network {
			select {
			case acceptErr := <-owner.done:
				require.ErrorIs(t, acceptErr, net.ErrClosed)
			case <-time.After(5 * time.Second):
				t.Fatal("listener did not stop accepting")
			}
		}
		order = append(order, "status")
		return secondary
	}), x20RetireFunc(func() error {
		order = append(order, "data")
		return nil
	}))
	require.Equal(t, []string{"network", "status", "data"}, order)
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, secondary)
}

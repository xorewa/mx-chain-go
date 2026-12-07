//go:build linux

package drwa

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualR24SP281CPrivateDigestOrdinaryFile(t *testing.T) {
	dir := t.TempDir()
	raw := []byte("ordinary immutable fixture")
	path := filepath.Join(dir, "content")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	digest := sha256.Sum256(raw)
	wire := hex.EncodeToString(digest[:])
	require.True(t, registrationPrivateDigest(path, wire))
	require.False(t, registrationPrivateDigest("content", wire))
	require.False(t, registrationPrivateDigest(dir, wire))
	alias := filepath.Join(dir, "alias")
	require.NoError(t, os.Symlink(path, alias))
	require.False(t, registrationPrivateDigest(alias, wire))
	require.NoError(t, os.WriteFile(path, []byte("ordinary changed content"), 0600))
	require.False(t, registrationPrivateDigest(path, wire))
}

func TestQualR24SP281CPrivateListenerWithoutRelease(t *testing.T) {
	// Never create, replace or impersonate an admitted release. Exercise
	// the ordinary host where no deployment is installed.
	if _, err := os.Stat(registrationSourceRelease); !os.IsNotExist(err) {
		t.Skip("requires a host without an installed release")
	}
	actual, enabled, err := registrationPrivateContextRead()
	require.NoError(t, err)
	require.False(t, enabled)
	require.Equal(t, registrationPrivateContext{}, actual)
	var absent *RegistrationAckWitnessService
	listener, err := absent.StartPrivateRegistrationAckListener()
	require.NoError(t, err)
	require.Nil(t, listener)
	listener, err = (&RegistrationAckWitnessService{}).StartPrivateRegistrationAckListener()
	require.NoError(t, err)
	require.Nil(t, listener)
	require.NoError(t, (*RegistrationAckPrivateListener)(nil).Close())
	// Use an independent temporary ordinary socket, never the admitted
	// endpoint. No grant, request or evidence is constructed.
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(t.TempDir(), "ordinary.sock")}
	sock, err := net.ListenUnix("unix", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sock.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := net.DialUnix("unix", nil, addr)
	require.NoError(t, err)
	defer client.Close()
	server, err := sock.AcceptUnix()
	require.NoError(t, err)
	defer server.Close()
	require.ErrorIs(t, registrationPrivatePeer(server, actual), ErrRegistrationAckUnavailable)
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&RegistrationAckWitnessService{}).servePrivateRegistration(ctx, server, actual)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ordinary connection was not closed")
	}
	require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
	n, err := client.Read(make([]byte, 1))
	require.Error(t, err)
	require.Zero(t, n)
}

func TestQualR24SP281CPrivateListenerCloseOrdinaryLifetime(t *testing.T) {
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(t.TempDir(), "ordinary.sock")}
	sock, err := net.ListenUnix("unix", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sock.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	owner := &RegistrationAckPrivateListener{
		listener: sock, cancel: cancel, closed: make(chan struct{}), producerClosed: make(chan struct{}),
	}
	client, err := net.DialUnix("unix", nil, addr)
	require.NoError(t, err)
	defer client.Close()
	owner.active, err = sock.AcceptUnix()
	require.NoError(t, err)
	defer owner.active.Close()
	go func() {
		defer close(owner.closed)
		_, _ = sock.AcceptUnix()
	}()
	go func() {
		defer close(owner.producerClosed)
		<-ctx.Done()
	}()
	require.NoError(t, owner.Close())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NoError(t, owner.Close())
	require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
	n, err := client.Read(make([]byte, 1))
	require.Error(t, err)
	require.Zero(t, n)
}

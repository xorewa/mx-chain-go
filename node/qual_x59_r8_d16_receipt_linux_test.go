//go:build drwa_d16_qualification && linux

package node

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type receiptConnStub struct {
	net.Conn
	deadlineErr error
	writeErr    error
	written     int
	got         []byte
}

func (c *receiptConnStub) SetWriteDeadline(time.Time) error { return c.deadlineErr }
func (c *receiptConnStub) Write(raw []byte) (int, error) {
	c.got = append([]byte(nil), raw...)
	return c.written, c.writeErr
}

func TestQualX59R8ReceiptWriteChecksDeadlineAndExactFrame(t *testing.T) {
	deadlineErr := errors.New("deadline unavailable")
	writeErr := errors.New("write unavailable")
	frame := []byte("receipt\n")
	for _, tc := range []struct {
		name string
		conn receiptConnStub
		want error
	}{
		{"deadline", receiptConnStub{deadlineErr: deadlineErr}, deadlineErr},
		{"short", receiptConnStub{written: 3}, io.ErrShortWrite},
		{"write", receiptConnStub{written: 3, writeErr: writeErr}, writeErr},
		{"complete", receiptConnStub{written: len(frame)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := writeReceipt(&tc.conn, frame)
			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			if tc.want == deadlineErr {
				require.Empty(t, tc.conn.got)
			} else {
				require.Equal(t, frame, tc.conn.got)
			}
		})
	}
}

func TestQualX59R8NativeReceiptCarriesKernelPeerAndExactLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	defer listener.Close()
	line := d16qualification.Prefix + `{"schema":"test","phase":"pre_genesis_original_store"}`
	want := nativeRoleReceipt{Schema: d16ReceiptSchema, Role: "observer1", GrantSHA256: strings.Repeat("0", 64),
		ProcessPID: os.Getpid(), Writer: "configured-file-logger", WriterDirectory: "/role/logs", ObservationLine: line}
	done := make(chan error, 1)
	go func() { done <- sendReceipt(path, want) }()
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	raw, err := bufio.NewReader(conn).ReadBytes('\n')
	require.NoError(t, err)
	var got nativeRoleReceipt
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Equal(t, want, got)
	unixConn, ok := conn.(*net.UnixConn)
	require.True(t, ok)
	rawConn, err := unixConn.SyscallConn()
	require.NoError(t, err)
	var peer *unix.Ucred
	require.NoError(t, rawConn.Control(func(fd uintptr) {
		peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}))
	require.NoError(t, err)
	require.Equal(t, int32(os.Getpid()), peer.Pid)
	require.NoError(t, <-done)
}

func TestQualX59R8MissingReceiptSocketRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sock")
	err := sendReceipt(path, nativeRoleReceipt{Schema: d16ReceiptSchema, Role: "observer1", GrantSHA256: strings.Repeat("0", 64),
		ProcessPID: os.Getpid(), Writer: "configured-file-logger", WriterDirectory: "/role/logs", ObservationLine: d16qualification.Prefix + "{}"})
	require.Error(t, err)
	require.ErrorContains(t, sendReceipt(path, nativeRoleReceipt{Role: "observer1", GrantSHA256: strings.Repeat("z", 64),
		Writer: "configured-file-logger", ObservationLine: d16qualification.Prefix + "{}"}), "D16 native receipt unavailable")
	sink := newD16ReceiptSink("observer1", strings.Repeat("z", 64), "/role")
	require.ErrorContains(t, sink(d16qualification.Prefix+"{}"), "D16 native receipt unavailable")
}

func TestQualX59R8MalformedNativeReceiptRefusesBeforeSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sock")
	valid := nativeRoleReceipt{Schema: d16ReceiptSchema, Role: "observer1", GrantSHA256: strings.Repeat("0", 64),
		ProcessPID: os.Getpid(), Writer: "configured-file-logger", WriterDirectory: "/role/logs",
		ObservationLine: d16qualification.Prefix + "{}"}
	for _, tc := range []struct {
		name   string
		change func(*nativeRoleReceipt)
	}{
		{"wrong role", func(r *nativeRoleReceipt) { r.Role = "validator/0" }},
		{"writer absent", func(r *nativeRoleReceipt) { r.Writer = "" }},
		{"observation absent", func(r *nativeRoleReceipt) { r.ObservationLine = "" }},
		{"observation oversized", func(r *nativeRoleReceipt) { r.ObservationLine = strings.Repeat("x", 1<<18+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := valid
			tc.change(&receipt)
			require.ErrorContains(t, sendReceipt(path, receipt), "D16 native receipt unavailable")
		})
	}
}

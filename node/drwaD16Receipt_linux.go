//go:build drwa_d16_qualification && linux

package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const d16ReceiptSchema = "drwa-d16-native-role-receipt-v1"
const receiptSocket = "/opt/original-generation-release/d16-receipt.sock"

type nativeRoleReceipt struct {
	Schema          string `json:"schema"`
	Role            string `json:"role"`
	GrantSHA256     string `json:"accepted_grant_sha256"`
	ProcessPID      int    `json:"process_pid"`
	Writer          string `json:"writer"`
	WriterDirectory string `json:"writer_directory"`
	ObservationLine string `json:"observation_line"`
}

// newD16ReceiptSink is installed only after this process has accepted its exact
// original grant. The host authenticates the sender with Unix SO_PEERCRED,
// matches the process to its published grant, and seals all twelve roles.
func newD16ReceiptSink(role, grantSHA256, workingDir string) func(string) error {
	writerDir := filepath.Join(workingDir, "logs")
	return func(line string) error {
		return sendReceipt(receiptSocket, nativeRoleReceipt{
			Schema: d16ReceiptSchema, Role: role, GrantSHA256: grantSHA256,
			ProcessPID: os.Getpid(), Writer: "configured-file-logger",
			WriterDirectory: writerDir, ObservationLine: line,
		})
	}
}

// validD16ReceiptRole mirrors the public D16 role grammar at the host I/O
// boundary. The accepted binding supplies this role; the operator rechecks it.
func validD16ReceiptRole(role string) bool {
	var digits string
	switch {
	case strings.HasPrefix(role, "validator"):
		digits = strings.TrimPrefix(role, "validator")
	case strings.HasPrefix(role, "observer"):
		digits = strings.TrimPrefix(role, "observer")
	default:
		return false
	}
	if len(digits) == 0 || len(digits) > 6 {
		return false
	}
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func sendReceipt(path string, receipt nativeRoleReceipt) error {
	grant, grantErr := hex.DecodeString(receipt.GrantSHA256)
	if !validD16ReceiptRole(receipt.Role) || grantErr != nil || len(grant) != 32 ||
		receipt.Writer != "configured-file-logger" ||
		len(receipt.ObservationLine) == 0 || len(receipt.ObservationLine) > 1<<18 {
		return errors.New("D16 native receipt unavailable")
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > 1<<19 {
		return errors.New("D16 native receipt unavailable")
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	return writeReceipt(conn, append(raw, '\n'))
}

func writeReceipt(conn net.Conn, raw []byte) error {
	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	n, err := conn.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

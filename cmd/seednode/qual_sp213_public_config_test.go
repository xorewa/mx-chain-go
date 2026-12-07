package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
)

// Exercise only the two actual static configuration readers used by seednode.
// These are ordinary temporary inputs, not an operator or network selection.
func TestQualSP213SeedPublicStaticConfig(t *testing.T) {
	for _, tc := range []struct {
		name              string
		logSeconds, logMB int
		peerCount         int
	}{
		{"ordinary-first", 120, 32, 16},
		{"ordinary-second", 240, 64, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			mainFile := filepath.Join(directory, "config.toml")
			p2pFile := filepath.Join(directory, "p2p.toml")
			mainBytes := []byte(fmt.Sprintf("[Marshalizer]\nType = \"gogo protobuf\"\n[Logs]\nLogFileLifeSpanInSec = %d\nLogFileLifeSpanInMB = %d\n", tc.logSeconds, tc.logMB))
			p2pBytes := []byte(fmt.Sprintf("[Node]\nMaximumExpectedPeerCount = %d\n", tc.peerCount))
			for name, content := range map[string][]byte{mainFile: mainBytes, p2pFile: p2pBytes} {
				if err := os.WriteFile(name, content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			main, err := loadMainConfig(mainFile)
			if err != nil {
				t.Fatal(err)
			}
			if main.Marshalizer.Type != "gogo protobuf" || main.Logs.LogFileLifeSpanInSec != tc.logSeconds || main.Logs.LogFileLifeSpanInMB != tc.logMB {
				t.Fatal("seed public main config ordinary values did not reach the native reader")
			}
			p2p, err := common.LoadP2PConfig(p2pFile)
			if err != nil {
				t.Fatal(err)
			}
			if p2p.Node.MaximumExpectedPeerCount != uint64(tc.peerCount) {
				t.Fatal("seed public P2P config ordinary value differs")
			}
			for name, content := range map[string][]byte{mainFile: mainBytes, p2pFile: p2pBytes} {
				after, err := os.ReadFile(name)
				if err != nil || !bytes.Equal(after, content) {
					t.Fatal("native input reader changed supplied file", err)
				}
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 2 || entries[0].Name() != "config.toml" || entries[1].Name() != "p2p.toml" {
				t.Fatal("static readers wrote additional outputs", err)
			}
		})
	}
}

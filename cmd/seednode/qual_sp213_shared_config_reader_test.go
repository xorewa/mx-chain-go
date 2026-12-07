package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-go/cmd/seednode/configreader"
)

func TestQualSP213SharedSeedMainReader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	raw := []byte("[Marshalizer]\nType = \"gogo protobuf\"\n[Logs]\nLogFileLifeSpanInSec = 120\nLogFileLifeSpanInMB = 32\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	native, err := loadMainConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := configreader.LoadMainConfig(path)
	if err != nil || !reflect.DeepEqual(native, shared) || shared.Marshalizer.Type != "gogo protobuf" ||
		shared.Logs.LogFileLifeSpanInSec != 120 || shared.Logs.LogFileLifeSpanInMB != 32 {
		t.Fatal("shared seed main reader does not preserve native ordinary values", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(raw) {
		t.Fatal("seed config reader changed the ordinary input", err)
	}
	unavailable := filepath.Join(dir, "unavailable.toml")
	_, nativeErr := loadMainConfig(unavailable)
	_, sharedErr := configreader.LoadMainConfig(unavailable)
	if nativeErr == nil || sharedErr == nil || nativeErr.Error() != sharedErr.Error() {
		t.Fatal("seed main reader did not preserve the original missing-file result")
	}
}

//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// TestQualD16OrdinaryProcess checks the real command entry in an isolated
// child. The SP2-10 detached report supplier makes no fresh-path claim.
func TestQualD16OrdinaryProcess(t *testing.T) {
	const mode = "DRWA_TEST_ORDINARY_REPORT_PROCESS"
	switch os.Getenv(mode) {
	case "single":
		os.Args = []string{os.Args[0]}
		main()
		os.Exit(0)
	case "extra":
		os.Args = []string{os.Args[0], "extra"}
		main()
		os.Exit(0)
	}

	request, observations := ordinaryFreshReportSupplier(t)
	request.Operation = "fresh_inventory_disposition"
	report, err := d16qualification.FreshInventoryFromOwners(
		request.ManifestBytes, request.ExpectedManifest, request.ExpectedNative, observations)
	require.NoError(t, err)
	expected, err := json.Marshal(report)
	require.NoError(t, err)
	expected = append(expected, '\n')
	raw, err := json.Marshal(request)
	require.NoError(t, err)

	executable, err := os.Executable()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, mode string
		input      []byte
		success    bool
	}{
		{"complete_detached_report", "single", raw, true},
		{"unreadable_report_input", "single", []byte("not a JSON report"), false},
		{"extra_command_argument", "extra", raw, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(executable, "-test.run=^TestQualD16OrdinaryProcess$")
			cmd.Env = append(os.Environ(), mode+"="+tc.mode)
			cmd.Stdin = bytes.NewReader(tc.input)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if tc.success {
				require.NoError(t, err)
				require.Equal(t, expected, stdout.Bytes())
				require.Empty(t, stderr.String())
				return
			}
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			require.Equal(t, 1, exit.ExitCode())
			require.Empty(t, stdout.String())
			require.Equal(t, errBinding.Error()+"\n", stderr.String())
		})
	}
}

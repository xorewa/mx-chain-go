package main

import (
	"path/filepath"
	"strings"
	"testing"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/urfave/cli"
)

func TestY15R5OrdinaryCLIErrorPrecedence(t *testing.T) {
	previous := logger.GetLogLevelPattern()
	t.Cleanup(func() { _ = logger.SetLogLevel(previous) })
	app := cli.NewApp()
	app.Flags = getFlags()
	app.Action = func(ctx *cli.Context) error {
		return startNodeRunner(ctx, logger.GetOrCreate("y15-r5-cli"), "base", "version")
	}
	missing := filepath.Join(t.TempDir(), "missing.toml")
	err := app.Run([]string{"node", "--log-level", "*:QUALIFICATION_UNKNOWN", "--config", missing})
	if err == nil {
		t.Fatal("ordinary CLI accepted two invalid inputs")
	}
	if !strings.Contains(err.Error(), "unknown log level") {
		t.Fatalf("ordinary CLI error precedence changed: expected logger-level refusal, got other error class")
	}
	t.Log("Y15_R5_CLI_PRECEDENCE logger-level refusal")
}

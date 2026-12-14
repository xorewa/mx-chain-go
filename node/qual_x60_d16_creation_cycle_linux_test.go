//go:build linux && drwa_d16_qualification

package node

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

func TestQualX60D16OriginalCreationCycleEmitsPostStartup(t *testing.T) {
	// SYNTHETIC — localnet only; this fixture does not establish an authentic
	// native source or satisfy any admission requirement (entry 296).
	start := time.Now().Add(-time.Minute).Unix()
	genesis := x20ReadFinalizedGenesis(t, start)
	roleRoot := filepath.Join(t.TempDir(), "observer2")
	runner, _ := x20ClassifiedNativeRunner(t, genesis, true, start, roleRoot)
	binding, ok := d16qualification.NativeBinding(runner.configs.DRWAInitialProgrammeStartup, runner.configs.FlagsConfig.WorkingDir)
	require.True(t, ok)
	runner.drwaOriginal.captureD16OriginalStore(binding, time.Now().Add(-time.Second), 0)
	runner.d16Transport = runner.drwaOriginal.d16Transport
	require.NotNil(t, runner.d16Transport)

	var output bytes.Buffer
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&output, &logger.PlainFormatter{}))
	runner.AttachD16QualificationLogger(logger.NewLogger("x60-d16-node-cycle", logger.LogInfo, subject))
	addresses := x20ReserveLocalPorts(t)
	runner.configs.MainP2pConfig.Node.Port = strconv.Itoa(x20ListenerPort(t, addresses[0]))
	runner.configs.FullArchiveP2pConfig.Node.Port = strconv.Itoa(x20ListenerPort(t, addresses[1]))
	stops := make(chan endProcess.ArgEndProcess, 1)
	stops <- endProcess.ArgEndProcess{Reason: "synthetic qualification stop after startup"}
	stop, err := runner.executeOneComponentCreationCycle(stops)
	require.NoError(t, err)
	require.True(t, stop)

	rows := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	var original *d16qualification.Observation
	var posts []d16qualification.Observation
	for _, row := range rows {
		_, body, found := strings.Cut(string(row), d16qualification.Prefix)
		require.True(t, found)
		var observation d16qualification.Observation
		require.NoError(t, json.Unmarshal([]byte(body), &observation))
		switch observation.Phase {
		case "pre_genesis_original_store":
			require.Nil(t, original, "one acquisition for this runner")
			original = &observation
		case "post_startup":
			posts = append(posts, observation)
		}
	}
	require.NotNil(t, original, "the owning acquisition was observed")
	require.Len(t, posts, 1, "the real creation cycle emits one post-startup observation")
	require.Equal(t, binding, posts[0].Binding)
	require.GreaterOrEqual(t, posts[0].ObservedUnixMS, original.ObservedUnixMS)
	require.Equal(t, "native_final_block_info", posts[0].FinalBlockBasis)
	require.Equal(t, "native_last_executed_block_info", posts[0].LastExecutedBasis)

	for _, address := range addresses {
		listener, listenErr := net.Listen("tcp4", address)
		require.NoError(t, listenErr, "native ingress is released after the stop")
		require.NoError(t, listener.Close())
	}
	entries, readErr := os.ReadDir(runner.configs.DRWAInitialProgrammeStartup.OriginalDatabasePath)
	require.NoError(t, readErr)
	require.NotEmpty(t, entries, "the native original cycle reached durable startup")
}

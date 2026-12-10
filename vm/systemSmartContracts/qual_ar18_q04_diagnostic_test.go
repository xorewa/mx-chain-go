package systemSmartContracts

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-21, Part A AR-18 Q04: the original cause of a refused DRWA carrier
// callback is kept as a drwa-q04 diagnostic; the contract's answer is not
// changed. The owner is a fixture; the real one is process/drwa's
// registration candidate.

type qualAR18Q04Owner struct {
	*publicClassifier
	err      error
	foreign  bool
	verdicts []error
}

func (o *qualAR18Q04Owner) AcknowledgeDRWARegistryDelta(state.AccountsAdapter, *vmcommon.ContractCallInput) (uint64, error) {
	return 0, o.err
}

func (o *qualAR18Q04Owner) ForeignDRWARegistryAcknowledgment(_ state.AccountsAdapter, err error) bool {
	o.verdicts = append(o.verdicts, err)
	return o.foreign
}

// qualAR18Q04Sentinel is the fixture owner's one named sentinel.
var qualAR18Q04Sentinel = errors.New("fixture DRWA sentinel")

func (o *qualAR18Q04Owner) DRWARefusalSentinel(err error) (string, bool) {
	if err == qualAR18Q04Sentinel {
		return "ErrFixtureSentinel", true
	}
	return "", false
}

// qualAR18Q04Acknowledger reads acknowledgements but does not classify its
// refusals: the contract records nothing for it.
type qualAR18Q04Acknowledger struct {
	*publicClassifier
	err error
}

func (o *qualAR18Q04Acknowledger) AcknowledgeDRWARegistryDelta(state.AccountsAdapter, *vmcommon.ContractCallInput) (uint64, error) {
	return 0, o.err
}

var _ vm.DRWAForeignAcknowledgment = (*qualAR18Q04Owner)(nil)

type qualAR18Q04Log struct {
	mut sync.Mutex
	buf bytes.Buffer
}

func (l *qualAR18Q04Log) Write(p []byte) (int, error) {
	l.mut.Lock()
	defer l.mut.Unlock()
	return l.buf.Write(p)
}

func (l *qualAR18Q04Log) lines(tag string) []string {
	l.mut.Lock()
	defer l.mut.Unlock()
	var found []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, tag) {
			found = append(found, line)
		}
	}
	return found
}

func qualAR18Q04Observe(t *testing.T) *qualAR18Q04Log {
	t.Helper()
	observer := &qualAR18Q04Log{}
	require.NoError(t, logger.AddLogObserver(observer, &logger.PlainFormatter{}))
	pattern := logger.GetLogLevelPattern()
	require.NoError(t, logger.SetLogLevel(pattern+",vm/systemsmartcontracts:DEBUG"))
	t.Cleanup(func() {
		require.NoError(t, logger.RemoveLogObserver(observer))
		require.NoError(t, logger.SetLogLevel(pattern))
	})
	return observer
}

func qualAR18Q04Callback() *vmcommon.ContractCallInput {
	input := qualSP238Input(vmData.AsynchronousCallBack, "callBack", core.ESDTSCAddress)
	input.Arguments[1] = []byte("DRWASetupPhaseFixture")
	input.CurrentTxHash, input.OriginalTxHash, input.PrevTxHash = []byte("q04-current"), []byte("q04-original"), []byte("q04-prev")
	return input
}

func qualAR18Q04Run(t *testing.T, classifier vm.DRWATokenClassifier) (vmcommon.ReturnCode, *vmcommon.VMOutput, uint64) {
	t.Helper()
	return qualAR18Q04RunWith(t, classifier, nil)
}

func qualAR18Q04RunWith(t *testing.T, classifier vm.DRWATokenClassifier, extra []byte) (vmcommon.ReturnCode, *vmcommon.VMOutput, uint64) {
	t.Helper()
	e, context := qualSP234Contract(t, classifier, core.FungibleESDT)
	context.SetGasProvided(1000)
	input := qualAR18Q04Callback()
	if extra != nil {
		input.Arguments = append(input.Arguments, extra)
	}
	code := e.Execute(input)
	return code, context.CreateVMOutput(), context.GasLeft()
}

// An ordinary ESDT system-contract callback on a DRWA node: the owner refuses
// it as foreign. Return code, gas, output and its logs of record are exactly
// those of a node without DRWA and of an owner that does not classify (the
// behaviour before this change); no drwa-q04 line is written.
func TestQualAR18Q04OrdinaryCallbackUnchanged(t *testing.T) {
	observed := qualAR18Q04Observe(t)
	foreign := &qualAR18Q04Owner{publicClassifier: &publicClassifier{}, err: errors.New("invalid DRWA registry acknowledgment"), foreign: true}
	code, output, gas := qualAR18Q04Run(t, foreign)
	require.Len(t, foreign.verdicts, 1, "the owner classified its refusal")

	nativeCode, nativeOutput, nativeGas := qualAR18Q04Run(t, nil)
	before := &qualAR18Q04Acknowledger{publicClassifier: &publicClassifier{}, err: foreign.err}
	beforeCode, beforeOutput, beforeGas := qualAR18Q04Run(t, before)

	require.Equal(t, vmcommon.FunctionNotFound, code)
	for label, other := range map[string]struct {
		code   vmcommon.ReturnCode
		output *vmcommon.VMOutput
		gas    uint64
	}{"node without DRWA": {nativeCode, nativeOutput, nativeGas}, "owner without classification": {beforeCode, beforeOutput, beforeGas}} {
		require.Equal(t, other.code, code, label)
		require.Equal(t, other.gas, gas, label)
		require.Equal(t, other.output, output, label)
		require.Equal(t, other.output.Logs, output.Logs, label+": logs of record")
	}
	require.Empty(t, observed.lines("drwa-q04"))
}

// A DRWA carrier callback refused for a real cause: the answer is the same as
// for a foreign refusal (nothing changed in the contract's result), and the
// original cause is kept in exactly one bounded drwa-q04 diagnostic: sentinel
// names, other parts as redacted bounded text, hashes and caller in hex, the
// carrier only as length and hash prefix. No raw argument bytes (Q04-R1).
func TestQualAR18Q04DRWARefusalKeepsTheOriginalCause(t *testing.T) {
	observed := qualAR18Q04Observe(t)
	secret := []byte("SECRET-ARGUMENT-0001")
	carrier := []byte("DRWASetupPhaseFixture")
	inner := errors.New("fixture save fault holding " + string(secret) + " and " + hexEncodeQ04(secret) + " and \x00\x01 bytes " + strings.Repeat("z", 200))
	cause := fmt.Errorf("%w: %w", qualAR18Q04Sentinel, inner)
	owner := &qualAR18Q04Owner{publicClassifier: &publicClassifier{}, err: cause}
	code, output, gas := qualAR18Q04RunWith(t, owner, secret)
	require.Equal(t, []error{cause}, owner.verdicts)

	foreign := &qualAR18Q04Owner{publicClassifier: &publicClassifier{}, err: cause, foreign: true}
	foreignCode, foreignOutput, foreignGas := qualAR18Q04RunWith(t, foreign, secret)
	require.Equal(t, foreignCode, code, "the answer is not changed")
	require.Equal(t, foreignGas, gas)
	require.Equal(t, foreignOutput, output)

	lines := observed.lines("drwa-q04")
	require.Len(t, lines, 1)
	line := lines[0]
	require.Contains(t, line, "tag = drwa-q04")
	// The sentinel by name; the other part by type, length and hash only.
	innerHash := sha256.Sum256([]byte(inner.Error()))
	require.Contains(t, line, fmt.Sprintf("cause = ErrFixtureSentinel; other{type=*errors.errorString len=%d sha256=%s}",
		len(inner.Error()), hexEncodeQ04(innerHash[:8])))
	require.Less(t, len(line), 1024, "bounded")
	for _, free := range []string{"fixture save fault", "holding", "bytes z", "zz", "<arg>", "?", "\x00"} {
		require.NotContains(t, qualAR18Q04Cause(line), free, "no free text of the other part")
	}
	for _, raw := range [][]byte{secret, carrier, []byte(hexEncodeQ04(secret)), []byte(hexEncodeQ04(carrier)), []byte(strings.ToUpper(hexEncodeQ04(secret)))} {
		require.NotContains(t, line, string(raw), "no raw or hex argument bytes")
	}
	carrierHash := sha256.Sum256(carrier)
	require.Contains(t, line, "carrierHash = "+hexEncodeQ04(carrierHash[:8]))
	require.Contains(t, line, "carrierBytes = 21")
	for _, field := range [][]byte{core.SystemAccountAddress, []byte("q04-current"), []byte("q04-original"), []byte("q04-prev")} {
		require.Contains(t, line, hexEncodeQ04(field))
	}

	// An owner that reads acknowledgements but does not classify: nothing.
	_, _, _ = qualAR18Q04Run(t, &qualAR18Q04Acknowledger{publicClassifier: &publicClassifier{}, err: cause})
	// A taken acknowledgement: nothing.
	_, _, _ = qualAR18Q04Run(t, &qualAR18Q04Owner{publicClassifier: &publicClassifier{}})
	require.Len(t, observed.lines("drwa-q04"), 1)
}

// The cause walk: the shared vm sentinels by name, a nil part ignored, the
// chain bounded at eight parts and the whole cause bounded.
func TestQualAR18Q04CauseRendering(t *testing.T) {
	owner := &qualAR18Q04Owner{publicClassifier: &publicClassifier{}}
	require.Equal(t, "vm.ErrDRWAExecution; vm.ErrDRWADirectHolderRefused; ErrFixtureSentinel",
		drwaQ04Cause(owner, errors.Join(vm.ErrDRWAExecution, nil, vm.ErrDRWADirectHolderRefused, qualAR18Q04Sentinel)))
	// A single-wrap chain (the DRWA public error boundary) is walked too.
	require.Equal(t, "ErrFixtureSentinel", drwaQ04Cause(owner, vm.NewDRWAPublicError("route text", qualAR18Q04Sentinel)))

	xHash := sha256.Sum256([]byte("x"))
	x := fmt.Sprintf("other{type=*errors.errorString len=1 sha256=%s}", hexEncodeQ04(xHash[:8]))
	short := make([]error, 12)
	for i := range short {
		short[i] = errors.New("x")
	}
	require.Equal(t, strings.TrimSuffix(strings.Repeat(x+"; ", 8), "; "), drwaQ04Cause(owner, errors.Join(short...)), "at most eight parts")

	// The Go dynamic type of a non-sentinel part, never its text.
	typed := drwaQ04Cause(owner, &qualAR18Q04TypedError{text: "operational detail 10.0.0.1:/var/db"})
	require.Contains(t, typed, "other{type=*systemSmartContracts.qualAR18Q04TypedError len=35 sha256=")
	require.NotContains(t, typed, "operational")
	require.NotContains(t, typed, "10.0.0.1")

	long := make([]error, 8)
	for i := range long {
		long[i] = &qualAR18Q04ErrorWithAVeryLongTypeNameThatFillsTheBoundOfTheDiagnosticCause{}
	}
	rendered := drwaQ04Cause(owner, errors.Join(long...))
	require.Len(t, rendered, 640, "the whole cause is bounded")
	require.True(t, strings.HasSuffix(rendered, "..."))
}

type qualAR18Q04TypedError struct{ text string }

func (e *qualAR18Q04TypedError) Error() string { return e.text }

type qualAR18Q04ErrorWithAVeryLongTypeNameThatFillsTheBoundOfTheDiagnosticCause struct{}

func (e *qualAR18Q04ErrorWithAVeryLongTypeNameThatFillsTheBoundOfTheDiagnosticCause) Error() string {
	return "long"
}

// qualAR18Q04Cause is the cause field of a drwa-q04 line: up to the next field.
func qualAR18Q04Cause(line string) string {
	start := strings.Index(line, "cause = ")
	if start < 0 {
		return ""
	}
	rest := line[start:]
	if end := strings.Index(rest, " caller"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

func hexEncodeQ04(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(raw))
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

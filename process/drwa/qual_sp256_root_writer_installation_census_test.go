package drwa

import (
	"os/exec"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-56 root-effectivity writer installation census.
//
// The node carries native root writer components (RootNativeWriter and the
// replica, GAS-phase, ACK-credit and paid-ACK owners) and factory attach
// hooks for them, but no production code constructs or attaches one. Two
// approved boundaries depend on that staying true until they are cleared:
//   - owner decision 250 keeps the actual phase/payer allocations, appointments
//     and execution HOLD; the native start route does not consult
//     r04ActualAdmission, so non-installation is what keeps the hold;
//   - owner decision 268 requires the D16 count to be re-run on the first
//     candidate whose binary can write technical-root effectivity. The D16
//     source census (d16qualification technicalRootWriterCensus) does not
//     match these writer symbols, so it cannot see that event.
//
// This test fails as soon as any production code installs a root writer, so
// that change is reviewed under SP2-56 together with both boundaries.
// It is a source census, not a runtime observation.
func TestQualSP256RootWriterInstallationCensus(t *testing.T) {
	const pattern = `NewRoot(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\(` +
		`|&Root(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\{` +
		`|InstallRoot[A-Za-z]*\(|AttachDRWARoot[A-Za-z]*\(|installDRWARoot[A-Za-z]*\(` +
		`|AttachDRWAConvergenceRootWriter\(|BindAuthenticatedRootWriter\(`
	cmd := exec.Command("git", "grep", "-n", "-E", pattern, "--", "*.go", ":!*_test.go")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	require.NoError(t, err)

	lines := sp256CensusLines(t, out)
	require.NotEmpty(t, lines, "root writer census found no definitions; the census pattern is stale")
	violations := sp256RootWriterInstallationViolations(lines)
	require.Empty(t, violations,
		"root-effectivity writer installation changed: review under SP2-56; owner decision 250 admission "+
			"and the owner decision 268 D16 re-run apply")

	// Every guarded symbol must still be present, so a rename cannot make the
	// census vacuous.
	for _, symbol := range []string{
		"func NewRootNativeWriter(", "func NewRootNativeReplicaWriter(", "func NewRootGasPhaseOwner(",
		"func NewRootGasPhaseAckOutcome(", "func NewRootNativeAckCredit(", "func NewRootPaidAckCarrier(",
		"func NewRootNativeReplicaCarrier(", "func InstallRootGasPhaseOwner(", "func InstallRootGasPhaseAckOutcome(",
		"func InstallRootNativeReplicaCarrier(", "func InstallRootPaidAckCarrier(",
		") AttachDRWARootGasPhase(", ") AttachDRWARootPhaseAck(", ") AttachDRWARootReplicaCarrier(",
		") AttachDRWAConvergenceRootWriter(", ") BindAuthenticatedRootWriter(",
	} {
		found := false
		for _, l := range lines {
			found = found || strings.Contains(l.text, symbol)
		}
		require.True(t, found, "guarded root writer symbol missing from census: %s", symbol)
	}
}

type sp256CensusLine struct{ file, text string }

func sp256CensusLines(t *testing.T, out []byte) []sp256CensusLine {
	var lines []sp256CensusLine
	for _, raw := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if raw == "" {
			continue
		}
		parts := strings.SplitN(raw, ":", 3)
		require.Len(t, parts, 3, raw)
		lines = append(lines, sp256CensusLine{file: parts[0], text: strings.TrimSpace(parts[2])})
	}
	return lines
}

// The file declaring each guarded writer type and its constructor.
var sp256RootWriterFiles = map[string]string{
	"NativeWriter":         "rootNativeWriter.go",
	"NativeReplicaWriter":  "rootNativeReplicaWriter.go",
	"GasPhaseOwner":        "rootGasPhaseOwner.go",
	"GasPhaseAckOutcome":   "rootGasPhaseAck.go",
	"NativeAckCredit":      "rootNativeAckCredit.go",
	"PaidAckCarrier":       "rootPaidAckCarrier.go",
	"NativeReplicaCarrier": "rootNativePhaseCarrier.go",
	"StartFundingOwner":    "rootStartFundingOwner.go",
}

var (
	sp256RootConstructorCall = regexp.MustCompile(`NewRoot(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\(`)
	sp256RootLiteral         = regexp.MustCompile(`&Root(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\{`)
	sp256InstallRootCall     = regexp.MustCompile(`InstallRoot[A-Za-z]*\(`)
	sp256AttachRootCall      = regexp.MustCompile(`AttachDRWARoot[A-Za-z]*\(`)
	sp256InstallHookCall     = regexp.MustCompile(`installDRWARoot[A-Za-z]*\(`)
	sp256ConvergenceAttach   = regexp.MustCompile(`AttachDRWAConvergenceRootWriter\(`)
	sp256BindRootWriter      = regexp.MustCompile(`BindAuthenticatedRootWriter\(`)
)

// The only production binding of a root writer to the convergence root
// family: the lifecycle-seal composition passes the factory field that only
// AttachDRWAConvergenceRootWriter sets.
const sp256ConvergenceRootBinding = "if err = root.BindAuthenticatedRootWriter(pcf.drwaConvergenceRootWriter); err != nil {"

// sp256RootWriterInstallationViolations returns every census line that is
// not a declaration or one of the existing internal compositions. The only
// allowed uses are: the replica writer embedding the base writer; each
// constructor returning its own literal; the factory install hooks, which
// install only an already attached owner; the block-processor and shard
// registry calling those hooks; and the lifecycle-seal composition binding the
// attached convergence root writer to its root family owner.
func sp256RootWriterInstallationViolations(lines []sp256CensusLine) []string {
	var violations []string
	for _, l := range lines {
		declaration := strings.HasPrefix(l.text, "func ")
		base := path.Base(l.file)
		dir := path.Dir(l.file)
		allowed := false
		switch {
		case sp256AttachRootCall.MatchString(l.text):
			// Attach is the installation decision itself: declarations only.
			allowed = declaration && dir == "factory/processing" && strings.HasPrefix(base, "drwaRoot")
		case sp256RootConstructorCall.MatchString(l.text):
			name := sp256RootConstructorCall.FindStringSubmatch(l.text)[1]
			allowed = declaration && l.file == "process/drwa/"+sp256RootWriterFiles[name] ||
				!declaration && l.file == "process/drwa/rootNativeReplicaWriter.go" &&
					strings.HasPrefix(l.text, "base, err := NewRootNativeWriter(ArgsRootNativeWriter{")
		case sp256RootLiteral.MatchString(l.text):
			// Only the type's own constructor builds it.
			name := sp256RootLiteral.FindStringSubmatch(l.text)[1]
			allowed = !declaration && l.file == "process/drwa/"+sp256RootWriterFiles[name] &&
				(strings.HasPrefix(l.text, "return &Root") || strings.HasPrefix(l.text, "o := &Root") ||
					strings.HasPrefix(l.text, "c := &Root"))
		case sp256InstallRootCall.MatchString(l.text):
			allowed = declaration && dir == "process/drwa" && strings.HasPrefix(base, "root") ||
				!declaration && dir == "factory/processing" && strings.HasPrefix(base, "drwaRoot") &&
					strings.HasPrefix(l.text, "return drwa.InstallRoot")
		case sp256ConvergenceAttach.MatchString(l.text):
			// Attach is the installation decision itself: its declaration only.
			allowed = declaration && l.file == "factory/processing/drwaConvergenceNativeInputs.go"
		case sp256BindRootWriter.MatchString(l.text):
			allowed = declaration && l.file == "process/drwa/nativeConvergenceRecordOwner.go" ||
				!declaration && l.file == "factory/processing/drwaLifecycleSeal.go" && l.text == sp256ConvergenceRootBinding
		case sp256InstallHookCall.MatchString(l.text):
			allowed = declaration && dir == "factory/processing" && strings.HasPrefix(base, "drwaRoot") ||
				!declaration && (l.file == "factory/processing/blockProcessorCreator.go" ||
					l.file == "factory/processing/drwaShardRegistry.go") &&
					strings.HasPrefix(l.text, "if err = pcf.installDRWARoot")
		}
		if !allowed {
			violations = append(violations, l.file+": "+l.text)
		}
	}
	return violations
}

// The classifier must refuse each installation shape the census exists to
// catch, and accept the existing compositions.
func TestQualSP256RootWriterInstallationClassifier(t *testing.T) {
	accepted := []sp256CensusLine{
		{"factory/processing/drwaRootStartFunding.go", "func (pcf *processComponentsFactory) AttachDRWARootGasPhase(owner *drwa.RootGasPhaseOwner) error {"},
		{"process/drwa/rootNativeWriter.go", "func NewRootNativeWriter(args ArgsRootNativeWriter) (*RootNativeWriter, error) {"},
		{"process/drwa/rootNativeReplicaWriter.go", "base, err := NewRootNativeWriter(ArgsRootNativeWriter{Accounts: args.Accounts, Marshaller: args.Marshaller,"},
		{"process/drwa/rootNativeWriter.go", "return &RootNativeWriter{codec: codec, mapping: mapping, boundary: args.Boundary, source: args.Source}, nil"},
		{"process/drwa/rootGasPhaseOwner.go", "o := &RootGasPhaseOwner{writer: writer, quotes: quotes, emitter: emitter, maxBytes: maxBytes}"},
		{"factory/processing/drwaRootStartFunding.go", "return drwa.InstallRootGasPhaseOwner(classification, pcf.drwaRootGasPhase)"},
		{"factory/processing/blockProcessorCreator.go", "if err = pcf.installDRWARootGasPhase(drwaClassification); err != nil {"},
		{"factory/processing/drwaShardRegistry.go", "if err = pcf.installDRWARootReplicaCarrier(accounts, builtIns); err != nil {"},
		{"factory/processing/drwaRootReplicaCarrier.go", "func (pcf *processComponentsFactory) installDRWARootReplicaCarrier("},
		{"factory/processing/drwaConvergenceNativeInputs.go", "func (pcf *processComponentsFactory) AttachDRWAConvergenceRootWriter(writer *drwa.RootNativeWriter) error {"},
		{"process/drwa/nativeConvergenceRecordOwner.go", "func (o *NativeConvergenceRecordOwner) BindAuthenticatedRootWriter(w *RootNativeWriter) error {"},
		{"factory/processing/drwaLifecycleSeal.go", sp256ConvergenceRootBinding},
	}
	require.Empty(t, sp256RootWriterInstallationViolations(accepted))

	refused := []sp256CensusLine{
		// A production attach call anywhere installs a writer.
		{"factory/processing/processComponents.go", "if err = pcf.AttachDRWARootGasPhase(owner); err != nil {"},
		{"factory/processing/drwaRootStartFunding.go", "_ = pcf.AttachDRWARootPhaseAck(outcome)"},
		{"cmd/node/main.go", "err = factory.AttachDRWARootReplicaCarrier(carrier)"},
		// A writer constructed outside its own composition.
		{"factory/processing/drwaFinalityImport.go", "writer, err := drwa.NewRootNativeWriter(drwa.ArgsRootNativeWriter{Accounts: accounts})"},
		{"process/drwa/rootNativeFenceReader.go", "w, err := NewRootNativeWriter(ArgsRootNativeWriter{})"},
		{"process/drwa/rootNativeReplicaWriter.go", "gas, err := NewRootGasPhaseOwner(base, quotes, emitter, maxBytes)"},
		{"process/drwa/setupOpenFence.go", "carrier, err := NewRootNativeReplicaCarrier(writer)"},
		// A literal built outside the root files or not as a constructor result.
		{"process/drwa/setupShard.go", "return &RootNativeWriter{codec: codec}, nil"},
		{"process/drwa/rootNativeFenceReader.go", "r.writer = &RootNativeWriter{codec: codec}"},
		{"process/drwa/rootNativeFenceReader.go", "return &RootNativeWriter{codec: codec}, nil"},
		{"process/drwa/rootEffectivity.go", "func NewRootNativeWriter(args ArgsRootNativeWriter) (*RootNativeWriter, error) {"},
		// An install outside the factory hooks.
		{"process/drwa/setupShard.go", "if err := InstallRootGasPhaseOwner(classification, owner); err != nil {"},
		{"factory/processing/blockProcessorCreator.go", "err = drwa.InstallRootPaidAckCarrier(classification, carrier)"},
		// An install hook called from a new place.
		{"factory/processing/drwaFinalityImport.go", "if err = pcf.installDRWARootGasPhase(classification); err != nil {"},
		// A declaration of an attach hook outside the factory root files.
		{"factory/processing/drwaFinalityImport.go", "func (pcf *processComponentsFactory) AttachDRWARootWriter(w *drwa.RootNativeWriter) error {"},
		// A production caller of the convergence root-writer attach.
		{"factory/processing/processComponents.go", "if err = pcf.AttachDRWAConvergenceRootWriter(writer); err != nil {"},
		{"cmd/node/main.go", "err = factory.AttachDRWAConvergenceRootWriter(writer)"},
		{"factory/processing/drwaConvergenceNativeInputs.go", "return pcf.AttachDRWAConvergenceRootWriter(writer)"},
		// The convergence attach declared somewhere else.
		{"factory/processing/drwaLifecycleSeal.go", "func (pcf *processComponentsFactory) AttachDRWAConvergenceRootWriter(writer *drwa.RootNativeWriter) error {"},
		// A root writer bound to a convergence owner other than by the
		// lifecycle-seal composition of the attached field.
		{"factory/processing/drwaLifecycleSeal.go", "if err = root.BindAuthenticatedRootWriter(writer); err != nil {"},
		{"factory/processing/drwaFinalityImport.go", "if err = root.BindAuthenticatedRootWriter(pcf.drwaConvergenceRootWriter); err != nil {"},
		{"process/drwa/nativeConvergenceHost.go", "_ = owner.BindAuthenticatedRootWriter(w)"},
		{"process/drwa/rootNativeWriter.go", "func (o *NativeConvergenceRecordOwner) BindAuthenticatedRootWriter(w *RootNativeWriter) error {"},
	}
	for _, line := range refused {
		require.Equal(t, []string{line.file + ": " + line.text},
			sp256RootWriterInstallationViolations([]sp256CensusLine{line}), line.file+": "+line.text)
	}
}

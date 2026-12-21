package processing

import (
	"crypto/ed25519"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry 296).
// A fully shaped native reader whose inception has no installed setup owner
// asks the native current-phase reader and refuses with the bundle-trust
// error; it never returns a phase built from the bundle alone.
func TestQualClaudeSixC7NativeReaderRefusesWithoutInstalledSetup(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	bundle, err := c7DecodeBundle(raw)
	require.NoError(t, err)
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	boundary, err := drwa.NewRollbackContainment(accounts)
	require.NoError(t, err)
	tokenBefore := append([]byte(nil), bundle.CEB.Binding.TokenID...)
	for _, phase := range []string{"ADMISSION", "AUTHORIZATION", "START"} {
		reader := &c7NativeSetupCurrentReader{inception: &drwa.NativeSetupInception{}, boundary: boundary,
			accounts: accounts, header: &x48SelectedHolderTime{}, memberKey: make([]byte, ed25519.PublicKeySize), phase: phase}
		current, readErr := reader.ReadCurrentC7(bundle)
		require.ErrorIs(t, readErr, ErrC7BundleTrust, phase)
		require.ErrorContains(t, readErr, "native C7 current phase unavailable", phase)
		require.Nil(t, current, phase)
	}
	require.Equal(t, tokenBefore, bundle.CEB.Binding.TokenID, "a refused read leaves the bundle unchanged")

	// The phase must be one of the three appointed C7 phases.
	reader := &c7NativeSetupCurrentReader{inception: &drwa.NativeSetupInception{}, boundary: boundary,
		accounts: accounts, header: &x48SelectedHolderTime{}, memberKey: make([]byte, ed25519.PublicKeySize), phase: "EXECUTION"}
	_, err = reader.ReadCurrentC7(bundle)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.NotContains(t, err.Error(), "native C7 current phase unavailable", "an unappointed phase never reaches the native reader")
}

// The approved synthetic appointment evidence is refused as a whole when the
// bundle is absent or any appointment coordinate differs from the approved
// one, before the evidence bytes are read.
func TestQualClaudeSixC7ApprovedAppointmentRefusesChangedCoordinates(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	approved, err := c7DecodeBundle(raw)
	require.NoError(t, err)
	require.NoError(t, verifyExactApprovedC7AppointmentEvidence(approved))
	require.ErrorIs(t, verifyExactApprovedC7AppointmentEvidence(nil), ErrC7BundleTrust)
	for name, change := range map[string]func(*C7Bundle){
		"kind":                 func(b *C7Bundle) { b.Kind = "C8" },
		"startup":              func(b *C7Bundle) { b.StartupSHA256 = "00" },
		"roster set":           func(b *C7Bundle) { b.Appointment.RosterSetID = "SYNTHETIC-C7-P2-PR-SET-02" },
		"roster version":       func(b *C7Bundle) { b.Appointment.RosterVersion = 1 },
		"supplier set":         func(b *C7Bundle) { b.Appointment.Supplier.SetID = "SYNTHETIC-C7-SUPPLIER-SET-02" },
		"supplier version":     func(b *C7Bundle) { b.Appointment.Supplier.SetVersion = 1 },
		"custodian set":        func(b *C7Bundle) { b.Appointment.Custodian.SetID = "SYNTHETIC-C7-CUSTODY-SET-02" },
		"custodian version":    func(b *C7Bundle) { b.Appointment.Custodian.SetVersion = 1 },
		"supplier member":      func(b *C7Bundle) { b.Appointment.Supplier.MemberID = "SYNTHETIC-C7-ROSTER-SUPPLIER-02" },
		"custodian member":     func(b *C7Bundle) { b.Appointment.Custodian.MemberID = "SYNTHETIC-C7-CUSTODIAN-02" },
		"supplier controller":  func(b *C7Bundle) { b.Appointment.Supplier.ControllerID = "SYNTHETIC-C7-ROSTER-CONTROLLER-02" },
		"custodian controller": func(b *C7Bundle) { b.Appointment.Custodian.ControllerID = "SYNTHETIC-C7-CUSTODY-CONTROLLER-02" },
		"no evidence":          func(b *C7Bundle) { b.Appointment.Evidence.Data = nil },
		"changed evidence": func(b *C7Bundle) {
			b.Appointment.Evidence.Data = append(append([]byte(nil), b.Appointment.Evidence.Data...), ' ')
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed, decodeErr := c7DecodeBundle(raw)
			require.NoError(t, decodeErr)
			change(changed)
			err := verifyExactApprovedC7AppointmentEvidence(changed)
			require.ErrorIs(t, err, ErrC7BundleTrust)
			require.ErrorContains(t, err, "approved synthetic appointment evidence mismatch")
		})
	}
}

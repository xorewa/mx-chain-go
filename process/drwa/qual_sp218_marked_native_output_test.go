package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The existing synthetic world drives the installed first-decision native
// writer and finality importer. The labelled original success owner is a test
// fixture; this output is never a localnet admission or authentic-source proof.
func TestQualSP218MarkedProfileNativeOutput(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	finalDraft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	pendingProfile := c.retain(profileKey)
	decision := c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(finalDraft.value)}
	_, ctx = c.promote(ctx)
	defer c.clock.End(ctx)
	finalProfile, commitment, err := c.n.imp.Final(profileKey)
	require.NoError(t, err)
	require.Equal(t, pendingProfile, finalProfile)
	require.NotEmpty(t, commitment)
	fields, err := c.n.imp.records.codec.unframe(finalProfile, 5)
	require.NoError(t, err)
	require.Equal(t, profileKey, fields[0])
	require.Equal(t, uint64(1), binary.BigEndian.Uint64(fields[1]))
	control, err := c.codec.readProfile(fields[3])
	require.NoError(t, err)
	require.Zero(t, control)
	profile := map[string]any{
		"schema": "sp218-inprocess-native-marked-profile-r1",
		"label": "SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)",
		"scope": "in-process native writer/finality import with labelled synthetic original success owner",
		"holder_hex": hex.EncodeToString(req.Holder),
		"token_hex": hex.EncodeToString(req.Token),
		"profile_key_hex": hex.EncodeToString(profileKey),
		"final_record_hex": hex.EncodeToString(finalProfile),
		"final_commitment_hex": hex.EncodeToString(commitment),
		"marked": true,
		"control_epoch": control,
	}
	if path := os.Getenv("RWA_SP218_MARKED_OUTPUT"); path != "" {
		body, e := json.MarshalIndent(profile, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(path, append(body, '\n'), 0o600))
	}
}

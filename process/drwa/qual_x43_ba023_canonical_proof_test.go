package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The copied JSON is X65's exact R1-admitted Q03 phase-credit byte selection.
const x43BA023CreditPacketSHA = "1ec9f3875a3d438ba17da8b78abb7e32284a63ee79c255e63d67bb75e1b091e1"

type x43BA023CreditItem struct {
	LineageByte     byte   `json:"lineage_byte"`
	PhaseOrdinal    int    `json:"phase_ordinal"`
	TransitionIDHex string `json:"transition_id_hex"`
	PhaseBindingHex string `json:"phase_binding_hex"`
	ProposedKeyUTF8 string `json:"proposed_key_utf8"`
	ProposedKeyHex  string `json:"proposed_key_hex"`
	KeyBytes        int    `json:"key_bytes"`
}

type x43BA023CreditPacket struct {
	Label string               `json:"label"`
	Items []x43BA023CreditItem `json:"items"`
}

func x43BA023ReadPacket(t *testing.T) x43BA023CreditPacket {
	t.Helper()
	raw, err := os.ReadFile("testdata/x43_ba023_credit_keys.json")
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	require.Equal(t, x43BA023CreditPacketSHA, hex.EncodeToString(digest[:]))
	var packet x43BA023CreditPacket
	require.NoError(t, json.Unmarshal(raw, &packet))
	return packet
}

func x43BA023SelectKeys(packet x43BA023CreditPacket, selected RootSelectedRecord) ([4][]byte, error) {
	var keys [4][]byte
	if packet.Label != "SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)" ||
		len(packet.Items) != 12 {
		return keys, ErrRootEffectivity
	}
	seenKeys := make(map[string]bool, 12)
	seenSlots := make(map[[2]int]bool, 12)
	for _, item := range packet.Items {
		if item.LineageByte < 1 || item.LineageByte > 3 || item.PhaseOrdinal < 1 || item.PhaseOrdinal > 4 ||
			item.KeyBytes != 90 || len(item.ProposedKeyUTF8) != item.KeyBytes ||
			!bytes.HasPrefix([]byte(item.ProposedKeyUTF8), []byte(core.ProtectedKeyPrefix)) {
			return keys, ErrRootEffectivity
		}
		slot := [2]int{int(item.LineageByte), item.PhaseOrdinal}
		if seenSlots[slot] || seenKeys[item.ProposedKeyUTF8] {
			return keys, ErrRootEffectivity
		}
		seenSlots[slot], seenKeys[item.ProposedKeyUTF8] = true, true
		decoded, err := hex.DecodeString(item.ProposedKeyHex)
		if err != nil || !bytes.Equal(decoded, []byte(item.ProposedKeyUTF8)) {
			return keys, ErrRootEffectivity
		}
		if RootLineage(item.LineageByte) != selected.Old.lineage {
			continue
		}
		transition, e1 := hex.DecodeString(item.TransitionIDHex)
		binding, e2 := hex.DecodeString(item.PhaseBindingHex)
		if e1 != nil || e2 != nil || !bytes.Equal(transition, selected.TransitionID) ||
			!bytes.Equal(binding, selected.PhaseBindings[item.PhaseOrdinal-1]) {
			return keys, ErrRootEffectivity
		}
		for _, physical := range selected.keys() {
			if bytes.Equal(decoded, physical) {
				return keys, ErrRootEffectivity
			}
		}
		keys[item.PhaseOrdinal-1] = bytes.Clone(decoded)
	}
	if len(seenSlots) != 12 {
		return keys, ErrRootEffectivity
	}
	for _, key := range keys {
		if len(key) == 0 {
			return keys, ErrRootEffectivity
		}
	}
	return keys, nil
}

// The native writer, shard canonical proof builder, ACK credit and selected-parent
// reader are all exercised by the shared proof harness with these admitted bytes.
func TestX43BA023AdmittedCanonicalRootProof(t *testing.T) {
	packet := x43BA023ReadPacket(t)
	q03 := x54Q03PacketBytes(t)
	q03Digest := sha256.Sum256(q03)
	require.Equal(t, x54Q03PacketSHA, hex.EncodeToString(q03Digest[:]))
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		t.Run(fmt.Sprint(lineage), func(t *testing.T) {
			selected, _, err := x54Q03Selected(q03, lineage)
			require.NoError(t, err)
			keys, err := x43BA023SelectKeys(packet, selected)
			require.NoError(t, err)
			mutated := packet
			mutated.Items = append([]x43BA023CreditItem(nil), packet.Items...)
			mutated.Items = mutated.Items[1:]
			_, err = x43BA023SelectKeys(mutated, selected)
			require.ErrorIs(t, err, ErrRootEffectivity, "an omitted admitted credit coordinate refuses")
			mutated.Items = append([]x43BA023CreditItem(nil), packet.Items...)
			mutated.Items[1].ProposedKeyUTF8 = mutated.Items[0].ProposedKeyUTF8
			mutated.Items[1].ProposedKeyHex = mutated.Items[0].ProposedKeyHex
			_, err = x43BA023SelectKeys(mutated, selected)
			require.ErrorIs(t, err, ErrRootEffectivity, "duplicate physical credit key refuses")
			mutated.Items = append([]x43BA023CreditItem(nil), packet.Items...)
			for i := range mutated.Items {
				if RootLineage(mutated.Items[i].LineageByte) == lineage {
					mutated.Items[i].PhaseBindingHex = "00" + mutated.Items[i].PhaseBindingHex[2:]
					break
				}
			}
			_, err = x43BA023SelectKeys(mutated, selected)
			require.ErrorIs(t, err, ErrRootEffectivity, "foreign phase binding refuses")
			assign := func(s *RootSelectedRecord) {
				assigned, e := x43BA023SelectKeys(packet, *s)
				require.NoError(t, e)
				s.CreditKeys = assigned
				require.Equal(t, keys, assigned)
			}
			observe := func(phase RootFencePhase, shard uint32, shardRoot, ackProof, markerProof []byte, stateProofs [][]byte) {
				ackDigest, markerDigest := sha256.Sum256(ackProof), sha256.Sum256(markerProof)
				t.Logf("BA023_CANONICAL lineage=%d phase=%d shard=%d shard_root=%x ack_proof_sha256=%x marker_proof_sha256=%x state_proofs=%d", lineage, phase, shard, shardRoot, ackDigest, markerDigest, len(stateProofs))
			}
			x54RunRootCanonicalCreditWithKeys(t, lineage, assign, observe)
		})
	}
}

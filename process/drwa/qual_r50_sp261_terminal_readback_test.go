package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: the owning retirement lifecycle, canonical finality, geometry,
// recovery and shard attestation premises are supplied, not established here.
type qualR50TerminalSource struct {
	head      terminalReadbackHead
	shards    map[uint32]terminalShardReadback
	readCount int
	next      *terminalReadbackHead
	reads     []uint32
}

func (s *qualR50TerminalSource) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalSource) ReadCurrentTerminalHead(_ []byte) (terminalReadbackHead, error) {
	s.readCount++
	if s.readCount == 2 && s.next != nil {
		return *s.next, nil
	}
	return s.head, nil
}
func (s *qualR50TerminalSource) ReadVerifiedTerminalShard(_ SupplyEvidenceBinding, shard uint32) (terminalShardReadback, error) {
	s.reads = append(s.reads, shard)
	a, ok := s.shards[shard]
	if !ok {
		return a, errors.New("TEST ONLY canonical observation unavailable")
	}
	return a, nil
}

func qualR50TerminalFixture(t *testing.T, family core.ESDTType, profile string) (*rootLeafRecords, *qualR50TerminalSource) {
	t.Helper()
	_, codec := qualRemainingCodec(t)
	r, err := newRootLeafRecords(codec, 32) // synthetic fixture width, not an admitted bound
	require.NoError(t, err)
	b := qualSP278Binding(1)
	h := terminalReadbackHead{binding: b, semanticsHash: codec.hasher.Compute("TEST ONLY terminal semantics"),
		origin: bytes.Repeat([]byte{0x33}, 32), family: family, profile: profile, lifecycle: "WIND_DOWN_SEALED", activation: "WindDownDeny",
		executionShards: 3, sealedConverged: true, adminComplete: true, retirementSingleton: true, noRecoveryFence: true}
	s := &qualR50TerminalSource{head: h, shards: make(map[uint32]terminalShardReadback)}
	live := int64(7)
	if profile == syntheticBurnAndRetire {
		live = 0
	}
	rawSupply := &initializedSupplyState{token: b.Token, family: family, origin: h.origin, originShard: b.OriginShard,
		accounting: &supplyAccounting{big.NewInt(10), big.NewInt(live), 4}}
	if nonceFamily(family) {
		rawSupply.nonceRoot = codec.hasher.Compute("TEST ONLY frozen supply root")
	}
	raw, err := r.encodeSupplyRecord(rawSupply)
	require.NoError(t, err)
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		a := terminalShardReadback{binding: b, semanticsHash: h.semanticsHash, shard: shard,
			attestationHash: codec.hasher.Compute(fmt.Sprintf("TEST ONLY canonical attestation %d", shard)), blockHash: codec.hasher.Compute(fmt.Sprintf("TEST ONLY block %d", shard)), stateRoot: codec.hasher.Compute(fmt.Sprintf("TEST ONLY root %d", shard)),
			openRoot: common.EmptyTrieHash, recovery: []byte(fmt.Sprintf("TEST ONLY canonical inactive recovery evidence %d", shard))}
		if shard == b.OriginShard {
			a.supplyRecord = raw
		}
		if profile == syntheticPreserveAndClose && shard != core.MetachainShardId {
			q := []int64{3, 4, 0}[shard]
			root := common.EmptyTrieHash
			if q != 0 {
				root = codec.hasher.Compute("TEST ONLY frozen position root")
			}
			a.positionRecord, err = r.encodePositionRecord(&initializedPositionState{token: b.Token, family: family, root: root, quantity: big.NewInt(q), version: 12})
			require.NoError(t, err)
		}
		s.shards[shard] = a
	}
	return r, s
}

func TestQualR50SP261TerminalReadback(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
			t.Run(family.String()+"/"+profile, func(t *testing.T) {
				r, s := qualR50TerminalFixture(t, family, profile)
				out, err := readTerminalEvidence(r, s, s.head.binding.Token)
				require.NoError(t, err)
				require.Equal(t, []uint32{0, 1, 2, core.MetachainShardId}, s.reads)
				require.Equal(t, 2, s.readCount)
				require.Equal(t, s.head.binding, out.binding)
				require.Equal(t, s.head.semanticsHash, out.semanticsHash)
				require.Len(t, out.attestations, 4)
				for i, shard := range s.reads {
					a := s.shards[shard]
					ref := out.attestations[i]
					require.Equal(t, shard, ref.shard)
					require.Equal(t, a.attestationHash, ref.attestationHash)
					require.Equal(t, a.blockHash, ref.blockHash)
					require.Equal(t, a.stateRoot, ref.stateRoot)
					if len(a.positionRecord) > 0 {
						require.Equal(t, r.codec.hasher.Compute(string(a.positionRecord)), ref.positionHash)
					} else {
						require.Empty(t, ref.positionHash)
					}
				}
				require.Equal(t, r.codec.hasher.Compute(string(s.shards[1].supplyRecord)), out.supplyHash)
				require.Equal(t, big.NewInt(10), out.cumulativeIssued)
				q := int64(0)
				if profile == syntheticPreserveAndClose {
					q = 7
				}
				require.Equal(t, big.NewInt(q), out.liveSupply)
				require.Equal(t, big.NewInt(q), out.frozenQuantity)
			})
		}
	}
}

// Local incomplete observation tests, with no ingress, proof modification,
// native transition or adversarial workload.
func TestQualR50SP261TerminalReadbackUnavailable(t *testing.T) {
	for _, name := range []string{"missing source", "missing meta", "not sealed", "not winddown activation", "unavailable geometry", "not converged", "admin pending", "action pending", "recovery pending", "position missing", "supply missing", "open effects", "fresh head needed", "not conserved", "burn pending", "missing recovery evidence", "invalid position data", "invalid supply data"} {
		t.Run(name, func(t *testing.T) {
			profile := syntheticPreserveAndClose
			if name == "burn pending" {
				profile = syntheticBurnAndRetire
			}
			r, s := qualR50TerminalFixture(t, core.Fungible, profile)
			token := s.head.binding.Token
			var source terminalReadbackSource = s
			a := s.shards[1]
			switch name {
			case "missing source":
				source = nil
			case "missing meta":
				delete(s.shards, core.MetachainShardId)
			case "not sealed":
				s.head.lifecycle = "WIND_DOWN"
			case "not winddown activation":
				s.head.activation = "Active"
			case "unavailable geometry":
				s.head.executionShards = 0
			case "not converged":
				s.head.sealedConverged = false
			case "admin pending":
				s.head.adminComplete = false
			case "action pending":
				s.head.retirementSingleton = false
			case "recovery pending":
				s.head.noRecoveryFence = false
			case "position missing":
				a.positionRecord = nil
			case "supply missing":
				a.supplyRecord = nil
			case "open effects":
				a.openCount = 1
			case "fresh head needed":
				next := s.head
				next.binding.CEBEpoch++
				s.next = &next
			case "not conserved", "burn pending":
				p, err := r.decodeSupplyRecord(a.supplyRecord)
				require.NoError(t, err)
				p.accounting.liveSupply.SetInt64(8)
				a.supplyRecord, err = r.encodeSupplyRecord(p)
				require.NoError(t, err)
			case "missing recovery evidence":
				a.recovery = nil
			case "invalid position data":
				a.positionRecord = []byte("incomplete")
			case "invalid supply data":
				a.supplyRecord = []byte("incomplete")
			}
			s.shards[1] = a
			out, err := readTerminalEvidence(r, source, token)
			require.ErrorIs(t, err, errTerminalEvidenceReadback)
			require.Equal(t, terminalEvidenceReadback{}, out)
		})
	}
}

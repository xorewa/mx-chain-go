package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Detached P1/R04 geometry only. This measures native Batch bytes and native
// account-data primitive work on an ephemeral fixture account, not root-state
// writes, signatures, enrollment, ceremony execution, or a qualified gas price.
// Decision223 SHA256 91ee2e6058948a549eef7996ad5108d51377d7aa337baaf1eb05be5244114927;
// Decision229 P1 SHA256 ab928bbd27483d5389e100392b25e0054a66fccfdc836abed4a361686fdae3f6.
func TestQualSP256DetachedSchemaWorkMeasurement(t *testing.T) {
	// Exact independently framed bytes; prove the smallest local frame bound
	// for each sample using the existing bounded native Batch discipline.
	tuple := func(fields ...[]byte) []byte {
		want := qualRecordFrame(fields...)
		if len(want) == 0 {
			return nil
		}
		codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: len(want)}
		got, err := codec.frameBatch(true, fields...)
		require.NoError(t, err)
		require.Equal(t, want, got)
		decoded, err := codec.unframeBatch(true, got, len(fields))
		require.NoError(t, err)
		require.Len(t, decoded, len(fields))
		codec.maxBytes--
		_, err = codec.frameBatch(true, fields...)
		require.Error(t, err)
		return got
	}
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	h := blake2b.NewBlake2b()
	digest := func(label string) []byte { return h.Compute("DETACHED R04 GEOMETRY " + label) }
	type record struct {
		name     string
		value    []byte
		keySize  int
		keyBasis string
	}
	measure := func(r record) {
		// The neutral key has the candidate key's length (P1) or the
		// explicit documentary sample key's length (unselected layouts).
		// No protocol namespace, root key or authority exists in this store.
		key := bytes.Repeat([]byte("z"), r.keySize)
		m := &sp238Meter{AccountsAdapter: qualContainmentStore(t)}
		write := m.measure(t, func() error {
			a, err := m.LoadAccount(qualContainmentAddress)
			if err != nil {
				return err
			}
			if err = a.(state.UserAccountHandler).SaveKeyValue(key, r.value); err != nil {
				return err
			}
			return m.SaveAccount(a)
		})
		read := m.measure(t, func() error {
			a, err := m.GetExistingAccount(qualContainmentAddress)
			if err != nil {
				return err
			}
			value, _, err := a.(state.UserAccountHandler).RetrieveValue(key)
			require.Equal(t, r.value, value)
			return err
		})
		require.Equal(t, 1, write.Writes)
		require.Equal(t, len(key)+len(r.value), write.WrittenBytes)
		require.Equal(t, 1, read.Reads)
		require.Equal(t, len(r.value), read.ReadBytes)
		// Owner 50 B1 / 59-A provisional carrier work rule using stock
		// gasScheduleV9, as in TestQualSP238RegistryDeltaCarrierWorkMeasured.
		// These are priced primitive work counts, NOT actual root operation gas.
		writeGas := write.Writes*100000 + write.WrittenBytes*(1000+10000)
		readGas := read.Reads*100000 + read.ReadBytes*50
		t.Logf("R04_MEASURE %s value=%d key=%d basis=%s writes=%d written=%d reads=%d read=%d write_work_gas=%d read_work_gas=%d",
			r.name, len(r.value), r.keySize, r.keyBasis, write.Writes, write.WrittenBytes, read.Reads, read.ReadBytes, writeGas, readGas)
	}
	for i, root := range []struct {
		label, id, purpose string
		n, m               int
		cold               bool
	}{
		{"DA", "m8-fixture-daa-set-01", "candidate_profile_safety_lineage_and_technical_root_succession", 4, 3, false},
		{"RA", "m8-fixture-ra-set-01", "technical_root_recovery_only_no_value_or_compliance_positive", 6, 5, true},
		{"NG", "m8-fixture-ng-set-01", "native_release_profile_activation_and_plane_governance", 6, 4, false},
	} {
		l := []byte{byte(i + 1)}
		id := []byte(root.id)
		unselected := []byte("FIXTURE_UNSELECTED_RULE")
		purposes := tuple([]byte(root.purpose))
		policy := tuple([]byte("DRWA/TECHNICAL_ROOT_POLICY/v1"), []byte(root.id+"-policy"), u64(1), l, purposes,
			unselected, unselected, unselected, tuple(unselected), tuple(unselected), unselected, unselected)
		policyRef := h.Compute(string(tuple([]byte("DRWA/TECHNICAL_ROOT_POLICY_HASH/v1"), policy)))
		roster := func(successor bool) []byte {
			var members [][]byte
			for j := 0; j < root.n; j++ {
				marker := make([]byte, 32)
				copy(marker, []byte("DETACHED-OPAQUE-SLOT"))
				if successor {
					marker[29] = 1
				}
				marker[30], marker[31] = l[0], byte(j+1)
				class := byte(1)
				if root.cold {
					class = 2
				}
				members = append(members, tuple(marker, []byte{class}))
			}
			return tuple(members...)
		}
		body := func(version uint64, members, prevVersion, prevHash []byte) []byte {
			return tuple([]byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), l, id, u64(version), []byte("ED25519_M_OF_N"), u64(uint64(root.m)), members, purposes, prevVersion, prevHash, policyRef)
		}
		oldBody := body(1, roster(false), nil, nil)
		oldHash := h.Compute(string(tuple([]byte("DRWA/TECHNICAL_ROOT_VERSION_HASH/v1"), oldBody)))
		targetBody := body(2, roster(true), u64(1), oldHash)
		targetHash := h.Compute(string(tuple([]byte("DRWA/TECHNICAL_ROOT_VERSION_HASH/v1"), targetBody)))
		oldRef := tuple(l, id, u64(1), oldHash)
		targetRef := tuple(l, id, u64(2), targetHash)
		current := func(version uint64, hash []byte) []byte {
			return tuple([]byte("DRWA/TECHNICAL_ROOT_CURRENT/v1"), l, id, u64(version), hash)
		}
		versionKey := func(ref []byte) int { return len(core.ProtectedKeyPrefix+"DRWA@m8@rootVersion@") + len(ref) }
		identityKey := len(core.ProtectedKeyPrefix+"DRWA@m8@rootVersionIdentity@") + len(tuple(l, id, u64(1)))
		currentKey := len(core.ProtectedKeyPrefix+"DRWA@m8@currentRootAuthority@") + len(l)
		for _, r := range []record{
			{root.label + "/P1-initial-body", oldBody, versionKey(oldRef), "P1"},
			{root.label + "/P1-successor-body", targetBody, versionKey(targetRef), "P1"},
			{root.label + "/P1-version-identity", targetHash, identityKey, "P1"},
			{root.label + "/P1-current-pointer", current(2, targetHash), currentKey, "P1"},
		} {
			measure(r)
		}
		// An unselected candidate field geometry for independently reviewing
		// fence/initial/ACK/terminal representations. These tags are NOT
		// allocations; witness bytes and native GAS/transport overhead excluded.
		transition := digest(root.label + "/transition")
		phase := []byte("ROOT_TARGET_READY_ACK") // longest named root ACK phase
		ackSet := h.Compute(string(tuple(u32(0), u32(1), u32(2))))
		fence := tuple([]byte("DRWA/TECHNICAL_ROOT_FENCE/v1"), l, transition, oldRef, targetRef, []byte{1})
		initial := tuple([]byte("DRWA/TECHNICAL_ROOT_INITIAL/v1"), l, oldRef, []byte{0})
		ack := tuple([]byte("DRWA/TECHNICAL_ROOT_ACK/v1"), l, transition, phase, digest("action"), oldRef, targetRef, ackSet, digest("predecessor"), digest("dependency"), u32(2), digest("local application"))
		terminal := tuple([]byte("DRWA/TECHNICAL_ROOT_TERMINAL/v1"), l, transition, oldRef, targetRef,
			digest("fence"), digest("target"), digest("current"), digest("clear"))
		for _, v := range []struct {
			name  string
			value []byte
		}{
			{"P1-policy-placeholder", policy}, {"candidate-initial", initial}, {"candidate-fence", fence}, {"candidate-ACK", ack}, {"candidate-terminal", terminal},
		} {
			name := root.label + "/" + v.name
			measure(record{name, v.value, len("fixture/r04/" + name), "neutral-fixture"})
		}
		t.Logf("R04_GEOMETRY %s roster_count=%d threshold=%d roster_bytes=%d old_ref_bytes=%d target_ref_bytes=%d", root.label, root.n, root.m, len(roster(false)), len(oldRef), len(targetRef))
	}
	// Detached signature-count geometry, not actual signature execution or
	// authorization. Option A successor topology equals current M8 topology.
	for _, c := range []struct {
		name             string
		minimum, maximum int
	}{
		{"DA-normal", 3 + 4 + 3, 4 + 6 + 4}, {"DA-recovery", 5 + 4 + 3, 6 + 6 + 4}, {"RA-normal", 5 + 4 + 5, 6 + 6 + 6},
		{"NG-consent-option-A", 4 + 4, 6 + 6},
	} {
		t.Logf("R04_SIGNATURE_GEOMETRY %s minimum=%d maximum=%d stock_V9_VerifyEd25519_only_min=%d max=%d", c.name, c.minimum, c.maximum, c.minimum*2000000, c.maximum*2000000)
	}
	t.Logf("R04_BOUNDARY %s", fmt.Sprint("exact native Batch fit/one-byte-short tested; no installed limits, signature/proof bytes or full ceremony gas certified"))
}

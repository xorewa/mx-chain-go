package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualR24SP248Entry271CurrentProfile(t *testing.T) {
	const programme = "synthetic-sp2-03-programme-2"
	for _, name := range []string{"exact", "missing", "wrong programme", "old version", "unknown selector", "duplicate profile", "unavailable material"} {
		t.Run(name, func(t *testing.T) {
			store := qualRegistrationStore(t, 0)
			gate := sp238Gate(t, store)
			raw, ref, err := encodeSyntheticSupplyProfile(gate.codec, programme, 1)
			require.NoError(t, err)
			other, otherRef, err := encodeSyntheticSupplyProfile(gate.codec, programme, 2)
			require.NoError(t, err)
			if name == "unknown selector" {
				raw = append(append([]byte(nil), raw...), 0)
				ref.Hash = gate.codec.hasher.Compute(string(raw))
			}
			ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
				b.programID = []byte(programme)
				if name != "missing" {
					b.dependencies = append(b.dependencies, ref)
				}
				if name == "duplicate profile" {
					b.dependencies = append(b.dependencies, otherRef)
				}
			})
			skip := -1
			for i, r := range ceb.references {
				if string(r.Kind) == syntheticSupplyPolicyKind {
					if string(r.Version) == string(ref.Version) {
						ceb.materials[i] = raw
					} else {
						ceb.materials[i] = other
					}
					if name == "unavailable material" {
						skip = i
					}
				}
			}
			ceb.install(t, gate, skip)
			_, err = store.Commit()
			require.NoError(t, err)
			before, journal := qualSP224State(t, store)
			wantProgramme, wantVersion := programme, uint64(1)
			if name == "wrong programme" {
				wantProgramme = "synthetic-sp2-03-programme-1"
			}
			if name == "old version" {
				wantVersion = 2
			}
			got, err := readCurrentSyntheticSupplyProfile(gate.current, ceb.body.token, ceb.body.epoch, ceb.hash, wantProgramme, wantVersion)
			if name == "exact" {
				require.NoError(t, err)
				require.Equal(t, raw, got)
				got[0] ^= 1
				again, err := readCurrentSyntheticSupplyProfile(gate.current, ceb.body.token, ceb.body.epoch, ceb.hash, wantProgramme, wantVersion)
				require.NoError(t, err)
				require.Equal(t, raw, again)
				_, err = readCurrentSyntheticSupplyProfile(gate.current, ceb.body.token, 2, ceb.hash, wantProgramme, wantVersion)
				require.Error(t, err)
			} else {
				require.Error(t, err)
				require.Nil(t, got)
			}
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	_, err := readCurrentSyntheticSupplyProfile(nil, nil, 0, nil, programme, 1)
	require.ErrorIs(t, err, errSupplyAccounting)
}

// The collaborator may become unavailable after an earlier successful read.
// No material from the earlier observation is returned in that case.
type qual271ProfileRevalidationHost struct {
	currentLocalHost
	currentReads int
}

func (h *qual271ProfileRevalidationHost) VerifyCurrent(token, pointer, body []byte) error {
	h.currentReads++
	if h.currentReads == 2 {
		return errCurrentLocalDependency
	}
	return h.currentLocalHost.VerifyCurrent(token, pointer, body)
}

func TestQualR24SP248Entry271ProfileRevalidation(t *testing.T) {
	const programme = "synthetic-sp2-03-programme-2"
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	raw, ref, err := encodeSyntheticSupplyProfile(gate.codec, programme, 1)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) { b.programID = []byte(programme); b.dependencies = append(b.dependencies, ref) })
	for i, r := range ceb.references {
		if string(r.Kind) == syntheticSupplyPolicyKind {
			ceb.materials[i] = raw
		}
	}
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	reader := *gate.current
	host := &qual271ProfileRevalidationHost{currentLocalHost: reader.host}
	reader.host = host
	before, journal := qualSP224State(t, store)
	got, err := readCurrentSyntheticSupplyProfile(&reader, ceb.body.token, ceb.body.epoch, ceb.hash, programme, 1)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, got)
	require.Equal(t, 2, host.currentReads)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Package 26.1 (SP2-26, P11: Plan L570; Part A L6317-6322 item 11,
// L5426, L5441-5442). In-process qualification of the existing local
// dependency gate at its row interface with the one CEB decoder. The CEB, its
// dependencies and their materials are the SYNTHETIC SP2-38 fixtures
// (sp238NewCEB): no admitted CEB, canonical import or appointed authority,
// and nothing runs on any network.

// 26.1: the dependency hash of the row interface is the one commitment over
// the COMPLETE dependency list the one admitted CEB decoder selects (every
// authority set by purpose, the manifest/profile and every other dependency;
// Part A L5426, L5441-5442), in the node's own state. The same CEB is
// answered with exactly that hash; a list with one member fewer, one member
// more (even one that is held locally), one member of another version, the
// authority bundle alone or the manifest alone is refused, and the refusals
// write nothing.
func TestQualClaudePkg261SelectedCompleteDependencyList(t *testing.T) {
	token := []byte("TOKEN-abcdef")
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", nil)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	ceb.install(t, gate, -1)

	// The selected list: the CEB's own decoder, and its kinds.
	references, err := (&cebDecoder{gate.codec}).Dependencies(ceb.raw)
	require.NoError(t, err)
	require.Equal(t, ceb.references, references)
	kinds := map[string]int{}
	for _, r := range references {
		kinds[string(r.Kind)]++
	}
	require.Equal(t, map[string]int{cebAuthorityKind + "PROGRAM_ADMINISTRATION": 1, cebAuthorityKind + "PROGRAM_RECOVERY": 1,
		cebManifestKind: 1, "gas-schedule": 1, "schema": 1}, kinds)

	// The interface's answer is the commitment over exactly that list, as the
	// independent test definition computes it (owner entry 52, 26-A).
	hash, commitment, err := gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	require.Equal(t, ceb.hash, hash)
	require.Equal(t, sp226Commitment(references), commitment)
	require.NoError(t, gate.VerifyCurrent(token, 1, ceb.hash, commitment))

	refused := func(label string, list []LocalDependencyReference) {
		t.Helper()
		other, e := LocalDependencyCommitment(blake2b.NewBlake2b(), list)
		require.NoError(t, e, label)
		require.NotEqual(t, commitment, other, label)
		root, journal := qualSP224State(t, store)
		require.ErrorIs(t, gate.VerifyCurrent(token, 1, ceb.hash, other), errCurrentLocalDependency, label)
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, afterJournal, label)
	}
	for i := range references {
		subset := append(append([]LocalDependencyReference(nil), references[:i]...), references[i+1:]...)
		refused("without "+string(references[i].Kind), subset)
		changed := append([]LocalDependencyReference(nil), references...)
		changed[i] = LocalDependencyReference{references[i].Kind, references[i].ID, append(bytes.Clone(references[i].Version), 0), references[i].Hash}
		refused(string(references[i].Kind)+" of another version", changed)
	}
	extra := LocalDependencyReference{[]byte("profile-parser"), []byte("held"), []byte{1}, sp226Hash([]byte("held material"))}
	require.NoError(t, gate.installDependency(extra, []byte("held material")))
	refused("one member more, held locally", append(append([]LocalDependencyReference(nil), references...), extra))
	var authorities []LocalDependencyReference
	for _, r := range references {
		if bytes.HasPrefix(r.Kind, []byte(cebAuthorityKind)) {
			authorities = append(authorities, r)
		}
	}
	refused("the authority sets alone", authorities)
	refused("the manifest alone", []LocalDependencyReference{ceb.body.manifest})

	// The answer after the store is committed and reopened, on a gate rebuilt
	// with the same one decoder, is the same.
	reopened := qualSP224Reopen(t, store)
	again := sp238Gate(t, reopened)
	hash, recommitted, err := again.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	require.Equal(t, ceb.hash, hash)
	require.Equal(t, commitment, recommitted)
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: the existing F1/SP2-27 synthetic local owners supply the
// component inputs. No admission, C9 history source, network, restart or
// recovery is represented. Unlike the existing current-head ordering tests,
// this checks the actual historical records retained by successive staging,
// including a refusal after the predecessor history would have been written.
// Tracker L93, Part A L6337-6340 and L11147-11148.
func TestQualQ14SP254RetainedHistoryAndExactFloor(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	history := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, history.bindHistory())
	key, err := w.o.key(subject)
	require.NoError(t, err)

	unchanged := func(run func()) {
		t.Helper()
		root, journal := w.n.root(), w.n.store.JournalLen()
		run()
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
	}
	readRefused := func(want error) {
		t.Helper()
		unchanged(func() {
			inventory, err := history.ReadPreOpenEffectInventory(token, w.p.context.CEBEpoch, w.p.context.CEBHash)
			require.ErrorIs(t, err, want)
			require.Nil(t, inventory)
		})
	}

	// No explicit initial head is not an inactive, proved inventory.
	readRefused(ErrEmergencyHead)

	steps := []struct {
		operation string
		mask      uint64
	}{
		{EmergencyInitialize, 0},
		{EmergencyAdd, 1},
		{EmergencyAdd, 3},
		{EmergencyRelease, 0},
	}
	type expectedVersion struct {
		raw []byte
		id  []byte
	}
	var retained []expectedVersion
	var previousID []byte

	for i, step := range steps {
		version := uint64(i + 1)
		block := w.n.next(false)
		require.NoError(t, w.n.begin(block))
		c, _, predecessor := sp254Candidate(t, w, subject, step.operation, step.mask)

		if step.operation == EmergencyRelease {
			// Hold the candidate and predecessor fixed, establish the complete
			// floor for each fixture, then omit release proofs from the
			// existing synthetic bundle. Native authorization decides.
			ea := scopedAuthorityRequirement{scopedEA, "add", scopedCurrent}
			pa := scopedAuthorityRequirement{scopedPA, "release", scopedCurrent}
			pr := scopedAuthorityRequirement{scopedPR, "release", scopedCurrent}
			for _, specimen := range []struct {
				highImpact bool
				incomplete []scopedAuthorityRequirement
			}{
				{false, []scopedAuthorityRequirement{pa}},
				{false, []scopedAuthorityRequirement{ea}},
				{true, []scopedAuthorityRequirement{pa, pr}},
			} {
				w.f.s.v.highImpact = specimen.highImpact
				good := sp254Body(t, w, c)
				unchanged(func() {
					require.NoError(t, w.o.Admit(key, version, predecessor, good))
				})
				proposal := sp254Proposal(c, sp254Authorize(t, w, c, specimen.incomplete))
				unchanged(func() {
					require.ErrorIs(t, w.stage(proposal), errInvalidAuthoritySignatures)
				})
				// The rejected transaction must not leave the historical
				// predecessor that stageProposal attempts to retain.
				unchanged(func() {
					historyKey, err := history.historyKey(subject, version-1)
					require.NoError(t, err)
					raw, err := w.o.heads.read(historyKey)
					require.NoError(t, err)
					require.Empty(t, raw)
					_, entry, err := history.history(subject, version-1)
					require.ErrorIs(t, err, ErrEmergencyHead)
					require.Nil(t, entry)
				})
			}
		}

		// Current remains the predecessor while the next candidate is pending.
		require.NoError(t, w.stage(w.proposal(subject, step.operation, step.mask)))
		unchanged(func() {
			prior, err := w.o.CurrentHead(subject)
			require.NoError(t, err)
			if i == 0 {
				require.Nil(t, prior)
			} else {
				require.Equal(t, version-1, prior.Version)
				require.Equal(t, previousID, prior.RestrictionID)
			}
		})
		readRefused(ErrEmergencyHead)
		w.finalize(block)

		// Bind expectations independently to the requested sequence, and
		// capture the actual canonical bytes before they can be overwritten.
		var final []byte
		unchanged(func() {
			current, _, err := w.o.currentCandidate(subject)
			require.NoError(t, err)
			require.NotNil(t, current)
			require.Equal(t, version, current.head.Version)
			require.Equal(t, step.mask, current.head.Mask)
			require.Equal(t, step.mask != 0, current.head.Active)
			require.Equal(t, step.operation, current.operation)
			require.Equal(t, uint64(i), current.previousVersion)
			require.True(t, bytes.Equal(previousID, current.previousID))
			previousID = bytes.Clone(current.head.RestrictionID)
			raw, _, err := w.o.heads.final(key)
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			final = bytes.Clone(raw)
			for j, want := range retained {
				_, entry, err := history.history(subject, uint64(j+1))
				require.NoError(t, err)
				require.Equal(t, want.raw, entry.raw)
				require.Equal(t, want.id, entry.candidate.head.RestrictionID)
				require.Equal(t, steps[j].operation, entry.candidate.operation)
				require.Equal(t, steps[j].mask, entry.candidate.head.Mask)
				require.Equal(t, uint64(j), entry.candidate.previousVersion)
				if j > 0 {
					require.Equal(t, retained[j-1].id, entry.candidate.previousID)
				}
				require.Equal(t, make([]byte, int(w.o.args.Coordinator.NumberOfShards())*w.o.codec.hasher.Size()), entry.proofs)
			}
			// Current head is not itself a dispatched or retained history.
			_, missing, err := history.history(subject, version)
			require.ErrorIs(t, err, ErrEmergencyHead)
			require.Nil(t, missing)
		})
		retained = append(retained, expectedVersion{raw: final, id: bytes.Clone(previousID)})

		if i == 0 {
			readRefused(ErrEmergencyHead) // exact first-version history is absent
		} else {
			// Real prior histories now exist. No funding or terminal proof
			// was supplied; they must not be treated as a complete inventory.
			readRefused(errSetupControlCompletion)
		}
	}

	// Retain the final lift through the existing dispatch writer. Only local
	// output construction is exercised; no transport or application occurs.
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	output, err := history.dispatch(subject, 1000)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(output), int(w.o.args.Coordinator.NumberOfShards()))
	w.n.commit(block)
	unchanged(func() {
		_, entry, err := history.history(subject, uint64(len(steps)))
		require.NoError(t, err)
		require.Equal(t, retained[len(steps)-1].raw, entry.raw)
		require.Equal(t, uint64(len(steps)-1), entry.candidate.previousVersion)
		require.Equal(t, retained[len(steps)-2].id, entry.candidate.previousID)
		require.Equal(t, EmergencyRelease, entry.candidate.operation)
		require.Zero(t, entry.candidate.head.Mask)
		require.False(t, entry.candidate.head.Active)
		require.Equal(t, make([]byte, int(w.o.args.Coordinator.NumberOfShards())*w.o.codec.hasher.Size()), entry.proofs)
	})
	// Retained and dispatched does not mean proven or terminal.
	readRefused(errSetupControlCompletion)
}

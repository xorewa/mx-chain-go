package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The selected subject is a real encoded native terminal record. A missing
// trie node at any of its reads must retain its node-local class and cause.
func TestQualY14TerminalPositionSubjectRetainsNativeReadFaults(t *testing.T) {
	store, roots, source, _ := qualR50D4WriterFixture(t, "")
	call := func() error { return readTerminalPositionSubject(roots, source.facts, 1) }
	require.NoError(t, call())
	before := store.JournalLen()
	qualR57EveryPositionNodeLocal(t, store, call, "terminal position subject")
	require.Equal(t, before, store.JournalLen())
}

// A correctly encoded local position cannot satisfy another retained hash.
func TestQualY14TerminalPositionSubjectRejectsWrongHash(t *testing.T) {
	store, roots, source, _ := qualR50D4WriterFixture(t, "")
	require.NoError(t, readTerminalPositionSubject(roots, source.facts, 1))
	before := store.JournalLen()
	source.facts.requirement.subject.hash = bytes.Repeat([]byte{0x7e}, roots.codec.hasher.Size())
	err := readTerminalPositionSubject(roots, source.facts, 1)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, before, store.JournalLen())
}

// The retained hash may match an encoded position whose token is different
// from the independently classified subject. That still cannot authorize it.
func TestQualY14TerminalPositionSubjectRejectsWrongEncodedToken(t *testing.T) {
	store, roots, source, _ := qualR50D4WriterFixture(t, "")
	require.NoError(t, readTerminalPositionSubject(roots, source.facts, 1))
	key := source.facts.requirement.subject.key
	account, err := roots.codec.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	position, err := roots.decodePositionRecord(raw)
	require.NoError(t, err)
	position.token = []byte("OTHER-abcdef")
	changed, err := roots.encodePositionRecord(position)
	require.NoError(t, err)
	qualRecordPut(t, store, key, changed)
	source.facts.requirement.subject.hash = roots.codec.hasher.Compute(string(changed))
	before := store.JournalLen()
	err = readTerminalPositionSubject(roots, source.facts, 1)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, before, store.JournalLen())
}

// A valid activation frame for a different state is not the selected
// WindDownDeny state of the terminal subject.
func TestQualY14TerminalPositionSubjectRejectsOtherActivationState(t *testing.T) {
	store, roots, source, _ := qualR50D4WriterFixture(t, "")
	require.NoError(t, readTerminalPositionSubject(roots, source.facts, 1))
	token := source.facts.requirement.subject.token
	key := append([]byte(registrationActivationPrefix), token...)
	account, err := roots.codec.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	fields, err := roots.codec.decodeActivationParent(raw, token)
	require.NoError(t, err)
	fields[2] = []byte("Active")
	changed, err := roots.codec.frame(fields...)
	require.NoError(t, err)
	qualRecordPut(t, store, key, changed)
	before := store.JournalLen()
	err = readTerminalPositionSubject(roots, source.facts, 1)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, before, store.JournalLen())
}

// A shard replica may receive a canonical encoded requalification start
// while the separate recovery record is absent. It must refuse that start
// before the local journal changes.
func TestQualY14RequalificationStartRequiresRecoveryRecord(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	f.authorize()
	require.NoError(t, f.g.start(f.ctx, f.action, qualRequalEvidence()))
	token := f.proposal.token
	_, raw, err := f.owner.read(token)
	require.NoError(t, err)
	n := sp238SShard(t, 0, f.genesis, sp238SActivation(f.node))
	replica, err := newRequalificationRecords(n.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
	require.NoError(t, err)
	require.NoError(t, replica.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
	_, err = newProgrammeRecoveryRecords(replica, &qualRecoveryHost{}, qualRecoveryClasses, qualRecoveryPurposes)
	require.NoError(t, err)
	before := n.store.JournalLen()
	err = replica.replicateStart(n.context, raw, qualRequalEvidence(), token)
	require.ErrorIs(t, err, errRequalification)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, before, n.store.JournalLen())
}

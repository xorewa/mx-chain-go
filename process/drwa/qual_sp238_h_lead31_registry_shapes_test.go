package drwa

import (
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS lead 31, pinned AS IT IS TODAY. It asserts a disagreement between
// two readers of the registry; it is not a statement that the behaviour is
// right.
//
// Architecture v4.2.8 L4930: the consensus path must not be one that
// "converts a missing registry member that was created through
// `DRWARegisterToken` into an ordinary token."
//
// The registration writes three records in one journal: the member marker,
// the ordinal entry and the count. The metachain's classification rebuilds
// its member set from the count and the entries (readCommittedRegistry); the
// activation, the reopen and the cancellation read the member marker of the
// token directly. On a committed state in which the three records do not
// agree - which no registration produces and which is planted here by hand -
// this is what the classification does at the node's first execution:
//
//   - member and entry and count agree: the token is regulated;
//   - a member marker that no entry within the count names (count 0, the
//     marker alone; and count 0 with marker and entry): NO ERROR, and the
//     token is answered "not regulated" - while the marker the activation
//     reads says it is a member;
//   - an entry within the count whose member marker is absent: refused, a
//     DRWA execution error;
//   - a count above the entries: refused;
//   - a count record absent: refused.
func TestQualSP238ClassificationOnARegistryWhoseRecordsDoNotAgree(t *testing.T) {
	const token = "TOKEN-abcdef"
	memberKey := append([]byte(registryMemberKeyPrefix), token...)
	count := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	type shape struct {
		member, entry bool
		count         []byte
		refused       bool
		regulated     bool
	}
	for label, s := range map[string]shape{
		"member, entry and count agree":                  {member: true, entry: true, count: count(1), regulated: true},
		"the member marker alone, count 0":               {member: true, count: count(0)},
		"member marker and entry, count 0":               {member: true, entry: true, count: count(0)},
		"an entry within the count without its marker":   {entry: true, count: count(1), refused: true},
		"a count above the entries":                      {member: true, entry: true, count: count(2), refused: true},
		"member marker and entry, the count record gone": {member: true, entry: true, count: []byte{}, refused: true},
	} {
		t.Run(label, func(t *testing.T) {
			args := qualReaderArgs(false)
			user, peer := qualGenesisAccountsFromArgs(t, args), qualGenesisAccounts(t, false)
			qualSP225Provision(t, user)
			if s.member {
				sp238Put(t, user, memberKey, []byte{1})
			}
			if s.entry {
				sp238Put(t, user, registryEntryKey(0), []byte(token))
			}
			sp238Put(t, user, []byte(registryCountKey), s.count)
			_, err := user.Commit()
			require.NoError(t, err)

			f := qualSP225Install(t, args, user, peer)
			err = f.owner.BeginExecution()
			if s.refused {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				return
			}
			require.NoError(t, err)
			regulated, err := f.owner.ClassifyToken([]byte(token))
			require.NoError(t, err, "the classification reports nothing")
			require.Equal(t, s.regulated, regulated)

			if s.member && !s.regulated {
				t.Logf("SP2-38_LEAD31 %s: classification says NOT regulated without error; the member marker says member", label)
			}
		})
	}
}

// The other reader: the issuer's activation through the real processor. In
// this world the classification's member set is the world's own registry
// (two other tokens, count 2, built through the registry transport, which
// refuses a count that is not the number of members presented - so the count
// is left as it is here). The token under activation has, as planted, its
// member marker and no entry within the count: the classification of the
// same world answers "not regulated" for it, without error, before and after.
// The activation reads the member marker only (activationIngress.go, the
// precheck; activationRecords.go, the owner's write): with the marker it
// ACTIVATES the token, with or without an entry naming it; without the
// marker it is a denial, with or without an entry. The reopen and the
// cancellation were read, not run here: the reopen reads the marker only,
// the cancellation the marker and a count that is not zero.
func TestQualSP238ActivationReadsTheMemberMarkerOnly(t *testing.T) {
	for label, c := range map[string]struct{ member, entry bool }{
		"the member marker, no entry naming the token":    {true, false},
		"the member marker and an entry beyond the count": {true, true},
		"an entry beyond the count without the marker":    {false, true},
		"no registry record of the token":                 {false, false},
	} {
		e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			marker, entry := []byte(nil), []byte(nil)
			if c.member {
				marker = []byte{1}
			}
			if c.entry {
				entry = e.token
			}
			e.put(accounts, append([]byte(registryMemberKeyPrefix), e.token...), marker)
			e.put(accounts, registryEntryKey(7), entry)
		}})
		regulated, err := e.r.w.candidate.classifyOwn(e.token)
		require.NoError(t, err, label)
		require.False(t, regulated, "%s: the classification does not hold the token", label)
		if !c.member {
			e.refused(label)
			continue
		}
		code, err := e.r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, code, label)
		fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
		require.Len(t, fields, 4, label)
		require.Equal(t, "Active", string(fields[2]), label)
		regulated, err = e.r.w.candidate.classifyOwn(e.token)
		require.NoError(t, err, label)
		require.False(t, regulated, "%s: activated, and still not in the classification's set", label)
	}
}

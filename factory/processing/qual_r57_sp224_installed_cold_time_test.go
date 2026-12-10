package processing

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	drwaTime "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The real transaction-route factory, ordinary metachain issue and pause,
// and a disk-backed native account-store reopen. No runtime authority or
// external execution receipt is implied by this local comparison.
func TestQualR57SP224InstalledColdTimeOrdinaryReplay(t *testing.T) {
	type observed struct {
		initial, issued, final     []byte
		issueResults, pauseResults []data.TransactionHandler
		issueLogs, pauseLogs       []*vmcommon.LogEntry
		issuedView, pausedView     *vmcommon.VMOutput
		token                      string
	}
	run := func(t *testing.T, enabled, restart bool) observed {
		t.Helper()
		path := filepath.Join(t.TempDir(), "state")
		open := func(root []byte) *state.AccountsDB {
			db := integrationtests.CreateAccountsDB(integrationtests.CreateStorer(path), &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
			require.NotNil(t, db)
			if root != nil {
				require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			}
			return db
		}
		closeStore := func(db *state.AccountsDB, root []byte) {
			view, err := db.GetTrie(root)
			require.NoError(t, err)
			manager := view.GetStorageManager()
			require.NoError(t, view.Close())
			require.NoError(t, db.Close())
			require.NoError(t, manager.Close())
		}
		db := open(nil)
		records, retainedBytes, perEpoch := qualSP225NodeBudget()
		qualSP225PopulateGenesisStore(t, db, records, retainedBytes, perEpoch, qualSP225Regulated)
		initial, err := db.RootHash()
		require.NoError(t, err)
		newNode := func() *qualSP225Node {
			base, flags := qualLanetP43Flags(), qualLanetP43Flags()
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
				if flag == common.SupernovaFlag {
					return epoch >= 12
				}
				return base.IsFlagEnabled(flag)
			}
			return qualLanetP43MetaNodeWith(t, enabled, db, flags)
		}
		node := newNode()
		refusal := func(check func() error) {
			t.Helper()
			root, e := db.RootHash()
			require.NoError(t, e)
			journal := db.JournalLen()
			require.ErrorIs(t, check(), drwaTime.ErrInactiveHeaderTime)
			after, e := db.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, after)
			require.Equal(t, journal, db.JournalLen())
		}
		var previous *drwaTime.HeaderTimeContext
		begin := func(round, ms uint64) (*drwaTime.HeaderTimeContext, func()) {
			t.Helper()
			header := qualSP224Header(core.MetachainShardId, 12, round, ms)
			require.NoError(t, header.SetNonce(5+round-440))
			if !enabled {
				require.NoError(t, node.hook.SetEpochStartHeader(header))
				require.NoError(t, node.hook.SetCurrentHeader(header))
				require.Nil(t, node.owner)
				require.Equal(t, ms, node.hook.CurrentTimeStampMs())
				return nil, func() {}
			}
			// The actual reconstructed hook has no live time before the
			// native installer runs. The previous operation is not reusable.
			refusal(func() error { _, e := node.hook.EvaluatedHeaderTimeContext(); return e })
			context, end, err := qualSP224Evaluate(t, node.hook, header)
			require.NoError(t, err)
			require.NotNil(t, context)
			expectedHash, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), header)
			require.NoError(t, err)
			hash, shard := context.HeaderIdentity()
			require.Equal(t, expectedHash, hash)
			require.Equal(t, core.MetachainShardId, shard)
			locus, epoch, nonce, actualRound, err := context.ExecutionCoordinates()
			require.NoError(t, err)
			require.Equal(t, core.MetachainShardId, locus)
			require.EqualValues(t, 12, epoch)
			require.Equal(t, 5+round-440, nonce)
			require.Equal(t, round, actualRound)
			actualMs, err := context.Milliseconds()
			require.NoError(t, err)
			require.EqualValues(t, ms, actualMs)

			calls := 0
			observe := func() (*vmcommon.VMOutput, error) {
				calls++
				return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
			}
			value, err := drwaTime.WithHeaderTime(node.hook, context, observe)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, value.ReturnCode)
			require.Equal(t, 1, calls)
			if previous != nil {
				refusal(func() error {
					value, e := drwaTime.WithHeaderTime(node.hook, previous, observe)
					require.Nil(t, value)
					return e
				})
				require.Equal(t, 1, calls, "a stale context never invokes the read")
			}
			require.NoError(t, node.owner.BeginExecution())
			return context, end
		}
		commit := func(context *drwaTime.HeaderTimeContext, end func()) []byte {
			t.Helper()
			if enabled {
				current, e := node.hook.EvaluatedHeaderTimeContext()
				require.NoError(t, e)
				require.Same(t, context, current)
			}
			root, e := db.Commit()
			require.NoError(t, e)
			require.Zero(t, db.JournalLen())
			if enabled {
				_, e = node.peer.Commit()
				require.NoError(t, e)
				require.NoError(t, node.owner.Committed())
				end()
				refusal(func() error { _, e := context.Milliseconds(); return e })
				refusal(func() error { _, e := node.hook.EvaluatedHeaderTimeContext(); return e })
				previous = context
			}
			return bytes.Clone(root)
		}
		context, end := begin(440, 1234567)
		send, out := qualLanetP43MetaTxs(t, node)
		issue := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte("ORDCOLD"), big.NewInt(1000).Bytes(), []byte{2}, []byte("canPause"), []byte("true"))
		issue.CallValue = big.NewInt(1000)
		code, err := send(qualLanetP43TxOf(issue, 0))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		token := qualLanetP43TokenFromLogs(out.logs, "issue")
		require.NotEmpty(t, token)
		issueResults, issueLogs := out.results, out.logs
		issued := commit(context, end)
		require.NotEqual(t, initial, issued)
		issuedView, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, issuedView.ReturnCode)
		if restart {
			require.NoError(t, node.hook.Close())
			closeStore(db, issued)
			db = open(issued)
			root, e := db.RootHash()
			require.NoError(t, e)
			require.Equal(t, issued, root)
			require.Zero(t, db.JournalLen())
			oldFactory := node.pcf
			node = newNode()
			require.NotSame(t, oldFactory, node.pcf)
			view, e := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
			require.NoError(t, e)
			require.Equal(t, issuedView, view)
		}
		context, end = begin(441, 1234568)
		send, out = qualLanetP43MetaTxs(t, node)
		account, err := db.LoadAccount(issue.CallerAddr)
		require.NoError(t, err)
		code, err = send(qualLanetP43TxOf(qualSP225ESDTCall("pause", []byte(token)), account.GetNonce()))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.NotEmpty(t, out.logs)
		final := commit(context, end)
		require.NotEqual(t, issued, final)
		pausedView, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, pausedView.ReturnCode)
		require.NotEqual(t, issuedView, pausedView)
		require.NoError(t, node.hook.Close())
		closeStore(db, final)
		return observed{initial: initial, issued: issued, final: final, issueResults: issueResults, pauseResults: out.results,
			issueLogs: issueLogs, pauseLogs: out.logs, issuedView: issuedView, pausedView: pausedView, token: token}
	}
	want := run(t, false, false)
	for _, tc := range []struct {
		name             string
		enabled, restart bool
	}{
		{"ordinary cold restart", false, true},
		{"installed uninterrupted", true, false},
		{"installed cold restart", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, want, run(t, tc.enabled, tc.restart), "ordinary results and committed roots remain exact")
		})
	}
}

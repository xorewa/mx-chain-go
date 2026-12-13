package processing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

const (
	sp267BudgetKey       = "DRWA@scopedAdmission@budget"
	sp267Epoch           = 12
	sp267GasLimit        = 60_000_000
	sp267CancellationGas = 3_000_000 // Existing SP2-38 synthetic fixture input.
)

type sp267TrieWork struct {
	reads, readBytes, writes, writeBytes uint64
}

type sp267Measurement struct {
	account, data sp267TrieWork
	feeAtomic     uint64
}

var (
	// Expectations are the exact synthetic fixture values independently
	// reproduced by X04 for the three arms on 4cf578e7b8ee.
	sp267OpenMeasurement = sp267Measurement{
		account:   sp267TrieWork{reads: 18, readBytes: 1_944, writes: 3, writeBytes: 324},
		data:      sp267TrieWork{reads: 29, readBytes: 7_553, writes: 2, writeBytes: 1_411},
		feeAtomic: 59_999_999,
	}
	sp267ExpiryReadMeasurement = sp267Measurement{
		account: sp267TrieWork{reads: 2, readBytes: 216},
		data:    sp267TrieWork{reads: 2, readBytes: 1_571},
	}
	sp267ExpiredRegistrationMeasurement = sp267Measurement{
		account:   sp267TrieWork{reads: 8, readBytes: 864, writes: 1, writeBytes: 108},
		data:      sp267TrieWork{reads: 3, readBytes: 3_010},
		feeAtomic: 60_000_000,
	}
	sp267Measurements = map[[2]string]sp267Measurement{
		{"CANCELLED", "open"}:        sp267OpenMeasurement,
		{"CONSUMED", "open"}:         sp267OpenMeasurement,
		{"EXPIRED-RETAINED", "open"}: sp267OpenMeasurement,
		{"CANCELLED", "cancel"}: {
			account:   sp267TrieWork{reads: 13, readBytes: 1_404, writes: 3, writeBytes: 324},
			data:      sp267TrieWork{reads: 12, readBytes: 10_033, writes: 2, writeBytes: 1_416},
			feeAtomic: 59_999_999,
		},
		{"CANCELLED", "repeat"}: {
			account:   sp267TrieWork{reads: 5, readBytes: 540, writes: 1, writeBytes: 108},
			data:      sp267TrieWork{reads: 1, readBytes: 1_446},
			feeAtomic: 60_000_000,
		},
		{"CONSUMED", "register"}: {
			account:   sp267TrieWork{reads: 76, readBytes: 8_210, writes: 13, writeBytes: 1_406},
			data:      sp267TrieWork{reads: 136, readBytes: 46_075, writes: 19, writeBytes: 5_764},
			feeAtomic: 59_819_999,
		},
		{"CONSUMED", "repeat"}: {
			account:   sp267TrieWork{reads: 8, readBytes: 869, writes: 1, writeBytes: 109},
			data:      sp267TrieWork{reads: 3, readBytes: 3_042},
			feeAtomic: 60_000_000,
		},
		{"EXPIRED-RETAINED", "at-expiry"}:                sp267ExpiryReadMeasurement,
		{"EXPIRED-RETAINED", "after-expiry"}:             sp267ExpiryReadMeasurement,
		{"EXPIRED-RETAINED", "post-expiry-registration"}: sp267ExpiredRegistrationMeasurement,
		{"EXPIRED-RETAINED", "repeat"}:                   sp267ExpiredRegistrationMeasurement,
	}
)

func sp267World(t *testing.T, cancellation *sp267CancellationObserver) (*qualSP238Registering, *s11MetaMeter, func()) {
	t.Helper()
	db, _, meter := s11MetaStore(t, false)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	qualSP225PopulateGenesisStore(t, db, 100, 1<<20, 50)
	r, end := qualSP238RegisteringWithEvaluation(t, core.FungibleESDT, true, db, cancellation)
	return r, meter, end
}

func sp267MeasureWork(t *testing.T, meter *s11MetaMeter, arm, action string, run func()) {
	t.Helper()
	want, ok := sp267Measurements[[2]string{arm, action}]
	require.True(t, ok, "missing measurement expectation for %s/%s", arm, action)
	meter.mu.Lock()
	meter.work, meter.active = s11MetaWork{}, true
	meter.mu.Unlock()
	defer func() {
		meter.mu.Lock()
		work := meter.work
		meter.active = false
		meter.mu.Unlock()
		account := sp267TrieWork{reads: work.accountReads, readBytes: work.accountReadBytes,
			writes: work.accountWrites, writeBytes: work.accountWriteBytes}
		data := sp267TrieWork{reads: work.dataReads, readBytes: work.dataReadBytes,
			writes: work.dataWrites, writeBytes: work.dataWriteBytes}
		require.Equal(t, want.account, account, "%s/%s account work", arm, action)
		require.Equal(t, want.data, data, "%s/%s data-trie work", arm, action)
		t.Logf("SP267 work arm=%s action=%s account_reads=%d account_read_bytes=%d account_writes=%d account_write_bytes=%d data_reads=%d data_read_bytes=%d data_writes=%d data_write_bytes=%d",
			arm, action, work.accountReads, work.accountReadBytes, work.accountWrites, work.accountWriteBytes,
			work.dataReads, work.dataReadBytes, work.dataWrites, work.dataWriteBytes)
	}()
	run()
}

func sp267Call(t *testing.T, r *qualSP238Registering, meter *s11MetaMeter, arm, action string, value int64, data string, wantCode vmcommon.ReturnCode) []string {
	t.Helper()
	var hash []byte
	var outcomes []string
	calls := 0
	r.w.transactionResult = func(code vmcommon.ReturnCode, err error) {
		calls++
		require.NoError(t, err)
		require.Equal(t, wantCode, code)
	}
	defer func() { r.w.transactionResult = nil }()
	sp267MeasureWork(t, meter, arm, action, func() {
		hash, outcomes = sp280SendLifecycle(t, r, value, sp267GasLimit, data)
	})
	require.Equal(t, 1, calls)
	fee := r.w.fees[string(hash)]
	require.NotNil(t, fee)
	require.True(t, fee.IsUint64())
	want := sp267Measurements[[2]string{arm, action}]
	require.Equal(t, want.feeAtomic, fee.Uint64(), "%s/%s fee callback", arm, action)
	refund, refunded := r.w.refundGas[string(hash)]
	require.LessOrEqual(t, refund, uint64(sp267GasLimit))
	require.Equal(t, wantCode == vmcommon.Ok, refunded, "%s/%s refund callback presence", arm, action)
	require.Zero(t, refund, "%s/%s refund gas", arm, action)
	t.Logf("SP267 gas arm=%s action=%s limit=%d fee_atomic=%s refund_gas=%d",
		arm, action, sp267GasLimit, fee, refund)
	return outcomes
}

func sp267Refuse(t *testing.T, r *qualSP238Registering, meter *s11MetaMeter, arm, action string, value int64, data, message string) {
	t.Helper()
	db := r.w.node.user
	root, err := db.RootHash()
	require.NoError(t, err)
	before := bytes.Clone(root)
	journal := db.JournalLen()
	outcomes := sp267Call(t, r, meter, arm, action, value, data, vmcommon.UserError)
	// A zero-value error emits only its log. The registration call also
	// returns the value it carried to the metachain in its error SCR.
	if value == 0 {
		require.Len(t, outcomes, 1, "%q", outcomes)
	} else {
		require.Len(t, outcomes, 2, "%q", outcomes)
		require.Equal(t, "result|"+strconv.FormatInt(value, 10)+"|"+message+"|@"+hex.EncodeToString([]byte("user error")), outcomes[1])
	}
	require.True(t, strings.HasPrefix(outcomes[0], "signalError|") && strings.HasSuffix(outcomes[0], "|"+message), "%q", outcomes)
	root, err = db.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, root)
	// The outer SC error path stages one native account save. Its equal
	// root, absence of data-trie writes and committed readback distinguish
	// it from a cancellation or registration state transition.
	require.Equal(t, journal+1, db.JournalLen())
	require.Zero(t, meter.work.dataWrites)
	settled, err := db.Commit()
	require.NoError(t, err)
	require.Equal(t, before, settled)
	require.Zero(t, db.JournalLen())
	t.Logf("SP267 refusal arm=%s action=%s code=%q message=%q root_unchanged=true transaction_journal_delta=1", arm, action, vmcommon.UserError.String(), message)
}

func sp267CommitLeaves(t *testing.T, r *qualSP238Registering) map[string][]byte {
	t.Helper()
	root, err := r.w.node.user.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, root)
	require.Zero(t, r.w.node.user.JournalLen())
	return r17SP267RegistrationLeaves(t, r.w.node.user)
}

func sp267AssertLeaves(t *testing.T, arm, action string, before, after map[string][]byte, wantRecords, wantBytes int) {
	t.Helper()
	records := len(after) - len(before)
	size := r17SP267LogicalBytes(after) - r17SP267LogicalBytes(before)
	require.Equal(t, wantRecords, records, "%s/%s committed census leaf delta", arm, action)
	require.Equal(t, wantBytes, size, "%s/%s committed census byte delta", arm, action)
	t.Logf("SP267 leaves arm=%s action=%s delta_records=%d delta_bytes=%d", arm, action, records, size)
}

// The installed OPEN writer is common to all three isolated probes.
func sp267Open(t *testing.T, r *qualSP238Registering, meter *s11MetaMeter, arm string) (key string, intent, budget []byte) {
	t.Helper()
	store := r.w.node.user
	require.Zero(t, store.JournalLen())
	key = "DRWA@registration@intent@" + string(r.intentID)
	require.Empty(t, r.value(key))
	budget = bytes.Clone(r.value(sp267BudgetKey))
	require.Len(t, budget, 32)

	for _, outcome := range sp267Call(t, r, meter, arm, "open", 0, r.intentCall(), vmcommon.Ok) {
		require.False(t, strings.HasPrefix(outcome, "signalError|"), "%q", outcome)
	}
	intent = drwaBuilders.Frame(r.body, []byte("OPEN"), nil)
	keyBytes := len(core.ProtectedKeyPrefix) + len(key)
	size := uint64(keyBytes + len(intent))
	require.Equal(t, 63, keyBytes)
	require.Len(t, intent, 1_283)
	require.Equal(t, uint64(1346), size)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+size)
	rate := uint64(1)
	if binary.BigEndian.Uint64(budget[16:]) == sp267Epoch {
		rate += binary.BigEndian.Uint64(budget[24:])
	}
	binary.BigEndian.PutUint64(budget[16:], sp267Epoch)
	binary.BigEndian.PutUint64(budget[24:], rate)
	require.Equal(t, intent, r.value(key))
	require.Equal(t, budget, r.value(sp267BudgetKey))
	t.Logf("SP267 retention arm=%s action=open key_bytes=%d value_bytes=%d charged_bytes=%d records=1 epoch_rate=1", arm, keyBytes, len(intent), size)
	return key, intent, budget
}

type sp267CancellationObserver struct {
	*drwa.RegistrationIngress
	t     *testing.T
	calls int
}

// The factory installs its own operation, with this forwarding observer at its
// constructor seam so the test can see the typed error before VM translation.
func (o *sp267CancellationObserver) IntentCancellationOperation(gas, validity uint64) (drwa.LeaseOperation, error) {
	run, err := o.RegistrationIngress.IntentCancellationOperation(gas, validity)
	if err != nil {
		return nil, err
	}
	return func(call drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) {
		o.calls++
		root, err := call.Accounts.RootHash()
		require.NoError(o.t, err)
		before := bytes.Clone(root)
		journal := call.Accounts.JournalLen()

		out, runErr := run(call)
		if o.calls == 1 {
			require.NoError(o.t, runErr)
			require.NotNil(o.t, out)
			require.Equal(o.t, vmcommon.Ok, out.ReturnCode)
			require.Equal(o.t, uint64(59_999_999), call.Input.GasProvided)
			require.Equal(o.t, uint64(56_999_999), out.GasRemaining)
			used := call.Input.GasProvided - out.GasRemaining
			require.Equal(o.t, uint64(sp267CancellationGas), used)
			o.t.Logf("SP267 owner arm=CANCELLED action=cancel gas_provided=%d gas_remaining=%d gas_used=%d", call.Input.GasProvided, out.GasRemaining, used)
		} else {
			require.Equal(o.t, 2, o.calls)
			require.Same(o.t, drwa.ErrRegistrationIngress, runErr)
			require.EqualError(o.t, runErr, "DRWA registration ingress refused")
			require.Nil(o.t, out)
			root, err = call.Accounts.RootHash()
			require.NoError(o.t, err)
			require.Equal(o.t, before, root)
			require.Equal(o.t, journal, call.Accounts.JournalLen())
			o.t.Logf("SP267 owner arm=CANCELLED action=repeat error=%q sentinel=drwa.ErrRegistrationIngress root_unchanged=true journal_unchanged=true", runErr)
		}
		return out, runErr
	}, nil
}

func sp267CancellationCall(r *qualSP238Registering) string {
	// P03, direct/current. Reuse the SP2-38 fixture's scoped certificate
	// grammar, nominal set, predecessor and three synthetic signers.
	frame, u32, u64 := drwaBuilders.Frame, drwaBuilders.U32, drwaBuilders.U64
	set := r.sets[0]
	meta := u32(core.MetachainShardId)
	kind := frame(u32(4), u32(1), []byte("cancellation"), u32(0), nil, meta, meta, r.intentID, r.issuer)
	commitment := r.hash(frame([]byte("DRWA/BOOTSTRAP_INTENT_CANCEL/experimental1"), r.domain, r.intentID, r.digest))
	body := frame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), r.domain, []byte("DRWA/SCOPED_AUTHORITY/experimental1"), u64(1),
		[]byte("programme-scoped Issuer/Program Admission Authority"), set.Scope, frame(r.intentID), kind, commitment,
		set.ID, set.Version, set.BodyHash, u64(0), nil, u64(qualSP238NotBefore), u64(qualSP238NotAfter), nil)
	digest := r.hash(body)
	var indices, signatures [][]byte
	for _, index := range []uint64{0, 2, 4} {
		indices = append(indices, u64(index))
		signatures = append(signatures, ed25519.Sign(set.Keys[index], digest))
	}
	certificate := frame(set.ID, set.BodyHash, set.Version, u64(qualSP238NotBefore), u64(qualSP238NotAfter), frame(indices...), frame(signatures...))
	return drwa.IntentCancellationFunctionName + "@" + hex.EncodeToString(r.intentID) + "@" + hex.EncodeToString(certificate)
}

func TestQualF1SP267CancelledIntentRetainedChargeAfterTrieReload(t *testing.T) {
	const arm = "CANCELLED"
	observer := &sp267CancellationObserver{t: t}
	r, meter, _ := sp267World(t, observer)
	db := r.w.node.user
	intentKey, open, budget := sp267Open(t, r, meter, arm)
	before := sp267CommitLeaves(t, r)
	call := sp267CancellationCall(r)
	for _, outcome := range sp267Call(t, r, meter, arm, "cancel", 0, call, vmcommon.Ok) {
		require.False(t, strings.HasPrefix(outcome, "signalError|"), "%q", outcome)
	}
	require.Equal(t, 1, observer.calls)
	terminal := drwaBuilders.Frame(r.body, []byte("CANCELLED"), nil)
	growth := len(terminal) - len(open)
	require.Equal(t, 5, growth)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(growth))
	require.Equal(t, terminal, r.value(intentKey))
	require.Equal(t, budget, r.value(sp267BudgetKey))
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))

	after := sp267CommitLeaves(t, r)
	changed := make(map[string]bool)
	require.Len(t, after, len(before))
	for key, previous := range before {
		require.Contains(t, after, key)
		if !bytes.Equal(previous, after[key]) {
			changed[key] = true
		}
	}
	prefix := string(core.SystemAccountAddress) + core.ProtectedKeyPrefix
	require.Equal(t, map[string]bool{prefix + intentKey: true, prefix + sp267BudgetKey: true}, changed)
	require.Equal(t, growth, r17SP267LogicalBytes(after)-r17SP267LogicalBytes(before))
	sp267AssertLeaves(t, arm, "cancel", before, after, 0, 5)

	sp267Refuse(t, r, meter, arm, "repeat", 0, call, "DRWA operation refused")
	require.Equal(t, 2, observer.calls)
	root, err := db.RootHash()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Equal(t, after, r17SP267RegistrationLeaves(t, db))
	readback, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, readback)
	require.Zero(t, db.JournalLen())
	t.Logf("SP267 retention arm=%s action=cancel charged_bytes=%d records=0 epoch_rate=0", arm, growth)
}

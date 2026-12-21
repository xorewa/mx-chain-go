package processing

import (
	"bytes"
	stded "crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// x70C04Fields decodes only the public test input's Batch framing. The native
// decoder remains the authority for whether the G6 itself is valid.
func x70C04Fields(t *testing.T, raw []byte) [][]byte {
	t.Helper()
	var fields [][]byte
	for len(raw) != 0 {
		require.Equal(t, byte(0x0a), raw[0])
		n, width := binary.Uvarint(raw[1:])
		require.Positive(t, width)
		require.LessOrEqual(t, n, uint64(len(raw)-1-width))
		fields = append(fields, bytes.Clone(raw[1+width:1+width+int(n)]))
		raw = raw[1+width+int(n):]
	}
	return fields
}

func x70C04Profile(t *testing.T) (config.DRWAInitialProgrammeLimits, map[string]uint64, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/x70_op01_f5_synthetic_inputs.json")
	require.NoError(t, err)
	require.Equal(t, "35b2812144cb15a657ba207e1eed2e24e264a844a5c3b694f9f8c18c729da25d", hex.EncodeToString(x70C04SHA(raw)))
	var input struct {
		InitialProgrammeID     string `json:"initial_programme_id"`
		InitialProgrammeLimits struct {
			Files, FileBytes, AggregateBytes, RecordBytes, FieldBytes, RoleBytes, Members int
			Records, RetainedBytes, NewRecordsPerEpoch                                    uint64
			AdmissionRole, IndependentRole                                                []int
		} `json:"initial_programme_limits"`
		Lifecycle struct {
			GasReserveByStep map[string]string `json:"gasReserveByStep"`
		} `json:"lifecycle"`
	}
	require.NoError(t, json.Unmarshal(raw, &input))
	require.Equal(t, "synthetic-sp2-03-programme-2", input.InitialProgrammeID)
	x := input.InitialProgrammeLimits
	toBytes := func(numbers []int) []byte {
		out := make([]byte, len(numbers))
		for i, n := range numbers {
			require.GreaterOrEqual(t, n, 0)
			require.LessOrEqual(t, n, 255)
			out[i] = byte(n)
		}
		return out
	}
	limits := config.DRWAInitialProgrammeLimits{Files: x.Files, FileBytes: x.FileBytes, AggregateBytes: x.AggregateBytes,
		RecordBytes: x.RecordBytes, FieldBytes: x.FieldBytes, RoleBytes: x.RoleBytes, Members: x.Members,
		Records: x.Records, RetainedBytes: x.RetainedBytes, NewRecordsPerEpoch: x.NewRecordsPerEpoch,
		AdmissionRole: toBytes(x.AdmissionRole), IndependentRole: toBytes(x.IndependentRole)}
	require.NoError(t, limits.Validate())
	prices := make(map[string]uint64)
	for _, step := range []string{"enrol", "admit", "intent", "register"} {
		prices[step], err = strconv.ParseUint(input.Lifecycle.GasReserveByStep[step], 10, 64)
		require.NoError(t, err)
		require.NotZero(t, prices[step])
	}
	return limits, prices, []byte(input.InitialProgrammeID)
}

func x70C04SHA(raw []byte) []byte { digest := sha256.Sum256(raw); return digest[:] }

// A key mirror retains the selected public account's length and shard. It
// never purports to sign for the selected F5 address.
func x70C04KeyOnShard(t *testing.T, keygen crypto.KeyGenerator, shards sharding.Coordinator, selected []byte) (crypto.PrivateKey, []byte) {
	t.Helper()
	for n := 0; n < 1024; n++ {
		key, public := keygen.GeneratePair()
		address, err := public.ToByteArray()
		require.NoError(t, err)
		if len(address) == len(selected) && shards.ComputeId(address) == shards.ComputeId(selected) && !bytes.Equal(address, selected) {
			return key, address
		}
	}
	t.Fatal("no generated key on selected public account shard")
	return nil, nil
}

// Execute the signed original on its source shard, then the installed
// metachain endpoint, then return every result addressed back to this shard.
// The source payer readbacks are actual account state, not fee estimates.
func x70C04Step(t *testing.T, w *qualSP238HLease, source *qualSP218SIssuerShard, payer []byte,
	tx *transaction.Transaction, txHash []byte, receipt *nativeValidation.NativeValidationReceipt, step string, meters *x70C04RouteMeters,
) (string, string, string, string, string, string, []string) {
	t.Helper()
	started := time.Now()
	pre := source.account(payer)
	feeBefore := new(big.Int).Set(source.feeAccumulator.GetAccumulatedFees())
	if meters != nil {
		meters.hash.reset()
	}
	require.NoError(t, source.handler.BeginExecution())
	local := *tx
	code, err := source.txs.ProcessTransaction(&local)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = source.store.Commit()
	require.NoError(t, err)
	require.NoError(t, source.handler.Committed())
	booked := source.account(payer)
	sourceHashCalls, sourceNativeHashCalls := 0, 0
	if meters != nil {
		sourceHashCalls, _, _, sourceNativeHashCalls = meters.hash.snapshot()
	}
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(source.id, core.MetachainShardId), receipt)
	if meters != nil {
		meters.store.begin()
	}
	last, err := w.process(&block.MiniBlock{SenderShardID: source.id, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	if meters != nil {
		work := meters.store.end()
		storage := 100_000*(work.reads+work.writes) + 11_000*work.writtenBytes + 50*work.readBytes
		// Pin the full installed metachain route, including its creator and
		// all repeated native reads. A changed route must be remeasured before
		// its synthetic tariff is reused.
		expected := map[string]x70C04StoreWork{
			"01A":         {reads: 55, readBytes: 8410, writes: 5, writtenBytes: 1596, accountReads: 36, accountWrites: 3},
			"01B":         {reads: 55, readBytes: 10303, writes: 3, writtenBytes: 433, accountReads: 40, accountWrites: 3},
			"01C":         {reads: 29, readBytes: 6390, writes: 2, writtenBytes: 1560, accountReads: 18, accountWrites: 3},
			"01D":         {reads: 137, readBytes: 42077, writes: 19, writtenBytes: 6062, accountReads: 77, accountWrites: 13},
			"03-install":  {reads: 14, readBytes: 3432, writes: 4, writtenBytes: 1134},
			"03-withdraw": {reads: 60, readBytes: 13657, writes: 3, writtenBytes: 418},
		}
		if pinned, ok := expected[step]; ok {
			if strings.HasPrefix(step, "03-") {
				require.Equal(t, pinned.reads, work.reads)
				require.Equal(t, pinned.readBytes, work.readBytes)
				require.Equal(t, pinned.writes, work.writes)
				require.Equal(t, pinned.writtenBytes, work.writtenBytes)
			} else {
				require.Equal(t, pinned, work, "full-route storage/data work changed")
			}
		}
		t.Logf("X70_OP01_ROUTE_STORE step=%s call_bytes=%d reads=%d read_bytes=%d writes=%d written_bytes=%d account_reads=%d account_writes=%d storage_units=%d",
			step, len(tx.Data), work.reads, work.readBytes, work.writes, work.writtenBytes, work.accountReads, work.accountWrites, storage)
		require.Positive(t, work.reads)
		require.Positive(t, work.writes)
	}
	require.NoError(t, err)
	require.Zero(t, last)
	metaHashCalls, metaNativeHashCalls := 0, 0
	if meters != nil {
		all, _, _, native := meters.hash.snapshot()
		metaHashCalls = all - sourceHashCalls
		metaNativeHashCalls = native - sourceNativeHashCalls
	}
	results := append([]data.TransactionHandler(nil), w.results...)
	seen := w.outcome()
	t.Logf("X70_C04_RESULTS nonce=%d count=%d", tx.Nonce, len(results))
	for _, line := range seen {
		require.NotContains(t, line, "signalError|")
	}
	require.NoError(t, source.handler.BeginExecution())
	for _, result := range results {
		scr, ok := result.(*smartContractResult.SmartContractResult)
		if !ok || w.shards.ComputeId(scr.RcvAddr) != source.id {
			continue
		}
		_, err = source.scrs.ProcessSmartContractResult(scr)
		require.NoError(t, err)
	}
	_, err = source.store.Commit()
	require.NoError(t, err)
	require.NoError(t, source.handler.Committed())
	post := source.account(payer)
	if meters != nil {
		all, _, _, native := meters.hash.snapshot()
		minimumIngressCalls := map[string]int{"01A": 24, "01B": 28, "01C": 66, "01D": 221, "03-install": 14, "03-withdraw": 96}[step]
		require.GreaterOrEqual(t, metaNativeHashCalls, minimumIngressCalls, "factory meter must cover native ingress and its installed consumers")
		t.Logf("X70_OP01_ROUTE_HASH step=%s call_bytes=%d source_hash_calls=%d metachain_hash_calls=%d metachain_native_hash_calls=%d metachain_other_hash_calls=%d callback_hash_calls=%d callback_native_hash_calls=%d", step, len(tx.Data), sourceHashCalls, metaHashCalls, metaNativeHashCalls, metaHashCalls-metaNativeHashCalls, all-sourceHashCalls-metaHashCalls, native-sourceNativeHashCalls-metaNativeHashCalls)
	}
	feeAfter := new(big.Int).Set(source.feeAccumulator.GetAccumulatedFees())
	preAmount, ok := new(big.Int).SetString(pre.balance, 10)
	require.True(t, ok)
	bookedAmount, ok := new(big.Int).SetString(booked.balance, 10)
	require.True(t, ok)
	reserve := new(big.Int).Add(core.SafeMul(tx.GasLimit, tx.GasPrice), tx.Value)
	require.Equal(t, new(big.Int).Sub(preAmount, reserve).String(), bookedAmount.String(), "source prebooking")
	if step == "04-activate" {
		// The V9 activation fan-out returns unused original gas in a source
		// SCR. This is a real source-account credit, unlike the OP01/03 calls.
		expected := new(big.Int).Add(bookedAmount, core.SafeMul(45_343_750, tx.GasPrice))
		require.Equal(t, expected.String(), post.balance, "activation refund SCR credit")
	} else {
		require.Equal(t, booked.balance, post.balance, "no refund SCR arrived in the mirror")
	}
	require.Equal(t, strconv.FormatUint(tx.Nonce, 10), pre.nonce)
	require.Equal(t, strconv.FormatUint(tx.Nonce+1, 10), post.nonce)
	t.Logf("X70_C04_FULL_STEP function=%s data_bytes=%d elapsed_ns=%d", bytes.SplitN(tx.Data, []byte("@"), 2)[0], len(tx.Data), time.Since(started).Nanoseconds())
	return pre.balance, pre.nonce, booked.balance, post.balance, post.nonce,
		new(big.Int).Sub(feeAfter, feeBefore).String(), seen
}

func x70C04Original(t *testing.T, w *qualSP238HLease, key crypto.PrivateKey, sender []byte, nonce uint64,
	value *big.Int, gasLimit, gasPrice uint64, call string) (*transaction.Transaction, []byte, *nativeValidation.NativeValidationReceipt) {
	t.Helper()
	s := w.source
	tx := &transaction.Transaction{Nonce: nonce, SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: value,
		GasPrice: gasPrice, GasLimit: gasLimit, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
	message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = s.Signer.Sign(key, message)
	require.NoError(t, err)
	encoded, err := s.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(encoded, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher,
		s.KeyGen, s.Signer, s.Converter, s.Coordinator, s.FeeHandler, s.VerifiedTransactions,
		s.ArgsParser, []byte(s.ChainID), false, s.TxSignHasher, s.VersionChecker, s.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	return intercepted.Transaction().(*transaction.Transaction), intercepted.Hash(), intercepted.NativeValidationReceipt()
}

func x70C04RefusedStep(t *testing.T, w *qualSP238HLease, source *qualSP218SIssuerShard,
	tx *transaction.Transaction, hash []byte, receipt *nativeValidation.NativeValidationReceipt, step string) {
	t.Helper()
	before, err := w.node.user.RootHash()
	require.NoError(t, err)
	require.NoError(t, source.handler.BeginExecution())
	local := *tx
	code, err := source.txs.ProcessTransaction(&local)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = source.store.Commit()
	require.NoError(t, err)
	require.NoError(t, source.handler.Committed())
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	w.pool.AddDataWithNativeValidationReceipt(hash, tx, len(encoded), process.ShardCacherIdentifier(source.id, core.MetachainShardId), receipt)
	last, err := w.process(&block.MiniBlock{SenderShardID: source.id, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{hash}})
	require.NoError(t, err)
	require.Zero(t, last)
	after, err := w.node.user.RootHash()
	require.NoError(t, err)
	t.Logf("X70_UNDERFUNDED_DIAGNOSTIC step=%s outcome=%q", step, w.logs)
	require.Equal(t, before, after, "underfunded native state root")
	seen := w.outcome()
	require.NotEmpty(t, seen)
	refused := false
	for _, line := range seen {
		if step == "01D-late-proof" && strings.HasPrefix(line, "signalError|") {
			refused = true
		}
		if step != "01D-late-proof" && strings.HasPrefix(line, "signalError|") &&
			(strings.Contains(line, "DRWA operation refused") || strings.Contains(line, "DRWA registration driver operation refused") ||
				strings.Contains(line, "not enough gas")) {
			refused = true
		}
	}
	require.True(t, refused, "native refusal for the selected negative")
	if step == "01D-late-proof" {
		t.Logf("X70_OP01_LATE_PROOF_REFUSAL step=%s gas_limit=%d root_unchanged=true refusal_seen=true", step, tx.GasLimit)
	} else {
		t.Logf("X70_OP01_TARIFF_ONE_LESS step=%s gas_limit=%d root_unchanged=true refusal_seen=true", step, tx.GasLimit)
	}
}

type x70C04MirrorObserver struct {
	*drwa.RegistrationIngress
	enrolmentError error
	admissionError error
}

// Count the same core hasher passed to the installed native ingress and
// certificate frame by drwaRegistrationIngress.go. Source and callback counts
// are separated from metachain work; the latter includes ingress and generic
// node hashing and is deliberately a conservative work observation.
type x70C04HashMeter struct {
	hashing.Hasher
	mu           sync.Mutex
	calls, bytes int
	maxBytes     int
	nativeCalls  int
	sites        map[string]int
}

type x70C04RouteMeters struct {
	hash  *x70C04HashMeter
	store *x70C04StoreMeter
}

func (m *x70C04HashMeter) Compute(s string) []byte {
	var callers [64]uintptr
	count := runtime.Callers(2, callers[:])
	frames := runtime.CallersFrames(callers[:count])
	native := false
	site := ""
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, "/process/drwa.") {
			native = true
			site = frame.Function
			break
		}
		if !more {
			break
		}
	}
	m.mu.Lock()
	m.calls++
	m.bytes += len(s)
	m.maxBytes = max(m.maxBytes, len(s))
	if native {
		m.nativeCalls++
		if m.sites == nil {
			m.sites = make(map[string]int)
		}
		m.sites[site]++
	}
	m.mu.Unlock()
	return m.Hasher.Compute(s)
}

func (m *x70C04HashMeter) EmptyHash() []byte { return m.Compute("") }

func (m *x70C04HashMeter) snapshot() (int, int, int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls, m.bytes, m.maxBytes, m.nativeCalls
}

func (m *x70C04HashMeter) reset() {
	m.mu.Lock()
	m.calls, m.bytes, m.maxBytes, m.nativeCalls, m.sites = 0, 0, 0, 0, nil
	m.mu.Unlock()
}

func (m *x70C04HashMeter) observed(t *testing.T, step string, original *transaction.Transaction) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	require.Positive(t, m.calls)
	t.Logf("X70_OP01_STRONG_%s call_bytes=%d hash_calls=%d native_hash_calls=%d hash_input_bytes=%d hash_max_input_bytes=%d gas_limit=%d", step, len(original.Data), m.calls, m.nativeCalls, m.bytes, m.maxBytes, original.GasLimit)
	if step == "01D" {
		type siteCount struct {
			name  string
			calls int
		}
		rows := make([]siteCount, 0, len(m.sites))
		for name, calls := range m.sites {
			rows = append(rows, siteCount{name, calls})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].calls > rows[j].calls })
		for _, row := range rows {
			t.Logf("X70_OP01_HASH_SITE step=%s calls=%d site=%s", step, row.calls, row.name)
		}
	}
}

func (o *x70C04MirrorObserver) EnrolmentOperation(gas uint64) (drwa.LeaseOperation, error) {
	run, err := o.RegistrationIngress.EnrolmentOperation(gas)
	if err != nil {
		return nil, err
	}
	return func(call drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) {
		output, callErr := run(call)
		o.enrolmentError = callErr
		return output, callErr
	}, nil
}

func (o *x70C04MirrorObserver) AdmissionOperation(gas, validity uint64) (drwa.LeaseOperation, error) {
	run, err := o.RegistrationIngress.AdmissionOperation(gas, validity)
	if err != nil {
		return nil, err
	}
	return func(call drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) {
		output, callErr := run(call)
		o.admissionError = callErr
		return output, callErr
	}, nil
}

// This test uses generated transaction and roster keys. Its public G6 mirror
// has the admitted G6's field lengths, 32-byte addresses and 3-of-5 layout;
// it is deliberately not the admitted G6 or an F5 signature.
func TestX70C04GeneratedKeyG6MirrorFourStep(t *testing.T) {
	x70C04RunMirror(t, false, 4)
}

// Each prefix is independently executable; the four-step case retains the
// same state across all originals. Prefix coverage isolates native signature
// counts without a test-only hook in production code.
func TestX70OP01StrongestProofFourStep(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(fmt.Sprintf("through%02d", stop), func(t *testing.T) { x70C04RunMirror(t, true, stop) })
	}
}

// OP03's installation consumes the registered output of the same four-step
// generated-key factory mirror. Its price below is a measurement input, not
// an admitted tariff or a campaign original.
func TestX70BA016FactoryInstallationMirror(t *testing.T) {
	x70C04RunMirror(t, true, 5)
}

func TestX70BA016FactoryWithdrawalMirror(t *testing.T) {
	x70C04RunMirror(t, true, 6)
}

func TestX70BA016UnderfundedFactoryOperations(t *testing.T) {
	for _, step := range []int{5, 6} {
		t.Run(fmt.Sprintf("step_%d", step), func(t *testing.T) { x70C04RunMirror(t, true, step, true) })
	}
}

// OP05 may compare this already admitted Batch A enrolment original on
// scheduled and ordinary branches. This measures one signed mirror original
// once per alternative branch, with no new payer operation or fault variant.
func TestX70BA029ScheduledEnrolmentEconomicMirror(t *testing.T) {
	x70C04RunMirror(t, true, 1)
}

func TestX70OP01StrongestProofTariffBoundary(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(fmt.Sprintf("step%02d", stop), func(t *testing.T) { x70C04RunMirror(t, true, stop, true) })
	}
}

// A corrupted fifth signature in the final certificate reaches the native
// verifier after the previous two five-signature certificates. The route must
// retain no registration state on that late refusal.
func TestX70OP01LateRegistrationProofRefusal(t *testing.T) {
	x70C04RunMirror(t, true, 4, false, true)
}

// This deliberately treats every argument of the first three calls as a
// full RecordBytes item. It is wider than their accepted schemas. The fourth
// call has a 32-byte intent ID, one creation record and one certificate frame.
// Include the guarded base charge and check the actual per-transaction cap,
// rather than incorrectly applying the single-item miniblock cap.
func TestX70OP01SourceBoundedOriginalsFitPerTx(t *testing.T) {
	limits, _, _ := x70C04Profile(t)
	const (
		perTxMax = uint64(600_000_000)
		base     = uint64(100_000)
		perByte  = uint64(1_500)
	)
	for _, row := range []struct {
		name          string
		fn            string
		args          int
		argumentBytes int
		reserve       uint64
	}{
		{"01A", vm.DRWAProgrammeEnrolmentFunction, 4, 4 * limits.RecordBytes, 255_404_800},
		{"01B", vm.DRWAAdmissionDecisionFunction, 6, 6 * limits.RecordBytes, 185_000_000},
		{"01C", vm.DRWABootstrapIntentFunction, 2, 2 * limits.RecordBytes, 351_000_000},
		{"01D", vm.DRWARegistrationFunction, 3, 32 + 2*limits.RecordBytes, 570_000_000},
	} {
		t.Run(row.name, func(t *testing.T) {
			// Hex doubles argument bytes; each argument has one '@'.
			callBytes := len(row.fn) + row.args + 2*row.argumentBytes
			limit := row.reserve + base + perByte*uint64(callBytes)
			require.LessOrEqual(t, limit, perTxMax)
			t.Logf("X70_OP01_ORIGINAL_CEILING step=%s call_bytes=%d gas_limit=%d ceiling=%d", row.name, callBytes, limit, perTxMax)
		})
	}
}

func x70C04RunMirror(t *testing.T, strong bool, stop int, underfunded ...bool) {
	short := len(underfunded) != 0 && underfunded[0]
	lateProof := len(underfunded) > 1 && underfunded[1]
	limits, prices, programme := x70C04Profile(t)
	if strong {
		// A proposed synthetic OP01 tariff only. Keep ordinary ESDTIssue and
		// ESDTOperations prices unchanged; the additional register reserve is
		// charged by the DRWA-only RegistryDelta source class.
		prices["admit"], prices["intent"], prices["register"] = 185_000_000, 351_000_000, 570_000_000
		// The 01D parser bounds both the creation body and the certificate
		// frame at RecordBytes; the intent ID is a 32-byte digest. Even this
		// deliberately overinclusive combined call fits the epoch-2 ceiling.
		maxRegisterData := len(vm.DRWARegistrationFunction) + 3 + 2*32 + 4*limits.RecordBytes
		require.Equal(t, 16_468, maxRegisterData)
		require.LessOrEqual(t, prices["register"]+100_000+1_500*uint64(maxRegisterData), uint64(600_000_000))
	}
	publicG6, err := os.ReadFile("testdata/x70_op01_f5_initial_programme.bin")
	require.NoError(t, err)
	require.Equal(t, "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908", hex.EncodeToString(x70C04SHA(publicG6)))
	selected := x70C04Fields(t, publicG6)
	require.Len(t, selected, 6)
	require.Equal(t, programme, selected[2])
	require.Len(t, selected[1], 32)
	require.Len(t, selected[5], 32)

	keygen := signing.NewKeyGenerator(ed25519.NewEd25519())
	shapeShards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	ownerKey, owner := x70C04KeyOnShard(t, keygen, shapeShards, selected[1])
	admissionMembers, admissionKeys := drwaBuilders.Keys(5)
	independentMembers, independentKeys := drwaBuilders.Keys(6)
	admissionID, independentID := x70C04SHA(append(bytes.Clone(owner), []byte("admission")...)), x70C04SHA(append(bytes.Clone(owner), []byte("recovery")...))
	admission := drwaBuilders.SetBody(admissionID, 0, 3, admissionMembers, limits.AdmissionRole, owner, programme)
	independent := drwaBuilders.SetBody(independentID, 0, 3, independentMembers, limits.IndependentRole, owner, programme)
	commitment := x70C04SHA(append(bytes.Clone(admission), independent...))
	appointment := drwaBuilders.Frame(selected[0], owner, programme, admission, independent, commitment)
	mirror := x70C04Fields(t, appointment)
	for i := range selected {
		require.Len(t, mirror[i], len(selected[i]), "G6 field %d", i)
	}
	require.Len(t, appointment, len(publicG6))
	require.NotEqual(t, publicG6, appointment)

	genesis, storeMeter := x70C04NewMeteredAccountsDB(t)
	evidence, err := drwa.DecodeInitialProgrammeEvidence(appointment, "synthetic-test-key-mirror", "x70", &limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
	minimum := &config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 64, RegistryProofBytes: 1 << 20}
	stage, err := drwa.PrepareInitialProgrammeGenesis(genesis, []drwa.InitialProgrammeEvidence{evidence}, &limits, minimum,
		&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 0)
	require.NoError(t, err)
	require.NoError(t, stage())
	_, err = genesis.Commit()
	require.NoError(t, err)
	fees := postprocess.NewFeeAccumulator()
	gasRaw, err := os.ReadFile("testdata/x70_op01_gas_schedule.json")
	require.NoError(t, err)
	var schedule map[string]map[string]uint64
	require.NoError(t, json.Unmarshal(gasRaw, &schedule))
	if strong {
		schedule["DRWACarrierCost"]["RegistryDeltaSource"] += 570_000_000 - 138_897_400
	}
	require.Equal(t, prices["register"], schedule["MetaChainSystemSCsCost"]["ESDTIssue"]+
		schedule["MetaChainSystemSCsCost"]["ESDTOperations"]+schedule["DRWACarrierCost"]["RegistryDeltaSource"]+
		3*(schedule["DRWACarrierCost"]["RegistryDeltaDestination"]+schedule["DRWACarrierCost"]["RegistryDeltaCompletion"]))
	observer := &x70C04MirrorObserver{}
	var hashMeter *x70C04HashMeter
	var routeMeters *x70C04RouteMeters
	if strong {
		hashMeter = &x70C04HashMeter{Hasher: integrationtests.TestHasher}
		routeMeters = &x70C04RouteMeters{hash: hashMeter, store: storeMeter}
	}
	w := qualSP238HLeaseWithIngress(t, genesis, func(pcf *processComponentsFactory) {
		pcf.drwaInitialProgrammeStartup.Limits = limits
		pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(schedule)
		if hashMeter != nil {
			pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = hashMeter
		}
	}, fees, func(actual *drwa.RegistrationIngress) registrationIngressOperations {
		observer.RegistrationIngress = actual
		return observer
	}, func(pcf *processComponentsFactory) {
		pcf.drwaInitialProgrammeStartup.Limits = limits
		pcf.drwaRegistrationIngressInputs.maxValidity = 596000
		pcf.drwaRegistrationIngressInputs.enrolGas = prices["enrol"]
		pcf.drwaRegistrationIngressInputs.admitGas = prices["admit"]
		pcf.drwaRegistrationIngressInputs.intentGas = prices["intent"]
		if stop >= 5 {
			pcf.drwaRegistrationIngressInputs.installGas = 194_936_000
		}
		if stop >= 6 {
			pcf.drwaRegistrationIngressInputs.withdrawGas = 161_289_600
		}
	})
	if hashMeter != nil {
		w.source.Hasher = hashMeter
	}
	proofSigners := []int{0, 2, 4}
	if strong {
		proofSigners = []int{0, 1, 2, 3, 4}
	}
	ownerSource := qualSP218SIssuerShardNew(t, &qualSP238Registering{w: w, issuer: owner, shard: w.shards.ComputeId(owner)}, true)
	pcf := w.node.pcf
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	// The lease world's ESDT contract does not run its ordinary init in this
	// in-memory fixture. Match the existing factory registration fixture's
	// single storage item so the native creator can read its data trie.
	contract, err := w.node.user.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.NoError(t, contract.(state.UserAccountHandler).SaveKeyValue([]byte("synthetic native ESDT configuration fixture"), []byte{1}))
	require.NoError(t, w.node.user.SaveAccount(contract))
	_, err = w.node.user.Commit()
	require.NoError(t, err)
	require.NoError(t, w.node.owner.BeginExecution())
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, end, err := qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)
	defer end()

	hash := func(data []byte) []byte { return w.source.Hasher.Compute(string(data)) }
	setHash := func(body []byte) []byte {
		return hash(drwaBuilders.Frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
	}
	proof := func(purpose string, role, id, version, body []byte, keys []stded.PrivateKey) []byte {
		message := drwaBuilders.Frame([]byte("DRWA/INITIAL_PROGRAMME_AUTHORITY_INSTALL/candidate1"), identity.Domain(), []byte(purpose), owner, programme,
			setHash(admission), setHash(independent), commitment, role, id, version, setHash(body),
			drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter))
		return drwaBuilders.Envelope(hash, message, keys, proofSigners...)
	}
	call := vm.DRWAProgrammeEnrolmentFunction + "@" + hex.EncodeToString(programme) + "@" + hex.EncodeToString(appointment) + "@" +
		hex.EncodeToString(proof("INSTALL_INITIAL_ADMISSION", limits.AdmissionRole, admissionID, drwaBuilders.U64(0), admission, admissionKeys)) + "@" +
		hex.EncodeToString(proof("INSTALL_INITIAL_REGISTER_TOKEN", limits.IndependentRole, independentID, drwaBuilders.U64(0), independent, independentKeys))
	price := prices["enrol"]
	const gasPrice = uint64(1_000_000_000) // cmd/node/config/economics.toml:61
	moveGas := w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(call)})
	limit := price + moveGas
	if short && stop == 1 {
		limit--
	}
	tx, enrolHash, enrolReceipt := x70C04Original(t, w, ownerKey, owner, 0, big.NewInt(0), limit, gasPrice, call)
	shard := w.shards.ComputeId(owner)
	require.NotEqual(t, core.MetachainShardId, shard)
	if short && stop == 1 {
		x70C04RefusedStep(t, w, ownerSource, tx, enrolHash, enrolReceipt, "01A")
		return
	}
	before := new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ := x70C04Step(t, w, ownerSource, owner, tx, enrolHash, enrolReceipt, "01A", routeMeters)
	if hashMeter != nil {
		hashMeter.observed(t, "01A", tx)
	}
	t.Logf("X70_C04_MIRROR_01A typed_error=%v", observer.enrolmentError)
	charge := new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.NotZero(t, charge.Sign())
	if strong {
		require.Equal(t, price+moveGas, tx.GasLimit)
		require.Equal(t, core.SafeMul(price, gasPrice), charge)
		require.Empty(t, w.results, "enrolment emits no return carrier")
		require.Zero(t, w.refundGas[string(enrolHash)])
		require.Equal(t, core.SafeMul(moveGas, gasPrice).String(),
			new(big.Int).Sub(core.SafeMul(limit, gasPrice), charge).String(), "move gas plus native charge equals payer debit")
	}
	t.Logf("X70_C04_MIRROR_01A g6_bytes=%d call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s meta_accumulator_before=%s meta_accumulator_after=%s refund_gas_callback=%d",
		len(appointment), len(call), owner, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, tx.GasLimit, tx.GasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(enrolHash)])
	if stop == 1 {
		return
	}

	// 01B consumes the 01A head in the SAME in-process metachain state. Its
	// generated issuer and roster signatures are test-only, never F5 custody.
	selectedIssuer, err := hex.DecodeString("aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273")
	require.NoError(t, err)
	issuerKey, issuer := x70C04KeyOnShard(t, keygen, shapeShards, selectedIssuer)
	require.Len(t, issuer, len(selected[1]))
	require.NotEqual(t, owner, issuer)
	issuerSource := qualSP218SIssuerShardNew(t, &qualSP238Registering{w: w, issuer: issuer, shard: w.shards.ComputeId(issuer)}, true)
	if strong {
		account, e := issuerSource.store.LoadAccount(issuer)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(2_000_000_000_000_000_000)))
		require.NoError(t, issuerSource.store.SaveAccount(account))
		_, e = issuerSource.store.Commit()
		require.NoError(t, e)
	}
	scope := drwaBuilders.Scope(identity.Domain(), owner, programme)
	versionID := drwaBuilders.ScopedHash(hash, identity.Domain(), "VERSION", scope, nil, admission)
	decisionVersion := []byte("decision-1")
	decisionCommitment := x70C04SHA(append(bytes.Clone(issuer), []byte("decision evidence")...))
	decisionID, decision := drwaBuilders.Decision(hash, identity.Domain(), scope, issuer, decisionVersion, decisionCommitment, versionID, 5_000_000)
	admissionDigest := drwaBuilders.ScopedHash(hash, identity.Domain(), "ADMISSION", decision)
	const admissionUse = uint32(28) // authorityConstitution.go: scopedAdmissionDecisionRecord, appended after scopedSetupOpen
	kind := drwaBuilders.Frame(drwaBuilders.U32(admissionUse), drwaBuilders.U32(1), []byte("admission"), drwaBuilders.U32(0),
		nil, drwaBuilders.U32(core.MetachainShardId), drwaBuilders.U32(core.MetachainShardId), decisionID, issuer)
	certificateBody := drwaBuilders.Frame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), identity.Domain(),
		[]byte("DRWA/SCOPED_AUTHORITY/experimental1"), drwaBuilders.U64(1), limits.AdmissionRole, scope,
		drwaBuilders.Frame(decisionID), kind, admissionDigest, admissionID, drwaBuilders.U64(0), setHash(admission),
		drwaBuilders.U64(0), nil, drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter), nil)
	certificateDigest := hash(certificateBody)
	positions, signatures := make([][]byte, 0, len(proofSigners)), make([][]byte, 0, len(proofSigners))
	for _, i := range proofSigners {
		positions = append(positions, drwaBuilders.U64(uint64(i)))
		signatures = append(signatures, stded.Sign(admissionKeys[i], certificateDigest))
	}
	certificate := drwaBuilders.Frame(admissionID, setHash(admission), drwaBuilders.U64(0),
		drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter),
		drwaBuilders.Frame(positions...), drwaBuilders.Frame(signatures...))
	callB := vm.DRWAAdmissionDecisionFunction + "@" + hex.EncodeToString(owner) + "@" + hex.EncodeToString(programme) + "@" +
		hex.EncodeToString(decisionVersion) + "@" + hex.EncodeToString(decisionCommitment) + "@" +
		hex.EncodeToString(drwaBuilders.U64(5_000_000)) + "@" + hex.EncodeToString(certificate)
	moveGas = w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(callB)})
	limit = prices["admit"] + moveGas
	if short && stop == 2 {
		limit--
	}
	admitTx, admitHash, admitReceipt := x70C04Original(t, w, issuerKey, issuer, 0, big.NewInt(0), limit, gasPrice, callB)
	admitShard := w.shards.ComputeId(issuer)
	require.NotEqual(t, core.MetachainShardId, admitShard)
	if short && stop == 2 {
		x70C04RefusedStep(t, w, issuerSource, admitTx, admitHash, admitReceipt, "01B")
		return
	}
	before = new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ = x70C04Step(t, w, issuerSource, issuer, admitTx, admitHash, admitReceipt, "01B", routeMeters)
	if hashMeter != nil {
		hashMeter.observed(t, "01B", admitTx)
	}
	t.Logf("X70_C04_MIRROR_01B typed_error=%v", observer.admissionError)
	charge = new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.NotZero(t, charge.Sign())
	t.Logf("X70_C04_MIRROR_01B call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s meta_accumulator_before=%s meta_accumulator_after=%s refund_gas_callback=%d",
		len(callB), issuer, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, admitTx.GasLimit, admitTx.GasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(admitHash)])
	if stop == 2 {
		return
	}
	account, err := w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	storedDecision, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@decision@" + string(decisionID)))
	require.NoError(t, err)
	require.Equal(t, decision, storedDecision, "01B's native record supplies 01C")

	// The proposed PA roster and creation body are generated-key MIRROR inputs.
	// OP01's exact PA body/creator original remains unsealed; their lengths are
	// recorded so a future byte-length comparison can gate economic carryover.
	paMembers, paKeys := drwaBuilders.Keys(7)
	paID := x70C04SHA(append(bytes.Clone(owner), []byte("programme administration")...))
	paRole := []byte("Program Administration Authority")
	paBody := drwaBuilders.SetBody(paID, 0, 3, paMembers, paRole, owner, programme)
	sets := [3]drwaBuilders.Set{
		{Role: limits.AdmissionRole, Scope: scope, ID: admissionID, Version: drwaBuilders.U64(0), Body: admission, BodyHash: setHash(admission), Keys: admissionKeys},
		{Role: paRole, Scope: scope, ID: paID, Version: drwaBuilders.U64(0), Body: paBody, BodyHash: setHash(paBody), Keys: paKeys},
		{Role: limits.IndependentRole, Scope: scope, ID: independentID, Version: drwaBuilders.U64(0), Body: independent, BodyHash: setHash(independent), Keys: independentKeys},
	}
	flags := [10]byte{1: 1}
	creationProfile := drwaBuilders.CreationProfile(identity.Domain(), drwa.ReservedManagerAddress(), []byte(core.FungibleESDT), flags)
	name, ticker := []byte("TokenName"), []byte("TOKEN")
	creation := drwaBuilders.CreationBody([]byte(core.FungibleESDT), hash(creationProfile), name, ticker, 6)
	intent := drwaBuilders.Intent{Network: identity.Domain(), Issuer: issuer, Programme: programme, Nonce: []byte("nonce-1"), Family: []byte(core.FungibleESDT),
		CreationProfile: hash(creationProfile), NameCommitment: hash(drwaBuilders.Frame([]byte("DRWA/CREATION_NAME/v1"), name)),
		TickerCommitment:   hash(drwaBuilders.Frame([]byte("DRWA/CREATION_TICKER/v1"), ticker)),
		PropertyCommitment: drwaBuilders.CreationProperties(hash, hash(creationProfile), 6), PublicSchema: []byte("public schema profile"),
		Decision: decision, SetBodies: [][]byte{admission, paBody}, SetHashes: [][]byte{sets[0].BodyHash, sets[1].BodyHash},
		ClosurePlan: []byte("burn-and-retire"), NetworkProfile: []byte("network profile"), Expiry: 5_000_000}
	intentBody := intent.Body()
	intentDigest := drwaBuilders.IntentDigest(hash, intentBody)
	intentID := drwaBuilders.IntentID(hash, identity.Domain(), issuer, programme, intent.Nonce, intentDigest)
	envelope := func(message []byte, set drwaBuilders.Set) []byte {
		return drwaBuilders.Envelope(hash, message, set.Keys, proofSigners...)
	}
	intentProofs := drwaBuilders.IntentProofs{Network: identity.Domain(), ScopeOwner: owner, Programme: programme, Issuer: issuer,
		IntentID: intentID, IntentDigest: intentDigest, Decision: decision, SetHashes: intent.SetHashes}
	proofFrame := drwaBuilders.Frame(
		envelope(intentProofs.AdmissionCertificate(hash, sets[0], qualSP238NotBefore, qualSP238NotAfter), sets[0]),
		envelope(intentProofs.Possession(hash, sets[1], qualSP238NotBefore, qualSP238NotAfter), sets[1]),
		envelope(intentProofs.AuthorityCertificate(hash, sets[2], qualSP238NotBefore, qualSP238NotAfter), sets[2]))
	callC := vm.DRWABootstrapIntentFunction + "@" + hex.EncodeToString(intentBody) + "@" + hex.EncodeToString(proofFrame)
	moveGas = w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(callC)})
	limit = prices["intent"] + moveGas
	if short && stop == 3 {
		limit--
	}
	intentTx, intentHash, intentReceipt := x70C04Original(t, w, issuerKey, issuer, 1, big.NewInt(0), limit, gasPrice, callC)
	if short && stop == 3 {
		x70C04RefusedStep(t, w, issuerSource, intentTx, intentHash, intentReceipt, "01C")
		return
	}
	before = new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ = x70C04Step(t, w, issuerSource, issuer, intentTx, intentHash, intentReceipt, "01C", routeMeters)
	if hashMeter != nil {
		hashMeter.observed(t, "01C", intentTx)
	}
	charge = new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.NotZero(t, charge.Sign())
	t.Logf("X70_C04_MIRROR_01C call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s meta_accumulator_before=%s meta_accumulator_after=%s refund_gas_callback=%d",
		len(callC), issuer, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, intentTx.GasLimit, intentTx.GasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(intentHash)])
	if stop == 3 {
		return
	}
	account, err = w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	storedIntent, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@registration@intent@" + string(intentID)))
	require.NoError(t, err)
	require.Equal(t, drwaBuilders.Frame(intentBody, []byte("OPEN"), nil), storedIntent, "01C's native OPEN record supplies 01D")

	registration := drwaBuilders.Registration{Network: identity.Domain(), ScopeOwner: owner, Programme: programme, Issuer: issuer,
		IntentID: intentID, IntentDigest: intentDigest, CreationDigest: hash(creation), Admission: sets[0], PA: sets[1], Independent: sets[2]}
	certFrame := drwaBuilders.CertificateFrame(
		envelope(registration.AuthorityCertificate(hash, "REGISTER_TOKEN_ADMISSION", qualSP238NotBefore, qualSP238NotAfter), sets[0]),
		envelope(registration.AuthorityCertificate(hash, "PROGRAM_ADMINISTRATION", qualSP238NotBefore, qualSP238NotAfter), sets[1]),
		envelope(registration.Approval(hash, qualSP238NotBefore, qualSP238NotAfter), sets[2]))
	if lateProof {
		certFrame[len(certFrame)-1] ^= 1
	}
	callD := vm.DRWARegistrationFunction + "@" + hex.EncodeToString(intentID) + "@" + hex.EncodeToString(creation) + "@" + hex.EncodeToString(certFrame)
	moveGas = w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(callD)})
	limit = prices["register"] + moveGas
	if short && stop == 4 {
		limit--
	}
	registerTx, registerHash, registerReceipt := x70C04Original(t, w, issuerKey, issuer, 2, big.NewInt(1000), limit, gasPrice, callD)
	if lateProof {
		x70C04RefusedStep(t, w, issuerSource, registerTx, registerHash, registerReceipt, "01D-late-proof")
		return
	}
	if short && stop == 4 {
		x70C04RefusedStep(t, w, issuerSource, registerTx, registerHash, registerReceipt, "01D")
		return
	}
	before = new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ = x70C04Step(t, w, issuerSource, issuer, registerTx, registerHash, registerReceipt, "01D", routeMeters)
	if hashMeter != nil {
		hashMeter.observed(t, "01D", registerTx)
	}
	charge = new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.NotZero(t, charge.Sign())
	t.Logf("X70_C04_MIRROR_01D call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d issue_value=1000 meta_fee=%s meta_accumulator_before=%s meta_accumulator_after=%s refund_gas_callback=%d",
		len(callD), issuer, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, registerTx.GasLimit, registerTx.GasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(registerHash)])
	if stop < 5 {
		return
	}
	account, err = w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	token, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@registry@entry@" + string(drwaBuilders.U64(0))))
	require.NoError(t, err)
	require.NotEmpty(t, token)
	var installProofs [][]byte
	for _, set := range sets[:2] {
		message := drwaBuilders.InstallationMessage(identity.Domain(), token, intentID, intentDigest, set, qualSP238NotBefore, qualSP238NotAfter)
		installProofs = append(installProofs, drwaBuilders.Envelope(hash, message, set.Keys, proofSigners...))
	}
	installCall := drwa.ProgrammeAuthorityInstallFunctionName + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(drwaBuilders.Frame(installProofs...))
	installGas := uint64(194_936_000) + w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(installCall)})
	if short && stop == 5 {
		installGas--
	}
	installTx, installHash, installReceipt := x70C04Original(t, w, issuerKey, issuer, 3, big.NewInt(0), installGas, gasPrice, installCall)
	if short && stop == 5 {
		x70C04RefusedStep(t, w, issuerSource, installTx, installHash, installReceipt, "03-install")
		return
	}
	before = new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ = x70C04Step(t, w, issuerSource, issuer, installTx, installHash, installReceipt, "03-install", routeMeters)
	charge = new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.Positive(t, charge.Sign())
	require.Equal(t, core.SafeMul(uint64(194_936_000), gasPrice), charge)
	require.Zero(t, w.refundGas[string(installHash)])
	t.Logf("X70_BA016_INSTALL token=%x call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s accumulator_before=%s accumulator_after=%s refund_gas_callback=%d",
		token, len(installCall), issuer, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, installGas, gasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(installHash)])
	account, err = w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	storedInstall, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@programAuthority@token@" + string(token)))
	require.NoError(t, err)
	require.Equal(t, drwaBuilders.Installation(hash, sets[0], sets[1]), storedInstall)
	if stop < 6 {
		return
	}
	const withdrawalUse = uint32(5) // authorityConstitution.go: scopedAdmissionWithdrawal
	withdrawalDigest := drwaBuilders.ScopedHash(hash, identity.Domain(), "WITHDRAW", scope, decisionID, decision, versionID)
	withdrawalKind := drwaBuilders.Frame(drwaBuilders.U32(withdrawalUse), drwaBuilders.U32(1), []byte("withdrawal"),
		drwaBuilders.U32(0), nil, drwaBuilders.U32(core.MetachainShardId), drwaBuilders.U32(core.MetachainShardId), decisionID, issuer)
	withdrawalBody := drwaBuilders.Frame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), identity.Domain(),
		[]byte("DRWA/SCOPED_AUTHORITY/experimental1"), drwaBuilders.U64(1),
		[]byte("programme-scoped Issuer/Program Admission Authority"), scope, drwaBuilders.Frame(decisionID),
		withdrawalKind, withdrawalDigest, admissionID, drwaBuilders.U64(0), setHash(admission),
		drwaBuilders.U64(0), nil, drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter), nil)
	withdrawalHash := hash(withdrawalBody)
	var withdrawalIndices, withdrawalSignatures [][]byte
	for _, member := range proofSigners {
		withdrawalIndices = append(withdrawalIndices, drwaBuilders.U64(uint64(member)))
		withdrawalSignatures = append(withdrawalSignatures, stded.Sign(admissionKeys[member], withdrawalHash))
	}
	withdrawalProof := drwaBuilders.Frame(admissionID, setHash(admission), drwaBuilders.U64(0),
		drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter),
		drwaBuilders.Frame(withdrawalIndices...), drwaBuilders.Frame(withdrawalSignatures...))
	withdrawalCall := drwa.AdmissionWithdrawalFunctionName + "@" + hex.EncodeToString(owner) + "@" +
		hex.EncodeToString(programme) + "@" + hex.EncodeToString(issuer) + "@" +
		hex.EncodeToString(decisionVersion) + "@" + hex.EncodeToString(withdrawalProof)
	withdrawGas := uint64(161_289_600) + w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{Data: []byte(withdrawalCall)})
	if short && stop == 6 {
		withdrawGas--
	}
	withdrawTx, withdrawHash, withdrawReceipt := x70C04Original(t, w, issuerKey, issuer, 4, big.NewInt(0), withdrawGas, gasPrice, withdrawalCall)
	if short && stop == 6 {
		x70C04RefusedStep(t, w, issuerSource, withdrawTx, withdrawHash, withdrawReceipt, "03-withdraw")
		return
	}
	before = new(big.Int).Set(fees.GetAccumulatedFees())
	preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, _ = x70C04Step(t, w, issuerSource, issuer, withdrawTx, withdrawHash, withdrawReceipt, "03-withdraw", routeMeters)
	charge = new(big.Int).Sub(fees.GetAccumulatedFees(), before)
	require.Positive(t, charge.Sign())
	require.Equal(t, core.SafeMul(uint64(161_289_600), gasPrice), charge)
	require.Zero(t, w.refundGas[string(withdrawHash)])
	t.Logf("X70_BA016_WITHDRAW call_bytes=%d payer=%x pre_balance=%s pre_nonce=%s booked_balance=%s post_balance=%s post_nonce=%s source_fee=%s gas_limit=%d gas_price=%d meta_fee=%s accumulator_before=%s accumulator_after=%s refund_gas_callback=%d",
		len(withdrawalCall), issuer, preBal, preNonce, bookedBal, postBal, postNonce, sourceFee, withdrawGas, gasPrice, charge, before, fees.GetAccumulatedFees(), w.refundGas[string(withdrawHash)])
	account, err = w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	withdrawn, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@withdrawn@" + string(decisionID)))
	require.NoError(t, err)
	require.Equal(t, decision, withdrawn)
}

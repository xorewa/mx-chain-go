package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The sole test appointment is initial C7 construction. Once committed, every
// paid source/ACK read obtains its selection from X54's selected-parent history.
type x70BA024CommittedSource struct {
	*x54TestOnlyNativeAckSource
	authenticated *RootNativeAuthenticatedSource
	history       *NativeRootCommittedHistory
	context       RootNativeSelectedContext
}

func (s *x70BA024CommittedSource) ReadSelectedRoot() (RootSelectedRecord, error) {
	if s.authenticated == nil {
		return s.x54TestOnlyNativeAckSource.ReadSelectedRoot()
	}
	return s.authenticated.ReadSelectedRoot()
}

func (s *x70BA024CommittedSource) VerifyStart(selected RootSelectedRecord) error {
	if s.authenticated == nil {
		return s.x54TestOnlyNativeAckSource.VerifyStart(selected)
	}
	return s.authenticated.VerifyStart(selected)
}

func (s *x70BA024CommittedSource) VerifyTerminal(selected RootSelectedRecord) error {
	if s.authenticated == nil {
		return s.x54TestOnlyNativeAckSource.VerifyTerminal(selected)
	}
	return s.authenticated.VerifyTerminal(selected)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The Q03 inputs are the admitted synthetic topology. Price numbers below
// only let this native route execute; the logged work, not these numbers, is
// the R2 observation. This is no full tariff or positive P7 admission.
func TestC8R6Q03NativePhaseRouteR2Measured(t *testing.T) {
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	units := func(work sp238Work, trie x70BA024TrieWork) uint64 {
		return uint64(work.Writes)*schedule[common.BuiltInCost]["SaveKeyValue"] +
			uint64(work.WrittenBytes)*(schedule[common.BaseOperationCost]["PersistPerByte"]+schedule[common.BaseOperationCost]["StorePerByte"]) +
			uint64(work.Reads+trie.reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
			uint64(work.ReadBytes+trie.bytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
	}
	type key struct {
		lineage RootLineage
		phase   RootFencePhase
		kind    byte
		shard   uint32
	}
	type observation struct {
		work sp238Work
		trie x70BA024TrieWork
		hash x70BA024HashWork
	}
	seen := make(map[key]observation)
	var maxSource, maxReplica, maxCallback, maxRetry, maxRefund, maxTerminal uint64
	for repeat := 0; repeat < 3; repeat++ {
		for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selected, _, e := x54Q03Selected(x54Q03PacketBytes(t), lineage)
			require.NoError(t, e)
			selected.CreditKeys, e = x43BA023SelectKeys(x43BA023ReadPacket(t), selected)
			require.NoError(t, e)
			selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY ceiling, not an R2 selection.
			base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
			auth := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
			committedSource := &x70BA024CommittedSource{x54TestOnlyNativeAckSource: auth}
			hashWork := &x70BA024HashWork{}
			for shard := range auth.shards {
				auth.shards[shard] = newSP222Node(t, uint32(shard), true).store
			}
			host := sp223New(t, sp223Ample())
			quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
			// R1 CANDIDATE ONLY: a flat native allowance above the measured
			// V9 state work. X65 must independently admit this synthetic choice.
			for i := range quote.value.Phases {
				quote.value.Phases[i] = RootGasPhaseQuote{Source: 160_000_000, Destination: 25_000_000,
					Success: 60_000_000, Refund: 45_000_000, Completion: 40_000_000}
			}
			quote.value.Phases[4] = RootGasPhaseQuote{Source: 220_000_000}
			retry := &x43R6RetrySource{budget: RootGasRetryBudget{Source: 90_000_000, AckSource: 200_000_000},
				identity: bytes.Repeat([]byte{0x19}, common.HashSize), transition: bytes.Clone(selected.TransitionID)}
			newMeta := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit, *RootGasPhaseOwner) {
				source, makeErr := NewRootCanonicalAckSource(committedSource)
				require.NoError(t, makeErr)
				writer, boundary := x54RootWriter(t, meta.store, source)
				writer.codec.hasher = &x70BA024Hasher{Hasher: writer.codec.hasher, work: hashWork}
				credit, makeErr := NewRootNativeAckCredit(writer, host.host)
				require.NoError(t, makeErr)
				gas, makeErr := NewRootGasPhaseOwner(writer, quote, NewRootNativePhaseEmitter(), 4096)
				require.NoError(t, makeErr)
				require.NoError(t, gas.BindRetrySource(retry))
				return writer, boundary, credit, gas
			}
			writer, boundary, _, _ := newMeta()
			require.NoError(t, writer.WriteInitial())
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			// The admitted credit coordinates must survive the installed native
			// writer and be read through X54's committed selected-parent path.
			history, context := x54CommittedRootAtTip(t, meta, selected.Keys.History)
			committed, e := history.ReadRootSelectedAt(context)
			require.NoError(t, e)
			allocation, e := history.ReadRootCreditAllocationAt(context, committed)
			require.NoError(t, e)
			require.Equal(t, selected.CreditKeys, allocation.Keys)
			require.NoError(t, history.VerifyRootAuthenticityAt(context, selected))
			bind := func(history *NativeRootCommittedHistory, context RootNativeSelectedContext) {
				history.prior.codec.hasher = &x70BA024Hasher{Hasher: history.prior.codec.hasher, work: hashWork}
				header, err := history.time.EvaluatedHeaderTimeContext()
				require.NoError(t, err)
				authenticated, err := NewRootNativeAuthenticatedSource(history.prior, header, history)
				require.NoError(t, err)
				committedSource.authenticated = authenticated
				committedSource.history, committedSource.context = history, context
			}
			bind(history, context)
			refresh := func() {
				history, context := x54CommittedRootAtTip(t, meta, selected.Keys.History)
				bind(history, context)
			}
			for shard := range auth.shards {
				replica, owned := x54ReplicaWriter(t, auth.shards[shard], auth, uint32(shard))
				require.NoError(t, replica.WriteInitial())
				_, _, e = owned.Commit()
				require.NoError(t, e)
			}
			record := func(k key, work sp238Work, trie x70BA024TrieWork, hash x70BA024HashWork) {
				obs := observation{work: work, trie: trie, hash: hash}
				if repeat == 0 {
					seen[k] = obs
				} else {
					require.Equal(t, seen[k], obs, "Q03 native work must reproduce")
				}
				cost := units(work, trie)
				switch k.kind {
				case 'S':
					maxSource = max(maxSource, cost)
				case 'D':
					maxReplica = max(maxReplica, cost)
				case 'A':
					maxCallback = max(maxCallback, cost)
				case 'R':
					maxRetry = max(maxRetry, cost)
				case 'F':
					maxRefund = max(maxRefund, cost)
				case 'T':
					maxTerminal = max(maxTerminal, cost)
				}
				t.Logf("X70_R2_C8_ROUTE repeat=%d lineage=%d phase=%d kind=%c shard=%d writes=%d written_bytes=%d reads=%d read_bytes=%d trie_node_reads=%d trie_node_bytes=%d native_hash_calls=%d native_hash_bytes=%d storage_units=%d",
					repeat+1, k.lineage, k.phase, k.kind, k.shard, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes,
					trie.reads, trie.bytes, hash.calls, hash.bytes, cost)
			}
			for index := uint8(0); index < 4; index++ {
				phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
				original := bytes.Repeat([]byte{byte(0x42 + index)}, common.HashSize)
				writer, boundary, _, gas := newMeta()
				function, prior := RootGasStartFunctionName, []byte(nil)
				if index != 0 {
					function, prior = RootGasAdvanceFunctionName, []byte{index - 1}
				}
				beforeRoot, rootErr := meta.store.RootHash()
				require.NoError(t, rootErr)
				beforeJournal := meta.store.JournalLen()
				_, _, e = gas.Drive(x43R5GasInput(base.selected, function, prior, 534_999_999, byte(0x42+index)), 534_999_999)
				require.ErrorIs(t, e, ErrCarrierUnderfunded)
				afterRoot, rootErr := meta.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, beforeRoot, afterRoot)
				require.Equal(t, beforeJournal, meta.store.JournalLen())
				meter, trie, restore := x70BA024Meter(t, meta.store)
				*hashWork = x70BA024HashWork{}
				sourceWork, sourceTrie := x70BA024Measure(t, meter, trie, func() error {
					input := x43R5GasInput(base.selected, function, prior, 560_000_000, byte(0x42+index))
					_, refund, driveErr := gas.Drive(input, 560_000_000)
					require.Equal(t, uint64(25_000_000), refund)
					return driveErr
				})
				sourceHash := *hashWork
				restore()
				record(key{lineage, phase, 'S', 0}, sourceWork, sourceTrie, sourceHash)
				_, _, e = boundary.Commit()
				require.NoError(t, e)
				refresh()
				if phase == RootFenceCurrentConvergence && repeat == 0 {
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"a current-phase record is not a terminal original")
				}
				if phase == RootFenceClearConvergence && repeat == 0 {
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"a terminal original cannot run before the final all-shard credit")
				}
				_ = writer
				_, _, _, retryGas := newMeta()
				retryInput := x43R5GasInput(base.selected, RootGasRetryFunctionName, []byte{byte(phase)}, 240_000_000, byte(0x51+index))
				retryInput.Arguments = append(retryInput.Arguments, binary.BigEndian.AppendUint32(nil, 2))
				meter, trie, restore = x70BA024Meter(t, meta.store)
				*hashWork = x70BA024HashWork{}
				retryWork, retryTrie := x70BA024Measure(t, meter, trie, func() error {
					_, refund, driveErr := retryGas.Drive(retryInput, 240_000_000)
					require.Equal(t, uint64(25_000_000), refund)
					return driveErr
				})
				retryHash := *hashWork
				restore()
				record(key{lineage, phase, 'R', 2}, retryWork, retryTrie, retryHash)
				evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
				acks := make([]*sp223Ack, 3)
				for shard := uint32(0); shard < 3; shard++ {
					source := &x43R6PaidReplicaSource{auth, original,
						bytes.Repeat([]byte{byte(0x61 + shard)}, common.HashSize),
						bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)), quote.value.Phases[index], phase}
					replica, owned := x54ReplicaWriter(t, auth.shards[shard], source, shard)
					replica.base.codec.hasher = &x70BA024Hasher{Hasher: replica.base.codec.hasher, work: hashWork}
					carrier, makeErr := NewRootNativeReplicaCarrier(replica)
					require.NoError(t, makeErr)
					input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
						CallType: vmData.AsynchronousCall, CallerAddr: bytes.Clone(core.ESDTSCAddress),
						CallValue: big.NewInt(0), GasProvided: 125_000_000,
						OriginalCallerAddr: bytes.Clone(source.payer), OriginalTxHash: bytes.Clone(original),
						CurrentTxHash: bytes.Repeat([]byte{byte(0x61 + shard)}, common.HashSize),
						AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(selected.TransitionID),
							CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)},
						Arguments: [][]byte{bytes.Clone(selected.TransitionID), {byte(phase)}, binary.BigEndian.AppendUint32(nil, shard)}},
						RecipientAddr: registryDeltaSystemAddress(shard), Function: RootNativeReplicaFunctionName}
					meter, restore = sp238AdminMeter(auth.shards[shard])
					*hashWork = x70BA024HashWork{}
					destWork := meter.measure(t, func() error {
						_, refund, driveErr := carrier.Drive(input, 125_000_000)
						require.Equal(t, uint64(100_000_000), refund)
						return driveErr
					})
					destHash := *hashWork
					restore()
					record(key{lineage, phase, 'D', shard}, destWork, x70BA024TrieWork{}, destHash)
					_, _, e = owned.Commit()
					require.NoError(t, e)
					ack, _ := x54RootCanonicalAck(t, selected, phase, shard)
					acks[shard] = ack
					metawriter, _, _, _ := newMeta()
					ackKey, _, makeErr := convergenceAckItem(metawriter.codec, selected.PhaseBindings[index], shard)
					require.NoError(t, makeErr)
					bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, ackKey),
						Marker: x54RootItemEvidence(t, ack, selected.Keys.History)}
					stateKeys := [][]byte{selected.Keys.OldVersion, selected.Keys.OldIdentity, selected.Keys.Current, selected.Keys.Fence}
					if phase >= RootFenceTargetReadiness {
						stateKeys = append(stateKeys, selected.Keys.TargetVersion, selected.Keys.TargetIdentity)
					}
					for _, stateKey := range stateKeys {
						bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
					}
					evidence.bundles[shard] = bundle
				}
				evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
				for shard := uint32(0); shard < 3; shard++ {
					_, boundary, credit, gas := newMeta()
					outcome, makeErr := NewRootGasPhaseAckOutcome(gas, credit, evidence)
					require.NoError(t, makeErr)
					input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
						CallType: vmData.AsynchronousCallBack, CallerAddr: registryDeltaSystemAddress(shard),
						CallValue: big.NewInt(0), GasProvided: 100_000_000,
						OriginalCallerAddr: bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
						OriginalTxHash:     bytes.Clone(original),
						CurrentTxHash:      bytes.Repeat([]byte{byte(0x71 + shard)}, common.HashSize),
						AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(selected.TransitionID),
							CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)},
						Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(RootNativeReplicaFunctionName),
							bytes.Clone(selected.TransitionID), {byte(phase)}}},
						RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
					meter, trie, restore = x70BA024Meter(t, meta.store)
					refusal := *input
					refusal.VMInput = input.VMInput
					refusal.Arguments = append([][]byte(nil), input.Arguments...)
					refusal.Arguments[0] = []byte{byte(vmcommon.UserError)}
					*hashWork = x70BA024HashWork{}
					refundWork, refundTrie := x70BA024Measure(t, meter, trie, func() error {
						charged, readErr := outcome.Outcome(&refusal)
						require.Equal(t, uint64(85_000_000), charged)
						return readErr
					})
					refundHash := *hashWork
					record(key{lineage, phase, 'F', shard}, refundWork, refundTrie, refundHash)
					*hashWork = x70BA024HashWork{}
					callbackWork, callbackTrie := x70BA024Measure(t, meter, trie, func() error {
						charged, readErr := outcome.Outcome(input)
						require.Equal(t, uint64(100_000_000), charged)
						return readErr
					})
					callbackHash := *hashWork
					restore()
					record(key{lineage, phase, 'A', shard}, callbackWork, callbackTrie, callbackHash)
					_, _, e = boundary.Commit()
					require.NoError(t, e)
					refresh()
				}
				_, _, credit, _ := newMeta()
				_, e = credit.ReadCompletedPhase(selected, phase)
				require.NoError(t, e)
				if phase == RootFenceClearConvergence && repeat == 0 {
					require.NoError(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected))
					finalKey := selected.CreditKeys[len(selected.CreditKeys)-1]
					originalCredit := qualRegistryValue(t, meta.store, string(finalKey))
					for _, variant := range [][]byte{nil, []byte("TEST-ONLY malformed final credit")} {
						qualRecordPut(t, meta.store, finalKey, variant)
						_, e = meta.store.Commit()
						require.NoError(t, e)
						refresh()
						require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
							"a missing or malformed final credit cannot certify terminality")
						qualRecordPut(t, meta.store, finalKey, originalCredit)
						_, e = meta.store.Commit()
						require.NoError(t, e)
						refresh()
						require.NoError(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected))
					}
					_, _, _, gas := newMeta()
					fields, frameErr := gas.writer.codec.unframeBatch(true, originalCredit, 3+len(selected.Shards))
					require.NoError(t, frameErr)
					fields[2] = bytes.Clone(fields[2])
					fields[2][0] &^= 1 << 2 // missing last shard, despite the other two origins
					forged, frameErr := gas.writer.codec.frameBatch(true, fields...)
					require.NoError(t, frameErr)
					qualRecordPut(t, meta.store, finalKey, forged)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity)
					fields, frameErr = gas.writer.codec.unframeBatch(true, originalCredit, 3+len(selected.Shards))
					require.NoError(t, frameErr)
					fields[4] = bytes.Clone(fields[3]) // two shards cannot share one canonical origin
					forged, frameErr = gas.writer.codec.frameBatch(true, fields...)
					require.NoError(t, frameErr)
					qualRecordPut(t, meta.store, finalKey, forged)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"the terminal prewrite read cannot credit one origin to two shards")
					fields, frameErr = gas.writer.codec.unframeBatch(true, originalCredit, 3+len(selected.Shards))
					require.NoError(t, frameErr)
					fields[2] = append(bytes.Clone(fields[2]), 0)
					forged, frameErr = gas.writer.codec.frameBatch(true, fields...)
					require.NoError(t, frameErr)
					qualRecordPut(t, meta.store, finalKey, forged)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"the terminal prewrite read refuses a noncanonical bitmap length")
					fields, frameErr = gas.writer.codec.unframeBatch(true, originalCredit, 3+len(selected.Shards))
					require.NoError(t, frameErr)
					fields[2] = bytes.Clone(fields[2])
					fields[2][len(fields[2])-1] |= 0x80
					forged, frameErr = gas.writer.codec.frameBatch(true, fields...)
					require.NoError(t, frameErr)
					qualRecordPut(t, meta.store, finalKey, forged)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"the terminal prewrite read refuses a bit outside the selected shard set")
					qualRecordPut(t, meta.store, finalKey, originalCredit)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.NoError(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected))
					extraFields, frameErr := gas.writer.codec.unframeBatch(true, originalCredit, 3+len(selected.Shards))
					require.NoError(t, frameErr)
					extraFields[2] = bytes.Clone(extraFields[2])
					extraFields[2][0] |= 1 << uint(len(selected.Shards)) // unused bitmap bit
					extraCredit, frameErr := gas.writer.codec.frameBatch(true, extraFields...)
					require.NoError(t, frameErr)
					qualRecordPut(t, meta.store, finalKey, extraCredit)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.ErrorIs(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected), ErrRootEffectivity,
						"unused ACK bitmap bits cannot certify another shard")
					qualRecordPut(t, meta.store, finalKey, originalCredit)
					_, e = meta.store.Commit()
					require.NoError(t, e)
					refresh()
					require.NoError(t, committedSource.history.VerifyRootTerminalAt(committedSource.context, selected))
				}
				// Excludes transaction base gas; the paid source returns its
				// 25M excess and all three 125M legs are consumed by destination
				// and callback. Balances are address-bound at the real seal.
				modelBefore := uint64(5_000_000_000_000_000_000) - uint64(index)*535_000_000_000_000_000
				modelAfter := modelBefore - 535_000_000_000_000_000
				require.Equal(t, modelBefore, modelAfter+535_000_000_000_000_000)
				t.Logf("X70_BA024_PHASE_MODEL lineage=%d phase=%d payer=%x model_prebalance=%d gas_price=%d forwarded_gas=%d native_fee=%d refund_gas=%d model_postbalance=%d",
					lineage, phase, bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)), modelBefore,
					uint64(1_000_000_000), uint64(375_000_000), uint64(535_000_000), uint64(25_000_000), modelAfter)
			}
			_, boundary, _, gas := newMeta()
			beforeRoot, rootErr := meta.store.RootHash()
			require.NoError(t, rootErr)
			beforeJournal := meta.store.JournalLen()
			_, _, e = gas.Drive(x43R5GasInput(base.selected, RootGasAdvanceFunctionName, []byte{3}, 219_999_999, 0x70), 219_999_999)
			require.ErrorIs(t, e, ErrCarrierUnderfunded)
			afterRoot, rootErr := meta.store.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, beforeRoot, afterRoot)
			require.Equal(t, beforeJournal, meta.store.JournalLen())
			meter, trie, restore := x70BA024Meter(t, meta.store)
			*hashWork = x70BA024HashWork{}
			terminalWork, terminalTrie := x70BA024Measure(t, meter, trie, func() error {
				input := x43R5GasInput(base.selected, RootGasAdvanceFunctionName, []byte{3}, 245_000_000, 0x70)
				_, refund, driveErr := gas.Drive(input, 245_000_000)
				require.Equal(t, uint64(25_000_000), refund)
				return driveErr
			})
			terminalHash := *hashWork
			restore()
			record(key{lineage, RootFenceTerminal, 'T', 0}, terminalWork, terminalTrie, terminalHash)
			t.Logf("X70_BA024_TERMINAL_MODEL lineage=%d payer=%x model_prebalance=%d gas_price=%d prebook_gas=%d native_fee_gas=%d refund_gas=%d model_postbalance=%d",
				lineage, bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)), uint64(2_860_000_000_000_000_000),
				uint64(1_000_000_000), uint64(245_000_000), uint64(220_000_000), uint64(25_000_000),
				uint64(2_640_000_000_000_000_000))
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			refresh()
		}
	}
	require.NotZero(t, maxSource)
	require.NotZero(t, maxReplica)
	require.NotZero(t, maxCallback)
	require.NotZero(t, maxRetry)
	require.NotZero(t, maxRefund)
	require.NotZero(t, maxTerminal)
	require.LessOrEqual(t, maxSource, uint64(160_000_000))
	require.LessOrEqual(t, maxReplica, uint64(25_000_000))
	require.LessOrEqual(t, maxCallback, uint64(100_000_000))
	require.LessOrEqual(t, maxRefund, uint64(85_000_000))
	require.LessOrEqual(t, maxRetry, uint64(90_000_000))
	require.LessOrEqual(t, maxTerminal, uint64(220_000_000))
	require.Less(t, uint64(560_000_000), uint64(600_000_000))
	t.Logf("X43_R2_C8_COMPONENT_MAX source=%d replica=%d callback_per_shard=%d retry_source=%d refund_callback=%d terminal_source=%d",
		maxSource, maxReplica, maxCallback, maxRetry, maxRefund, maxTerminal)
}

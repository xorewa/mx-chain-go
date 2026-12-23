package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeDirectFTSourceOwner is the actual approved source-only current
// authority and exclusive original carrier owner. The returned existing
// identity must commit the full approved value context, including the
// native original hash and roles. No local same-shard factor assertion,
// caller commitment, or effect-ID derivation substitutes for this owner.
type nativeDirectFTSourceOwner interface {
	VerifyNativeDirectFTSource(*HeaderTimeContext, positionTransferBinding, *nativeValidation.NativeOriginalSourceAuthorization, *nativeOriginalHolderPolicy,
		[]byte, *big.Int, directHolderHeads) (valueEffectIdentity, error)
	// Physical limits and exact native payload digest must come from the
	// admitted original carrier owner. No P2/P4 default is available.
	NativeDirectFTPhysicalContext(*HeaderTimeContext, positionTransferBinding, *nativeValidation.NativeOriginalSourceAuthorization) (directFTRecordLimits, []byte, error)
	// The admitted retained-resource owner reserves the exact protected item
	// before debit, in the existing source journal. This is not a new budget
	// or a default P4 allocation; until that actual owner exists it cannot admit.
	// The source accounting owner alone writes the physical item.
	ReserveNativeDirectFTRecord(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization,
		valueEffectIdentity, []byte, uint64) error
	// Persist the exact item through the native retained-record budget in
	// the same source journal. The gate supplies the record it already
	// encoded and reserved; the owner must recheck it before writing.
	PersistNativeDirectFTRecord(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization,
		valueEffectIdentity, *registrationRecords, []byte, []byte) error
	// Verify the complete real owner215 terminal service and retained native
	// continuation under this exact effect/price, before source debit. A
	// structural codec or funding reservation alone is not serviceability.
	VerifyNativeDirectFTTerminalReadiness(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization,
		valueEffectIdentity, CarrierReservation) error
	FinishNativeDirectFTSource(*HeaderTimeContext, *nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization,
		valueEffectIdentity, CarrierReservation, uint64) error
	ReadNativeDirectFTSource(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity) (valueEffectIdentity, error)
	IsInterfaceNil() bool
}

type nativeDirectFTSourceGate struct {
	owner                                    nativeDirectFTSourceOwner
	policy                                   *nativeOriginalHolderPolicy
	reader                                   *setupLocalStateReader
	header                                   *HeaderTimeContext
	binding                                  positionTransferBinding
	auth                                     *nativeValidation.NativeOriginalSourceAuthorization
	accounting                               *nativeValueSourceAccounting
	quantity                                 *big.Int
	identity                                 *valueEffectIdentity
	domain, payloadDigest, recordKey, record []byte
	physicalLimits                           directFTRecordLimits
}

func (g *nativeDirectFTSourceGate) IsInterfaceNil() bool { return g == nil }

func (g *nativeDirectFTSourceGate) Classify(function string, ids [][]byte) (bool, error) {
	if function != core.BuiltInFunctionESDTTransfer || len(ids) != 1 || !bytes.Equal(ids[0], g.binding.token) {
		return false, errDirectHolderRoute
	}
	return true, nil
}

func (g *nativeDirectFTSourceGate) CheckTransfer(function string, source []byte, parsed *vmcommon.ParsedESDTTransfers, _ *vmcommon.ContractCallInput) error {
	if function != core.BuiltInFunctionESDTTransfer || g.identity != nil || parsed == nil || parsed.CallFunction != "" ||
		len(parsed.CallArgs) != 0 || len(parsed.ESDTTransfers) != 1 || !bytes.Equal(source, g.accounting.source) ||
		!bytes.Equal(parsed.RcvAddr, g.accounting.destination) {
		return errDirectHolderRoute
	}
	leg := parsed.ESDTTransfers[0]
	if leg == nil || !bytes.Equal(leg.ESDTTokenName, g.binding.token) || leg.ESDTTokenType != uint32(core.Fungible) ||
		leg.ESDTTokenNonce != 0 || leg.ESDTValue == nil || leg.ESDTValue.Sign() <= 0 || leg.ESDTValue.Cmp(g.quantity) != 0 {
		return errDirectHolderRoute
	}
	// Actual source account and FINAL local heads, not remote guessed
	// holder facts; the authoritative owner verifies the source policy and
	// exact approved cross-shard context in this same read-only journal.
	if err := directEOA(g.reader.current.current.codec.state.accounts, source); err != nil {
		return err
	}
	heads, err := (&directHolderRoute{reader: g.reader}).heads(g.binding.token, source)
	if err != nil {
		return err
	}
	// The actual F07 owner establishes the local source's canonical
	// eligibility/clearance under this same original operation before the
	// independent source effect/transport owner can authorize anything.
	if err = g.policy.VerifyCurrentDirectSourceHolderFactors(g.header, cloneDirectBinding(g.binding), source, heads); err != nil {
		return err
	}
	identity, err := g.owner.VerifyNativeDirectFTSource(g.header, cloneDirectBinding(g.binding), g.auth, g.policy,
		bytes.Clone(g.accounting.destination), new(big.Int).Set(g.quantity), heads)
	if err != nil {
		return err
	}
	limits, payload, err := g.owner.NativeDirectFTPhysicalContext(g.header, cloneDirectBinding(g.binding), g.auth)
	if err != nil {
		return err
	}
	codec := g.reader.current.current.codec
	if _, err = boundedDirectFTCodec(codec, limits); err != nil || len(payload) != codec.hasher.Size() {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	g.physicalLimits, g.payloadDigest = limits, bytes.Clone(payload)
	identity = detachNativeValueEffect(identity)
	g.identity = &identity
	return nil
}

func (g *nativeDirectFTSourceGate) reserve() error {
	if g.identity == nil {
		return errDirectHolderRoute
	}
	if err := g.accounting.reserve(directFTKind, *g.identity); err != nil {
		return err
	}
	// Build the immutable typed record from the actual native observation
	// and retained reservation, never an active price or caller context.
	// Any mismatch aborts the same native rollback operation before debit.
	codec := g.reader.current.current.codec
	facts := g.auth.Snapshot()
	shard, epoch, nonce, round, err := g.header.ExecutionCoordinates()
	if err != nil || shard != facts.SourceShard {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	price := g.accounting.reservation.Price
	record := &directFTSourceRecord{identity: *g.identity, roles: facts,
		origin:      SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round},
		destination: bytes.Clone(g.accounting.destination), cebEpoch: g.binding.epoch, quantity: g.quantity,
		nativePayloadDigest: g.payloadDigest, receiptIdentity: facts.OriginalHash,
		priceIdentity: bytes.Clone(g.accounting.reservation.Identity), destinationGas: price.Destination,
		successGas: price.Success, refundGas: price.Refund, completionGas: price.Completion}
	raw, identity, err := encodeDirectFTSourceRecord(codec, g.domain, record, g.physicalLimits)
	if err != nil || !sameNativeValueEffect(identity, *g.identity) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	reservation := *g.accounting.reservation
	reservation.Identity = bytes.Clone(reservation.Identity)
	if err = verifyReadOnlyNativeState(g.accounting.stores, func() error {
		return g.owner.VerifyNativeDirectFTTerminalReadiness(g.header, g.auth,
			detachNativeValueEffect(identity), reservation)
	}, errDirectHolderRoute); err != nil {
		return err
	}
	key, err := directFTSourceRecordKey(codec, facts.OriginalHash)
	if err != nil {
		return err
	}
	account, err := codec.state.systemAccount()
	if err != nil {
		return err
	}
	prior, _, err := account.RetrieveValue(key)
	if err != nil || len(prior) != 0 {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	// Reserve exactly this protected item before any native value debit.
	// The actual P4 resource owner must account for its key and exact size.
	// Nothing here chooses a budget or a release/retention policy.
	if err = g.owner.ReserveNativeDirectFTRecord(g.header, g.auth,
		detachNativeValueEffect(identity), bytes.Clone(key), uint64(len(raw))); err != nil {
		return err
	}
	// Reservation is not permission to persist a competing source record.
	account, err = codec.state.systemAccount()
	if err != nil {
		return err
	}
	prior, _, err = account.RetrieveValue(key)
	if err != nil || len(prior) != 0 {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	g.recordKey, g.record = key, raw
	return nil
}

// persistRecord is exclusively the native source accounting owner's
// physical write. Called after the admitted original's successful local
// execution and source owner finish, in the same rollback journal as the
// position, retained funding, accumulator and pending original receipt.
func (g *nativeDirectFTSourceGate) persistRecord(op *rollbackOperation, boundary *RollbackContainment) error {
	if g == nil || check.IfNil(g.owner) || g.identity == nil || len(g.recordKey) == 0 || len(g.record) == 0 ||
		g.accounting == nil || g.accounting.identity == nil ||
		!sameNativeValueEffect(*g.identity, *g.accounting.identity) {
		return errDirectHolderRoute
	}
	codec := g.reader.current.current.codec
	return op.withWrite(boundary, codec.state.accounts, func() error {
		if err := g.accounting.verifyOpen(); err != nil {
			return err
		}
		held, err := decodeDirectFTSourceRecord(codec, g.domain, g.record, g.physicalLimits)
		if err != nil || !sameNativeValueEffect(*g.identity, held.identity) {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		key, err := directFTSourceRecordKey(codec, g.auth.Snapshot().OriginalHash)
		if err != nil || !bytes.Equal(key, g.recordKey) {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		account, err := codec.state.systemAccount()
		if err != nil {
			return err
		}
		previous, _, err := account.RetrieveValue(key)
		if err != nil || len(previous) != 0 {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		return g.owner.PersistNativeDirectFTRecord(g.header, g.auth,
			detachNativeValueEffect(*g.identity), codec, bytes.Clone(key), bytes.Clone(g.record))
	})
}

// executeOriginalDirectFTSource uses the native existing source debit and
// local position-map writer. The only carrier here is the existing direct
// original; an additional output transfer would be a second value path.
func (o *NativeDirectHolderOwner) executeOriginalDirectFTSource(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput,
	selected nativeValueOriginal, source *nativeValidation.NativeOriginalSourceAuthorization) (*vmcommon.VMOutput, error) {
	if check.IfNil(o.args.DirectSource) || check.IfNil(o.args.Current) || o.args.ValueFunding == nil ||
		source == nil || o.args.PositiveAmountBytes == 0 || len(input.Arguments) != 2 ||
		uint64(len(input.Arguments[1])) > o.args.PositiveAmountBytes {
		return nil, errDirectHolderRoute
	}
	// Owner215 selected only originally plain unguarded and unrelayed
	// direct FT for this terminal mapping. Broader native role classes have
	// their own outstanding whole-row contract; no source debit through
	// this class before its actual terminal allocation/continuation exists.
	roles := source.Snapshot()
	if roles.Guarded || roles.Relayed {
		return nil, errDirectHolderRoute
	}
	quantity := new(big.Int).SetBytes(input.Arguments[1])
	if quantity.Sign() <= 0 {
		return nil, errDirectHolderRoute
	}
	boundary, _, reader, err := o.args.Setup.localState(o.args.Current)
	if err != nil {
		return nil, err
	}
	nativePolicy := o.args.Holder.NativeHolderPolicy()
	if check.IfNil(nativePolicy) {
		return nil, errDirectHolderRoute
	}
	policy, err := nativePolicy.directPolicyForOriginal(reader.current)
	if err != nil {
		return nil, err
	}
	accounting := &nativeValueSourceAccounting{token: bytes.Clone(selected.token), source: bytes.Clone(tx.SndAddr),
		destination: bytes.Clone(selected.destination), sourceAuth: source, funding: o.args.ValueFunding,
		effects: o.args.Setup.args.Effects, available: input.GasProvided, remote: true, stores: boundary.stores}
	if !accounting.readyToReserve() {
		return nil, errDirectHolderRoute
	}
	var output *vmcommon.VMOutput
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var binding positionTransferBinding
		var domain []byte
		e := op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var e error
				binding, e = o.args.Current.CurrentDirectPositionBinding(selected.header, bytes.Clone(selected.token))
				if e != nil {
					return e
				}
				if !bytes.Equal(binding.token, selected.token) {
					return errDirectHolderRoute
				}
				current := o.args.Holder.inputs().nativeCurrent
				if current == nil {
					return errDirectHolderRoute
				}
				domain, e = current.verifiedNetworkDomain(reader.current.current.codec.hasher.Size())
				return e
			}, errDirectHolderRoute)
		})
		if e != nil {
			return nil, e
		}
		builtins := o.args.Builtins
		builtins.GasMap = o.args.GasSchedule.LatestGasSchedule()
		native, e := newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer,
			func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
				return &directHolderPayability{o.args.Payable, bytes.Clone(tx.SndAddr), bytes.Clone(tx.RcvAddr)}, nil
			})
		if e != nil {
			return nil, e
		}
		gate := &nativeDirectFTSourceGate{owner: o.args.DirectSource, policy: policy, reader: reader, header: selected.header,
			binding: cloneDirectBinding(binding), auth: source, accounting: accounting, quantity: quantity, domain: bytes.Clone(domain)}
		output, _, e = native.executeOwnedPositionRoute(op, reader, selected.header, input, gate,
			resolveDirectFTSourceAccounts, binding, true, false, gate.reserve)
		if e != nil {
			return nil, e
		}
		e = op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			if accounting.identity == nil || accounting.reservation == nil {
				return errDirectHolderRoute
			}
			// The actual transport owner receives a detached native original,
			// never a separately supplied hash or re-created source context.
			encoded, e := o.args.Source.ProtoMarshalizer.Marshal(tx)
			if e != nil {
				return e
			}
			frozen := &nativeTx.Transaction{}
			if e = o.args.Source.ProtoMarshalizer.Unmarshal(frozen, encoded); e != nil {
				return e
			}
			shard := o.args.Setup.args.Coordinator.SelfId()
			if !source.MatchesOriginal(frozen, shard) {
				return errDirectHolderRoute
			}
			reserve := *accounting.reservation
			reserve.Identity = bytes.Clone(reserve.Identity)
			count, valid := batchCarrierCount(output)
			if !valid || count != 0 {
				return errDirectHolderRoute
			}
			if _, realCarrier := o.args.DirectSource.(*NativeDirectFTSourceCarrierOwner); realCarrier {
				if !nativeSourceSpendFitsRemainder(accounting.available, output.GasRemaining, reserve.Remaining) {
					return errDirectHolderRoute
				}
			} else if output.GasRemaining > reserve.Remaining {
				// Synthetic transport owners observe the native VM output but do
				// not charge the pinned built-in cost. Keep their surplus guard.
				return errDirectHolderRoute
			}
			// The native original itself is the selected carrier. Give the
			// transport owner only actual native gas remaining, not a
			// mutable VM output with a second value-applying path.
			if e = o.args.DirectSource.FinishNativeDirectFTSource(selected.header, frozen, source,
				detachNativeValueEffect(*accounting.identity), reserve, output.GasRemaining); e != nil {
				return e
			}
			if !source.MatchesOriginal(frozen, shard) || !source.MatchesOriginal(tx, shard) {
				return errDirectHolderRoute
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
		if e = gate.persistRecord(op, boundary); e != nil {
			return nil, e
		}
		if e = accounting.recordPendingSourceReceipt(op, boundary, selected.header); e != nil {
			return nil, e
		}
		// Read all protected source accounting after the final receipt write,
		// still within the original rollback operation.
		e = op.withWrite(boundary, o.args.Setup.args.Accounts, func() error {
			e := verifyReadOnlyNativeState(boundary.stores, func() error {
				held, err := o.args.DirectSource.ReadNativeDirectFTSource(selected.header, source, detachNativeValueEffect(*accounting.identity))
				if err != nil {
					return err
				}
				if !sameNativeValueEffect(*accounting.identity, held) {
					return errDirectHolderRoute
				}
				// Independently read the actual native protected record in
				// the original journal, not a returned/cached association.
				codec := reader.current.current.codec
				account, err := codec.state.systemAccount()
				if err != nil {
					return err
				}
				raw, _, err := account.RetrieveValue(gate.recordKey)
				if err != nil || !bytes.Equal(raw, gate.record) {
					return keepNodeLocalFault(err, errDirectHolderRoute)
				}
				decoded, err := decodeDirectFTSourceRecord(codec, gate.domain, raw, gate.physicalLimits)
				if err != nil || !sameNativeValueEffect(*accounting.identity, decoded.identity) {
					return keepNodeLocalFault(err, errDirectHolderRoute)
				}
				return nil
			}, errDirectHolderRoute)
			if e != nil {
				return e
			}
			return accounting.verifyOpen()
		})
		if e != nil {
			return nil, e
		}
		// The real carrier consumes the pinned source work charge. Synthetic
		// owners in earlier gate tests only observe the native VM remainder;
		// they do not implement the transport economics contract.
		if _, realCarrier := o.args.DirectSource.(*NativeDirectFTSourceCarrierOwner); realCarrier {
			if accounting.reservation == nil || output == nil ||
				output.GasRemaining != accounting.reservation.Total ||
				accounting.reservation.Price.Source == 0 ||
				accounting.reservation.LegGas == 0 {
				return nil, vm.DRWAContextChanged(nil)
			}
			output.GasRemaining = accounting.reservation.LegGas
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		if boundary.failure != nil {
			return nil, vm.DRWALocalRecordFault("executeOriginalDirectFTSource", err)
		}
		return nil, err
	}
	return output, nil
}

func resolveDirectFTSourceAccounts(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
	guarded, ok := accounts.(*routeNativeAccounts)
	if !ok || guarded == nil || guarded.guard == nil || guarded.guard.closed || input == nil ||
		input.Function != core.BuiltInFunctionESDTTransfer || bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		return nil, nil, errDirectHolderRoute
	}
	sender, err := resolveDirectHolderAccount(guarded, input.CallerAddr)
	if err != nil {
		return nil, nil, err
	}
	// routeNativeOperation.bindUser independently requires a nil remote
	// recipient and the exact native local source; no receiver lookup.
	return sender, nil, nil
}

// nativeLocalDirectFTSource is source-local retained-state readback only.
// It cannot be supplied by a caller or substituted for S/H/M/B membership
// at the destination. The actual original carrier/remote acquisition remains
// a distinct first-use gate.
type nativeLocalDirectFTSource struct {
	prior                            holderPriorObservation
	record                           *directFTSourceRecord
	source, member, funding, receipt []byte
}

// readSelectedLocalDirectFTSource obtains all four associated protected
// native items at the one actual locally selected execution parent S.
// The caller is the original native owner, which must retain its actual
// original authentication and independently selected source-era physical
// limits/payload observation. This is not an historical remote service.
func (o *NativeDirectHolderOwner) readSelectedLocalDirectFTSource(header *HeaderTimeContext,
	tx *nativeTx.Transaction, auth *nativeValidation.NativeOriginalSourceAuthorization,
	limits directFTRecordLimits, payloadDigest []byte) (*nativeLocalDirectFTSource, error) {
	if o == nil || header == nil || o.args.Setup == nil || o.args.Holder == nil ||
		!auth.MatchesOriginal(tx, o.args.Setup.args.Coordinator.SelfId()) {
		return nil, errDirectHolderRoute
	}
	setup := o.args.Setup
	in := o.args.Holder.inputs()
	if in.nativeCurrent == nil || in.finality == nil || in.finality.holderPrior == nil ||
		in.finality.holderPrior.codec.state.accounts != setup.args.Accounts {
		return nil, errDirectHolderRoute
	}
	prior := in.finality.holderPrior
	codec := setup.codec
	if _, err := boundedDirectFTCodec(codec, limits); err != nil || len(payloadDigest) != codec.hasher.Size() {
		return nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	domain, err := in.nativeCurrent.verifiedNetworkDomain(codec.hasher.Size())
	if err != nil {
		return nil, err
	}
	facts := auth.Snapshot()
	name, arguments, err := o.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	if err != nil || name != core.BuiltInFunctionESDTTransfer || len(arguments) != 2 ||
		len(arguments[1]) == 0 || len(arguments[1]) > limits.amountBytes {
		return nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	key, err := directFTSourceRecordKey(codec, facts.OriginalHash)
	if err != nil {
		return nil, err
	}
	receiptKey, err := sourceReceiptKey(codec, facts.OriginalHash)
	if err != nil {
		return nil, err
	}
	// These are the native record codecs, not a second funding or effect
	// owner. No live price lookup, reservation, state write or proof cache.
	fundingCodec := &CarrierFunding{codec: codec}
	result := &nativeLocalDirectFTSource{}
	observed, err := prior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		read := func(k []byte, recordLimit int) ([]byte, error) {
			raw, _, err := tracker.RetrieveValue(k)
			if err != nil {
				return nil, err
			}
			if len(raw) == 0 || len(raw) > recordLimit {
				return nil, errDirectHolderRoute
			}
			return bytes.Clone(raw), nil
		}
		raw, err := read(key, limits.recordBytes)
		if err != nil {
			return err
		}
		r, err := decodeDirectFTSourceRecord(codec, domain, raw, limits)
		if err != nil || !bytes.Equal(r.roles.OriginalHash, facts.OriginalHash) ||
			r.roles.SourceShard != facts.SourceShard || r.roles.Guarded != facts.Guarded ||
			r.roles.Relayed != facts.Relayed || !bytes.Equal(r.roles.Sender, facts.Sender) ||
			!bytes.Equal(r.roles.Guardian, facts.Guardian) || !bytes.Equal(r.roles.Relayer, facts.Relayer) ||
			!bytes.Equal(r.roles.FeePayer, facts.FeePayer) || !bytes.Equal(r.destination, tx.RcvAddr) ||
			!bytes.Equal(r.nativePayloadDigest, payloadDigest) || !bytes.Equal(r.identity.token, arguments[0]) ||
			r.quantity.Cmp(new(big.Int).SetBytes(arguments[1])) != 0 {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		memberKey, _, err := setup.args.Effects.member(r.identity.token, r.identity.effect, r.identity.commitment)
		if err != nil {
			return err
		}
		member, err := read(memberKey, codec.maxBytes)
		if err != nil || !bytes.Equal(member, r.identity.commitment) {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		binding, err := fundingCodec.binding(r.identity.class, r.identity.effect)
		if err != nil || !bytes.Equal(binding, r.fundingBinding) {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		fundingRaw, err := read(append([]byte(carrierFundingPrefix), binding...), codec.maxBytes)
		if err != nil {
			return err
		}
		funding, err := fundingCodec.decode(r.identity.class, binding, fundingRaw)
		if err != nil || funding.Phase != CarrierOpen || funding.Legs != 1 ||
			!bytes.Equal(funding.Identity, r.priceIdentity) || funding.Price.Destination != r.destinationGas ||
			funding.Price.Success != r.successGas || funding.Price.Refund != r.refundGas ||
			funding.Price.Completion != r.completionGas {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		receiptRaw, err := read(receiptKey, codec.maxBytes)
		if err != nil {
			return err
		}
		receipt, err := decodeSourceReceipt(codec, facts.OriginalHash, receiptRaw)
		if err != nil || receipt.Source != r.origin || receipt.Updated != r.origin ||
			receipt.Outcome != SourceReceiptPending || receipt.GasFinal || receipt.RefundKnown || receipt.Completed ||
			!bytes.Equal(receipt.Payer, facts.FeePayer) {
			return keepNodeLocalFault(err, errDirectHolderRoute)
		}
		result.record, result.source, result.member, result.funding, result.receipt = r, raw, member, fundingRaw, receiptRaw
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The selected local parent must be the actual source execution block,
	// not a later root carrying the same bytes.
	s, hash, root := prior.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(s) || !bytes.Equal(hash, observed.predecessor) || !bytes.Equal(root, observed.root) ||
		result.record.origin != receiptCoordinatesOf(s) {
		return nil, errDirectHolderRoute
	}
	if err = prior.recheckNativePrior(header, observed); err != nil {
		return nil, err
	}
	if !auth.MatchesOriginal(tx, setup.args.Coordinator.SelfId()) {
		return nil, errDirectHolderRoute
	}
	result.prior = observed
	return result, nil
}

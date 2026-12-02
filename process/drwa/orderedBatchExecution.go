package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errOrderedBatch = errors.New("invalid DRWA ordered batch")

const (
	batchOrdinary  = "ORDINARY_ESDT"
	batchRegulated = "REGULATED_ESDT"
	batchEGLD      = "NATIVE_EGLD"
	batchSettled   = "SETTLED"
	batchRefunded  = "REFUNDED"
)

type orderedBatchLeg struct {
	kind       string
	identifier []byte
	family     uint32
	nonce      uint64
	quantity   *big.Int
}

type orderedBatch struct {
	token, source, destination, digest []byte
	legs                               []orderedBatchLeg
}

func (b orderedBatch) detached() orderedBatch {
	result := orderedBatch{token: bytes.Clone(b.token), source: bytes.Clone(b.source), destination: bytes.Clone(b.destination), digest: bytes.Clone(b.digest), legs: make([]orderedBatchLeg, len(b.legs))}
	for i, l := range b.legs {
		result.legs[i] = orderedBatchLeg{l.kind, bytes.Clone(l.identifier), l.family, l.nonce, new(big.Int).Set(l.quantity)}
	}
	return result
}

// The actual admitted owner supplies current registry and class/profile policy
// (OPEN, gated-direct, exact CEB, source/destination local factors, EOA and
// other restrictions). Every regulated position is individually checked.
// Neither this interface nor a batch digest authorizes an operation.
type orderedBatchPolicy interface {
	TokenClassifier
	CheckBatch(orderedBatch) error
	CheckRegulatedLeg(orderedBatch, int) error
}

// Private canonical parse-seam adapter. Only the already-regulated graph uses
// it. The native identifier probe and parsed complete vector are the sole
// source of leg order/type/quantity; this component never parses token data.
type orderedBatchGate struct {
	codec                   *registrationRecords
	policy                  orderedBatchPolicy
	stores                  []state.AccountsAdapter
	maxLegs, maxAmountBytes int
	egldEnabled             bool
	ids                     [][]byte
	kinds                   []string
	token                   []byte
	classified              bool
	expected                *orderedBatch
	verified                bool
	batch                   orderedBatch
	beforeDebit             func(orderedBatch) error
}

func (g *orderedBatchGate) IsInterfaceNil() bool { return g == nil }

func (g *orderedBatchGate) Classify(function string, ids [][]byte) (bool, error) {
	if g.classified || function != core.BuiltInFunctionMultiESDTNFTTransfer || len(ids) == 0 || len(ids) > g.maxLegs {
		return false, errOrderedBatch
	}
	g.classified = true
	g.ids = make([][]byte, len(ids))
	g.kinds = make([]string, len(ids))
	err := verifyReadOnlyNativeState(g.stores, func() error {
		membership := make(map[string]bool)
		for i, id := range ids {
			g.ids[i] = bytes.Clone(id)
			if string(id) == vmcommon.EGLDIdentifier {
				if !g.egldEnabled {
					return errOrderedBatch
				}
				g.kinds[i] = batchEGLD
				continue
			}
			if !vmcommon.ValidateToken(id) {
				return errOrderedBatch
			}
			regulated, seen := membership[string(id)]
			if !seen {
				var e error
				regulated, e = g.policy.ClassifyToken(bytes.Clone(id))
				if e != nil {
					return e
				}
				membership[string(id)] = regulated
			}
			g.kinds[i] = batchOrdinary
			if regulated {
				if len(g.token) != 0 && !bytes.Equal(g.token, id) {
					return errOrderedBatch
				}
				g.token = bytes.Clone(id)
				g.kinds[i] = batchRegulated
			}
		}
		return nil
	}, errOrderedBatch)
	return len(g.token) != 0 && err == nil, err
}

// The raw fields are the snapshot at the *same* native parse seam. Their only
// use here is to reject ambiguous EGLD nonce encodings (including truncated
// nonzero nonces) and require the exact tuple layout, never to derive amounts.
// Transport metadata and emitted/received bytes are separately bound by the
// native carrier owner. This is EXPERIMENTAL semantic framing, not AR-28.
func (g *orderedBatchGate) normalize(source []byte, p *vmcommon.ParsedESDTTransfers, input *vmcommon.ContractCallInput) (orderedBatch, error) {
	if !g.classified || len(g.token) == 0 || p == nil || input == nil || len(p.ESDTTransfers) != len(g.ids) ||
		len(source) != len(core.SystemAccountAddress) || len(p.RcvAddr) != len(core.SystemAccountAddress) ||
		!bytes.Equal(source, input.CallerAddr) || p.CallFunction != "" || len(p.CallArgs) != 0 || input.ReturnCallAfterError ||
		vmcommon.IsSmartContractAddress(source) || vmcommon.IsSmartContractAddress(p.RcvAddr) {
		return orderedBatch{}, errOrderedBatch
	}
	first := 1
	if bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		first = 2
	}
	if len(input.Arguments) < first || (len(input.Arguments)-first)/3 != len(g.ids) || (len(input.Arguments)-first)%3 != 0 {
		return orderedBatch{}, errOrderedBatch
	}
	b := orderedBatch{token: bytes.Clone(g.token), source: bytes.Clone(source), destination: bytes.Clone(p.RcvAddr)}
	fields := make([][]byte, 0, len(g.ids))
	var regulatedFamily uint32
	haveRegulatedFamily := false
	for i, l := range p.ESDTTransfers {
		if l == nil || !bytes.Equal(l.ESDTTokenName, g.ids[i]) || !bytes.Equal(input.Arguments[first+3*i], g.ids[i]) || !supplyIntegerFits(l.ESDTValue, g.maxAmountBytes) {
			return orderedBatch{}, errOrderedBatch
		}
		kind := g.kinds[i]
		if kind == batchEGLD {
			if l.ESDTTokenNonce != 0 || l.ESDTTokenType != uint32(core.Fungible) ||
				len(input.Arguments[first+3*i+1]) > 8 || !allZeroBatchBytes(input.Arguments[first+3*i+1]) {
				return orderedBatch{}, errOrderedBatch
			}
		} else if kind == batchRegulated {
			if !positionNonceValid(core.ESDTType(l.ESDTTokenType), l.ESDTTokenNonce) || l.ESDTValue.Sign() <= 0 ||
				len(input.Arguments[first+3*i+1]) > 8 || haveRegulatedFamily && regulatedFamily != l.ESDTTokenType {
				return orderedBatch{}, errOrderedBatch
			}
			regulatedFamily, haveRegulatedFamily = l.ESDTTokenType, true
		}
		leg := orderedBatchLeg{kind, bytes.Clone(l.ESDTTokenName), l.ESDTTokenType, l.ESDTTokenNonce, new(big.Int).Set(l.ESDTValue)}
		b.legs = append(b.legs, leg)
		encoded, err := g.codec.frame([]byte(kind), leg.identifier, binary.BigEndian.AppendUint64(nil, leg.nonce), binary.BigEndian.AppendUint32(nil, leg.family), leg.quantity.Bytes())
		if err != nil {
			return orderedBatch{}, err
		}
		fields = append(fields, encoded)
	}
	vector, err := g.codec.frame(fields...)
	if err != nil {
		return orderedBatch{}, err
	}
	b.digest = g.codec.hasher.Compute("DRWA/BATCH/LEGS/v1" + string(vector))
	return b, nil
}

func allZeroBatchBytes(raw []byte) bool {
	for _, b := range raw {
		if b != 0 {
			return false
		}
	}
	return true
}

func (g *orderedBatchGate) CheckTransfer(function string, source []byte, p *vmcommon.ParsedESDTTransfers, input *vmcommon.ContractCallInput) error {
	if g.verified || function != core.BuiltInFunctionMultiESDTNFTTransfer {
		return errOrderedBatch
	}
	b, err := g.normalize(source, p, input)
	if err != nil {
		return err
	}
	if g.expected != nil && (!bytes.Equal(b.token, g.expected.token) || !bytes.Equal(b.source, g.expected.source) || !bytes.Equal(b.destination, g.expected.destination) || !bytes.Equal(b.digest, g.expected.digest)) {
		return errOrderedBatch
	}
	g.batch = b
	// A refusal before the exact source commitment matches cannot generate a
	// return. A valid policy denial may, subject to the actual native owner.
	g.verified = true
	var policyErr error
	err = verifyReadOnlyNativeState(g.stores, func() error {
		policyErr = g.policy.CheckBatch(b.detached())
		if policyErr != nil {
			return nil
		}
		for i, l := range b.legs {
			if l.kind == batchRegulated {
				policyErr = g.policy.CheckRegulatedLeg(b.detached(), i)
				if policyErr != nil {
					break
				}
			}
		}
		return nil // verify no owner mutation even when the policy denies
	}, errOrderedBatch)
	if err != nil {
		g.verified = false
		return err
	}
	if policyErr != nil {
		return policyErr
	}
	if g.beforeDebit != nil {
		return g.beforeDebit(b.detached())
	}
	return nil
}

// The source owner reserves the actual complete carrier and opens its one
// effect before a cross-shard debit, with the bound profile/limits/funding.
// FinishSourceBatch joins the regulated position owner and binds the actual native output bytes (including metadata),
// not the source call arguments. No second value path or default carrier.
type orderedBatchSourceHost interface {
	orderedBatchPolicy
	ReserveSourceBatch(orderedBatch) error
	FinishSourceBatch(orderedBatch, *vmcommon.VMOutput) error
}

func newOrderedBatchGate(o *routeNativeOperation, codec *registrationRecords, boundary *RollbackContainment, policy orderedBatchPolicy, maxLegs, maxAmountBytes int) (*orderedBatchGate, error) {
	if o == nil || o.name != core.BuiltInFunctionMultiESDTNFTTransfer || codec == nil || codec.state == nil || boundary == nil ||
		check.IfNil(policy) || codec.state.accounts != o.store || maxLegs <= 0 || maxLegs > codec.maxBytes/2 || maxAmountBytes <= 0 || maxAmountBytes > codec.maxBytes {
		return nil, errOrderedBatch
	}
	return &orderedBatchGate{codec: codec, policy: policy, stores: boundary.stores, maxLegs: maxLegs, maxAmountBytes: maxAmountBytes, egldEnabled: o.egldInMulti}, nil
}

// Source and same-shard operation use the native built-in's existing inner
// loop and saves. A refusal rolls back the complete attempt and emits nothing.
func (o *routeNativeOperation) executeOrderedBatch(operation *rollbackOperation, boundary *RollbackContainment, codec *registrationRecords, host orderedBatchSourceHost,
	input *vmcommon.ContractCallInput, resolve routeNativeResolver, maxLegs, maxAmountBytes int) (*vmcommon.VMOutput, error) {
	g, err := newOrderedBatchGate(o, codec, boundary, host, maxLegs, maxAmountBytes)
	if err != nil {
		return nil, err
	}
	var output *vmcommon.VMOutput
	err = operation.withWrite(boundary, codec.state.accounts, func() error {
		g.beforeDebit = func(b orderedBatch) error {
			if o.coordinator.ComputeId(b.source) != o.coordinator.SelfId() {
				return errOrderedBatch
			}
			if o.coordinator.ComputeId(b.destination) != o.coordinator.SelfId() {
				return host.ReserveSourceBatch(b)
			}
			return nil
		}
		var e error
		output, _, e = o.execute(input, g, resolve)
		if e != nil {
			return e
		}
		if e = host.FinishSourceBatch(g.batch.detached(), output); e != nil {
			return e
		}
		count, valid := batchCarrierCount(output)
		remote := o.coordinator.ComputeId(g.batch.destination) != o.coordinator.SelfId()
		if !valid || remote && count != 1 || !remote && count != 0 {
			return errOrderedBatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// Authenticated by the actual incoming native S/H/M/B owner. The exact
// native carried bytes are separate from the ordered semantic digest. The
// retained price is the admitted source price, never the active local one.
// These are internal parameters, not a new consensus wire or status layout.
type orderedBatchDelivery struct {
	identity valueEffectIdentity
	expected orderedBatch // token/source/destination/digest from the authenticated source
	payload  []byte       // entire exact native original carried value vector, metadata included
	price    CarrierPrice
}

func (d orderedBatchDelivery) detached() orderedBatchDelivery {
	d.identity = valueEffectIdentity{d.identity.class, bytes.Clone(d.identity.token), bytes.Clone(d.identity.effect), bytes.Clone(d.identity.commitment)}
	d.expected = orderedBatch{token: bytes.Clone(d.expected.token), source: bytes.Clone(d.expected.source), destination: bytes.Clone(d.expected.destination), digest: bytes.Clone(d.expected.digest)}
	d.payload = bytes.Clone(d.payload)
	return d
}

// No default proof, destination replay state, failure disposition, funding
// or carrier exists. VerifyIncoming must authenticate the complete native
// pending item, exact input, source debit, context, transport bytes and
// beneficiary. ReadOutcome resolves the exact effect/context durably, not a
// missing ACK or a local cache. FailureGas accepts only a deterministic
// lawful terminal denial; unknown dependency/persistence failures stay pending.
// PublishOutcome owns the single exact full-batch receipt/refund, durable
// destination outcome and actual isolated gas/beneficiary accounting.
// VerifyOutcomeOutput authenticates the entire emitted vector and its exact
// captured source identity, not only the regulated leg or an outcome label.
type orderedBatchDestinationHost interface {
	orderedBatchPolicy
	VerifyIncomingBatch(*vmcommon.ContractCallInput, []byte) (orderedBatchDelivery, error)
	ReadBatchOutcome(orderedBatchDelivery) (string, error)
	FailureGas(orderedBatchDelivery, error) (uint64, error)
	PublishBatchOutcome(orderedBatchDelivery, orderedBatch, string, uint64, *vmcommon.VMOutput) error
	VerifyBatchOutcomeOutput(orderedBatchDelivery, orderedBatch, string, batchOutcomeView) error
}

type batchSavepoint struct {
	roots    [][]byte
	journals []int
}

func snapshotBatchAttempt(stores []state.AccountsAdapter) (batchSavepoint, error) {
	s := batchSavepoint{roots: make([][]byte, len(stores)), journals: make([]int, len(stores))}
	for i, store := range stores {
		root, err := store.RootHash()
		if err != nil {
			return batchSavepoint{}, err
		}
		s.roots[i] = bytes.Clone(root)
		s.journals[i] = store.JournalLen()
	}
	return s, nil
}

// Restore the native candidate's sub-operation, not a second commit/journal.
// Failure stays with the original B rollback owner; never publish a refund
// on an uncertain rollback. Check PREVIOUS work is intact as well.
func (s batchSavepoint) restore(stores []state.AccountsAdapter) error {
	for i := len(stores) - 1; i >= 0; i-- {
		if err := stores[i].RevertToSnapshot(s.journals[i]); err != nil {
			return err
		}
	}
	for i, store := range stores {
		root, err := store.RootHash()
		if err != nil {
			return err
		}
		if store.JournalLen() != s.journals[i] || !bytes.Equal(root, s.roots[i]) {
			return errOrderedBatch
		}
	}
	return nil
}

func validateBatchDelivery(o *routeNativeOperation, codec *registrationRecords, d orderedBatchDelivery, input *vmcommon.ContractCallInput) error {
	b := d.expected
	if d.identity.class == "" || d.identity.class == AdminEffectCarrierClass || !vmcommon.ValidateToken(b.token) || !bytes.Equal(d.identity.token, b.token) ||
		len(b.digest) != codec.hasher.Size() || len(d.identity.effect) != codec.hasher.Size() || len(d.identity.commitment) != codec.hasher.Size() ||
		len(d.payload) == 0 || len(d.payload) > codec.maxBytes || len(b.source) != len(core.SystemAccountAddress) || len(b.destination) != len(core.SystemAccountAddress) ||
		!bytes.Equal(input.CallerAddr, b.source) || !bytes.Equal(input.RecipientAddr, b.destination) ||
		o.coordinator.ComputeId(b.destination) != o.coordinator.SelfId() || o.coordinator.ComputeId(b.source) == o.coordinator.SelfId() {
		return errOrderedBatch
	}
	return nil
}

func batchCarrierCount(output *vmcommon.VMOutput) (int, bool) {
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return 0, false
	}
	count := 0
	for _, account := range output.OutputAccounts {
		if account == nil {
			return 0, false
		}
		count += len(account.OutputTransfers)
		if count > 1 {
			return 0, false
		}
	}
	return count, true
}

func batchOneOutcome(output *vmcommon.VMOutput) bool {
	count, valid := batchCarrierCount(output)
	return valid && count == 1
}

// The verifier receives a detached single native carrier and its remaining
// gas observation. It cannot change the authenticated bytes that the enclosing
// native owner will publish.
type batchOutcomeView struct {
	receiver     []byte
	transfer     vmcommon.OutputTransfer
	gasRemaining uint64
	gasRefund    *big.Int
}

func observeBatchOutcome(output *vmcommon.VMOutput) (batchOutcomeView, error) {
	if !batchOneOutcome(output) {
		return batchOutcomeView{}, errOrderedBatch
	}
	var view batchOutcomeView
	found := false
	for key, a := range output.OutputAccounts {
		if len(a.OutputTransfers) == 0 {
			continue
		}
		if key != string(a.Address) {
			return batchOutcomeView{}, errOrderedBatch
		}
		l := a.OutputTransfers[0]
		l.Data, l.AsyncData, l.SenderAddress = bytes.Clone(l.Data), bytes.Clone(l.AsyncData), bytes.Clone(l.SenderAddress)
		if l.Value != nil {
			l.Value = new(big.Int).Set(l.Value)
		}
		view = batchOutcomeView{receiver: bytes.Clone(a.Address), transfer: l, gasRemaining: output.GasRemaining}
		if output.GasRefund != nil {
			view.gasRefund = new(big.Int).Set(output.GasRefund)
		}
		found = true
	}
	if !found {
		return batchOutcomeView{}, errOrderedBatch
	}
	return view, nil
}

// The native verifier is given a detached observation, never authority to
// alter the actual input the pinned built-in will consume.
func detachedBatchInput(input *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
	c := *input
	c.CallerAddr, c.RecipientAddr = bytes.Clone(input.CallerAddr), bytes.Clone(input.RecipientAddr)
	c.Arguments = cloneFields(input.Arguments)
	if input.CallValue != nil {
		c.CallValue = new(big.Int).Set(input.CallValue)
	}
	c.OriginalTxHash, c.CurrentTxHash, c.PrevTxHash = bytes.Clone(input.OriginalTxHash), bytes.Clone(input.CurrentTxHash), bytes.Clone(input.PrevTxHash)
	c.TxGuardian, c.OriginalCallerAddr, c.RelayerAddr = bytes.Clone(input.TxGuardian), bytes.Clone(input.OriginalCallerAddr), bytes.Clone(input.RelayerAddr)
	if a := input.AsyncArguments; a != nil {
		async := *a
		async.CallID, async.CallerCallID, async.CallbackAsyncInitiatorCallID = bytes.Clone(a.CallID), bytes.Clone(a.CallerCallID), bytes.Clone(a.CallbackAsyncInitiatorCallID)
		c.AsyncArguments = &async
	}
	if input.ESDTTransfers != nil {
		c.ESDTTransfers = make([]*vmcommon.ESDTTransfer, len(input.ESDTTransfers))
		for i, leg := range input.ESDTTransfers {
			if leg == nil {
				continue
			}
			l := *leg
			l.ESDTTokenName = bytes.Clone(leg.ESDTTokenName)
			if leg.ESDTValue != nil {
				l.ESDTValue = new(big.Int).Set(leg.ESDTValue)
			}
			c.ESDTTransfers[i] = &l
		}
	}
	return &c
}

// A complete incoming batch either credits every native leg and emits one
// receipt, or restores EVERY native write before emitting one full refund.
// A pre-authentication/unknown failure does not generate a value return.
// Source completion uses SP2-46's retained valueEffectCompletion on the
// authenticated single outcome; it is not another refund producer.
func (o *routeNativeOperation) receiveOrderedBatch(operation *rollbackOperation, boundary *RollbackContainment, codec *registrationRecords, host orderedBatchDestinationHost,
	input *vmcommon.ContractCallInput, evidence []byte, resolve routeNativeResolver, maxLegs, maxAmountBytes int) (*vmcommon.VMOutput, error) {
	g, err := newOrderedBatchGate(o, codec, boundary, host, maxLegs, maxAmountBytes)
	if err != nil {
		return nil, err
	}
	if input == nil || input.Function != core.BuiltInFunctionMultiESDTNFTTransfer || input.ReturnCallAfterError || len(evidence) == 0 {
		return nil, errOrderedBatch
	}
	var output *vmcommon.VMOutput
	err = operation.withWrite(boundary, codec.state.accounts, func() error {
		var delivery orderedBatchDelivery
		var e error
		e = verifyReadOnlyNativeState(boundary.stores, func() error {
			delivery, e = host.VerifyIncomingBatch(detachedBatchInput(input), bytes.Clone(evidence))
			return e
		}, errOrderedBatch)
		if e != nil {
			return e
		}
		delivery = delivery.detached()
		if e = validateBatchDelivery(o, codec, delivery, input); e != nil {
			return e
		}
		read := func() (string, error) {
			var status string
			e := verifyReadOnlyNativeState(boundary.stores, func() error {
				var readErr error
				status, readErr = host.ReadBatchOutcome(delivery.detached())
				return readErr
			}, errOrderedBatch)
			return status, e
		}
		status, e := read()
		if e != nil {
			return e
		}
		if status == batchSettled || status == batchRefunded {
			return nil
		}
		if status != "" {
			return errOrderedBatch
		}
		provided := input.GasProvided
		if _, e = valueDestinationGas(delivery.price, provided, 0); e != nil {
			return e
		}
		savepoint, e := snapshotBatchAttempt(boundary.stores)
		if e != nil {
			return e
		}
		g.expected = &delivery.expected
		working := detachedBatchInput(input)
		working.GasProvided = delivery.price.Destination
		output, _, e = o.execute(working, g, resolve)
		outcome := batchSettled
		var used uint64
		if e != nil {
			if !g.verified {
				return e
			}
			if restoreErr := savepoint.restore(boundary.stores); restoreErr != nil {
				return errors.Join(e, restoreErr)
			}
			original := e
			e = verifyReadOnlyNativeState(boundary.stores, func() error {
				var dispositionErr error
				used, dispositionErr = host.FailureGas(delivery.detached(), original)
				return dispositionErr
			}, errOrderedBatch)
			if e != nil {
				return e
			}
			outcome = batchRefunded
			output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
		} else {
			if output == nil || output.GasRemaining > delivery.price.Destination {
				return errOrderedBatch
			}
			used = delivery.price.Destination - output.GasRemaining
		}
		remaining, e := valueDestinationGas(delivery.price, provided, used)
		if e != nil {
			return e
		}
		if e = host.PublishBatchOutcome(delivery.detached(), g.batch.detached(), outcome, remaining, output); e != nil {
			return e
		}
		view, e := observeBatchOutcome(output)
		if e != nil {
			return e
		}
		if e = verifyReadOnlyNativeState(boundary.stores, func() error {
			return host.VerifyBatchOutcomeOutput(delivery.detached(), g.batch.detached(), outcome, view)
		}, errOrderedBatch); e != nil {
			return e
		}
		status, e = read()
		if e != nil {
			return e
		}
		if status != outcome {
			return errOrderedBatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

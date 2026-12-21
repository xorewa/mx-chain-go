package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// claudeCovRecipientSpecimen is a TEST ONLY detached synthetic specimen of
// the recipient's decoded source-effect inputs. Every protected record is
// produced by the existing production encoder of its own owner (F6 source
// record, OpenEffects member key, CarrierFunding record, SourceReceipt), so
// the receiver's checks compare real encodings. Nothing is stored, no proof
// or membership is acquired and no authority, admission or value effect is
// asserted. The recipientNativeOriginal is a detached placeholder: its only
// production constructor is the importer's native read.
type claudeCovRecipientSpecimen struct {
	store        state.AccountsAdapter
	codec        *registrationRecords
	effects      *OpenEffects
	funding      *CarrierFunding
	domain       []byte
	limits       directFTRecordLimits
	tx           *transaction.Transaction
	originalHash []byte
	executed     *block.HeaderV3
	m            *recipientNativeOriginal
	sender       []byte
	destination  []byte
	token        []byte
	amount       []byte
	digest       []byte
	price        CarrierPrice
	raw          []byte
	identity     valueEffectIdentity
	record       *directFTSourceRecord
	source       nativeValidation.NativeValidationSource
	sourceKey    []byte
	receiptRaw   []byte
	memberKey    []byte
	fundingKey   []byte
	fundingRaw   []byte
}

// claudeCovSpecimenConfig selects the native owners the specimen's records
// are encoded for; the defaults are a detached in-memory store.
type claudeCovSpecimenConfig struct {
	store               state.AccountsAdapter
	marshaller          marshal.Marshalizer
	hasher              hashing.Hasher
	sender, destination []byte
	producer, consumer  uint32
	owner               *FinalityImport
	// price, when set, replaces the default sp279Old carrier price of the
	// source record and its funding record.
	price *CarrierPrice
}

func newClaudeCovRecipientSpecimen(t *testing.T) *claudeCovRecipientSpecimen {
	t.Helper()
	return newClaudeCovRecipientSpecimenWith(t, claudeCovSpecimenConfig{
		store: integrationtests.CreateInMemoryShardAccountsDB(), marshaller: &marshal.GogoProtoMarshalizer{},
		hasher: blake2b.NewBlake2b(), sender: bytes.Repeat([]byte{0x51}, 32), destination: bytes.Repeat([]byte{0x62}, 32),
		producer: 0, consumer: 1, owner: &FinalityImport{}})
}

func newClaudeCovRecipientSpecimenWith(t *testing.T, cfg claudeCovSpecimenConfig) *claudeCovRecipientSpecimen {
	t.Helper()
	s := &claudeCovRecipientSpecimen{}
	s.store = cfg.store
	hasher := cfg.hasher
	marshaller := cfg.marshaller
	var err error
	s.codec, err = newRegistrationRecords(s.store, marshaller, hasher, 4096)
	require.NoError(t, err)
	s.effects, err = NewOpenEffects(ArgsOpenEffects{Accounts: s.store, Marshaller: marshaller, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	pricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: sp279Old})})
	require.NoError(t, err)
	s.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: s.store, Marshaller: marshaller, Hasher: hasher,
		Block:  &sp223Block{hash: hasher.Compute("synthetic-specimen/block"), header: []byte("synthetic-specimen"), epoch: 1},
		Prices: pricing, Limits: RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10},
		RecordBytes: 4096})
	require.NoError(t, err)
	s.domain = hasher.Compute("synthetic-specimen/domain")
	s.limits = directFTRecordLimits{recordBytes: 4096, amountBytes: 16}
	s.sender = bytes.Clone(cfg.sender)
	s.destination = bytes.Clone(cfg.destination)
	s.token = []byte("TOKEN-abcdef")
	s.amount = []byte{0x04}
	s.digest = hasher.Compute("synthetic-specimen/native payload digest")
	s.price = sp279Old
	if cfg.price != nil {
		s.price = *cfg.price
	}
	s.tx = &transaction.Transaction{Nonce: 7, Value: big.NewInt(0), SndAddr: s.sender, RcvAddr: s.destination,
		GasPrice: 1000000000, GasLimit: 500000, Data: []byte("ESDTTransfer@544f4b454e2d616263646566@04"),
		ChainID: []byte("T"), Version: core.InitialVersionOfTransaction}
	s.originalHash, err = core.CalculateHash(marshaller, hasher, s.tx)
	require.NoError(t, err)
	s.executed = &block.HeaderV3{ShardID: cfg.producer, Epoch: 1, Nonce: 2, Round: 3}
	s.m = &recipientNativeOriginal{owner: cfg.owner, original: s.tx,
		projection: &canonicalResultProjection{executedHeader: s.executed}, originalHash: s.originalHash,
		origin: hasher.Compute("synthetic-specimen/origin"), producer: cfg.producer, consumer: cfg.consumer}
	r := &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, token: s.token},
		roles: nativeValidation.NativeOriginalSourceFacts{OriginalHash: s.originalHash, SourceShard: cfg.producer,
			Sender: s.sender, FeePayer: s.sender},
		origin: receiptCoordinatesOf(s.executed), destination: s.destination, cebEpoch: 1,
		quantity: new(big.Int).SetBytes(s.amount), nativePayloadDigest: s.digest,
		priceIdentity: s.funding.priceIdentity(directFTKind, s.price), receiptIdentity: s.originalHash,
		destinationGas: s.price.Destination, successGas: s.price.Success, refundGas: s.price.Refund,
		completionGas: s.price.Completion}
	s.raw, s.identity, err = encodeDirectFTSourceRecord(s.codec, s.domain, r, s.limits)
	require.NoError(t, err)
	s.record, err = decodeDirectFTSourceRecord(s.codec, s.domain, s.raw, s.limits)
	require.NoError(t, err)
	s.sourceKey, err = directFTSourceRecordKey(s.codec, s.originalHash)
	require.NoError(t, err)
	s.receiptRaw, err = encodeSourceReceipt(s.codec, SourceReceipt{OriginalHash: s.originalHash, Payer: s.sender,
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Outcome: SourceReceiptPending,
		Source: receiptCoordinatesOf(s.executed), Updated: receiptCoordinatesOf(s.executed)})
	require.NoError(t, err)
	s.memberKey, _, err = s.effects.member(s.identity.token, s.identity.effect, s.identity.commitment)
	require.NoError(t, err)
	binding, err := s.funding.binding(directFTKind, s.identity.effect)
	require.NoError(t, err)
	require.Equal(t, s.record.fundingBinding, binding)
	s.fundingKey = append([]byte(carrierFundingPrefix), binding...)
	s.fundingRaw, err = s.funding.encode(binding, &CarrierFundingState{Identity: s.record.priceIdentity, Price: s.price,
		Legs: 1, Phase: CarrierOpen, Outcomes: make([]byte, 32)})
	require.NoError(t, err)
	s.source = nativeValidation.NativeValidationSource{Hasher: hasher, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)}
	return s
}

// undecoded is the binding as the importer's held-trie read returns it:
// the protected item plus the carrier owner's physical context.
func (s *claudeCovRecipientSpecimen) undecoded() *recipientSourceEffectBinding {
	item := func(key, record []byte) *recipientSourceItem {
		return &recipientSourceItem{membership: s.m, account: bytes.Clone(core.SystemAccountAddress),
			key: bytes.Clone(key), record: bytes.Clone(record)}
	}
	return &recipientSourceEffectBinding{item: item(s.sourceKey, s.raw), member: item(s.memberKey, s.identity.commitment),
		funding: item(s.fundingKey, s.fundingRaw), receipt: item(sourceReceiptKeyOrNil(s.codec, s.originalHash), s.receiptRaw),
		physicalLimits: s.limits, nativePayloadDigest: bytes.Clone(s.digest)}
}

func sourceReceiptKeyOrNil(codec *registrationRecords, original []byte) []byte {
	key, err := sourceReceiptKey(codec, original)
	if err != nil {
		return nil
	}
	return key
}

func (s *claudeCovRecipientSpecimen) decoded(t *testing.T) *recipientSourceEffectBinding {
	t.Helper()
	b, err := s.m.decodeSourceEffect(s.undecoded(), s.codec, s.domain, s.token, s.destination, s.amount)
	require.NoError(t, err)
	return b
}

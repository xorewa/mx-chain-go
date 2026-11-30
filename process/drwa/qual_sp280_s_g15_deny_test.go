package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// sp280SFaultyStorage answers each storer request as the test sets it.
type sp280SFaultyStorage struct {
	dataRetriever.StorageService
	storer func(unit dataRetriever.UnitType) (storage.Storer, error)
}

func (s *sp280SFaultyStorage) IsInterfaceNil() bool { return s == nil }
func (s *sp280SFaultyStorage) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	return s.storer(unit)
}

// SP2-80, the G15 carry of the tracker row (owner addendum of 2 November
// 2026): "no DRWA check may treat a storage not-found, a missing execution
// result for a committed block, an unreadable record or a read error as
// proof that something did not happen; it must deny." The row's readers
// touch native storage at four places, all in the payload reader: the two
// storer lookups and the two reads. For each of them — the lookup failing,
// the lookup giving no storer, the read failing, the read giving nothing,
// the read giving other bytes than the key names — the reader returns no
// payload and an error: never a pair of payloads, never a nil error. The
// storer's own error is passed on unchanged where there is one.
func TestQualSP280SG15EveryStorageFaultOfThePayloadReaderDenies(t *testing.T) {
	f, _, _, miniRaw, resultRaw, _ := qualNativeMetaSCRFixture(t, nil)
	miniHash, resultHash := f.hash(miniRaw), f.hash(resultRaw)
	limit := len(miniHash) + len(resultHash) + len(miniRaw) + len(resultRaw)
	fault := errors.New("the native store failed")
	good := func(raw []byte) storage.Storer {
		return &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return raw, nil }}
	}
	read := func(raw []byte, err error) storage.Storer {
		return &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return raw, err }}
	}
	type answer struct {
		storer storage.Storer
		err    error
	}
	// The control: both units answer with the bytes their keys name.
	control := map[dataRetriever.UnitType]answer{dataRetriever.MiniBlockUnit: {good(miniRaw), nil}, dataRetriever.UnsignedTransactionUnit: {good(resultRaw), nil}}
	attempt := func(answers map[dataRetriever.UnitType]answer) ([]byte, []byte, error) {
		source := &sp280SFaultyStorage{storer: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			a, known := answers[unit]
			if !known {
				return nil, errors.New("unexpected native storage unit")
			}
			return a.storer, a.err
		}}
		return qualReadSCRPayloads(f.reader.accounts, source, 9, miniHash, resultHash, limit)
	}
	a, z, err := attempt(control)
	require.NoError(t, err)
	require.Equal(t, miniRaw, a)
	require.Equal(t, resultRaw, z)

	other := append([]byte{}, miniRaw...)
	other[0] ^= 1
	faults := map[string]answer{
		"the storer lookup fails":       {nil, fault},
		"the lookup gives no storer":    {nil, nil},
		"the read fails":                {read(nil, fault), nil},
		"the read fails with bytes":     {read(miniRaw, fault), nil},
		"the read gives nothing":        {read(nil, nil), nil},
		"the read gives an empty value": {read([]byte{}, nil), nil},
		"the read gives other bytes":    {read(other, nil), nil},
	}
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MiniBlockUnit, dataRetriever.UnsignedTransactionUnit} {
		for label, faulty := range faults {
			answers := map[dataRetriever.UnitType]answer{}
			for k, v := range control {
				answers[k] = v
			}
			answers[unit] = faulty
			a, z, err = attempt(answers)
			require.Error(t, err, "%v: %s", unit, label)
			require.Nil(t, a, "%v: %s", unit, label)
			require.Nil(t, z, "%v: %s", unit, label)
			if faulty.err != nil || label == "the read fails" || label == "the read fails with bytes" {
				require.ErrorIs(t, err, fault, "%v: %s: the store's own error is passed on", unit, label)
			}
		}
	}
}

package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const (
	directFTPaidIndexPrefix = core.ProtectedKeyPrefix + "DRWA@paidOriginalIndex@"
	directFTPaidIndexTag    = "DRWA/PAID_ORIGINAL_INDEX/candidate1"
)

// This retained source-shard index is append-only in the same original
// journal as each paid source record. Its subject is the complete token under
// the current CEB, across all original holders. A canonical remote read
// of this record, rather than a local read, is required for a D4 proof.
func directFTPaidIndexKey(codec *registrationRecords, token, cebHash []byte, epoch uint64) ([]byte, error) {
	if codec == nil || !vmcommon.ValidateToken(token) || len(cebHash) != codec.hasher.Size() || epoch == 0 {
		return nil, errDirectHolderRoute
	}
	preimage, err := codec.frameBatch(true, []byte(directFTPaidIndexTag), token, cebHash,
		binary.BigEndian.AppendUint64(nil, epoch))
	if err != nil {
		return nil, err
	}
	return append([]byte(directFTPaidIndexPrefix), codec.hasher.Compute(string(preimage))...), nil
}

func encodeDirectFTPaidIndex(codec *registrationRecords, token, cebHash []byte, epoch uint64,
	originals [][]byte, maxBytes int) ([]byte, error) {
	if codec == nil || epoch == 0 || maxBytes <= 0 || len(originals) == 0 || len(originals) > maxBytes/codec.hasher.Size() {
		return nil, errDirectHolderRoute
	}
	seen := make(map[string]struct{}, len(originals))
	for _, hash := range originals {
		if len(hash) != codec.hasher.Size() {
			return nil, errDirectHolderRoute
		}
		if _, ok := seen[string(hash)]; ok {
			return nil, errDirectHolderRoute
		}
		seen[string(hash)] = struct{}{}
	}
	list, err := codec.frameBatch(true, originals...)
	if err != nil {
		return nil, err
	}
	raw, err := codec.frameBatch(true, []byte(directFTPaidIndexTag), []byte{1}, token,
		cebHash, binary.BigEndian.AppendUint64(nil, epoch), binary.BigEndian.AppendUint32(nil, uint32(len(originals))), list)
	if err != nil || len(raw) > maxBytes {
		return nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return raw, nil
}

func decodeDirectFTPaidIndex(codec *registrationRecords, raw, token, cebHash []byte,
	epoch uint64, maxBytes int) ([][]byte, error) {
	if codec == nil || len(raw) == 0 || len(raw) > maxBytes {
		return nil, errDirectHolderRoute
	}
	f, err := codec.unframeBatch(true, raw, 7)
	if err != nil || string(f[0]) != directFTPaidIndexTag || !bytes.Equal(f[1], []byte{1}) ||
		!bytes.Equal(f[2], token) || !bytes.Equal(f[3], cebHash) ||
		len(f[4]) != 8 || binary.BigEndian.Uint64(f[4]) != epoch || len(f[5]) != 4 {
		return nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	count := binary.BigEndian.Uint32(f[5])
	if count == 0 || uint64(count) > uint64(maxBytes/codec.hasher.Size()) {
		return nil, errDirectHolderRoute
	}
	items, err := codec.unframeBatch(true, f[6], int(count))
	if err != nil {
		return nil, err
	}
	canonical, err := encodeDirectFTPaidIndex(codec, token, cebHash, epoch, items, maxBytes)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return items, nil
}

func nextDirectFTPaidIndex(codec *registrationRecords, account state.UserAccountHandler,
	token, cebHash, original []byte, epoch uint64, maxBytes int) ([]byte, []byte, error) {
	if codec == nil || codec.hasher == nil || account == nil || len(original) != codec.hasher.Size() {
		return nil, nil, errDirectHolderRoute
	}
	key, err := directFTPaidIndexKey(codec, token, cebHash, epoch)
	if err != nil {
		return nil, nil, err
	}
	old, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, nil, err
	}
	var originals [][]byte
	if len(old) != 0 {
		originals, err = decodeDirectFTPaidIndex(codec, old, token, cebHash, epoch, maxBytes)
		if err != nil {
			return nil, nil, err
		}
	}
	originals = append(originals, bytes.Clone(original))
	next, err := encodeDirectFTPaidIndex(codec, token, cebHash, epoch, originals, maxBytes)
	return key, next, err
}

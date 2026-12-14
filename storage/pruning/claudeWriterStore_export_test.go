package pruning

import (
	"reflect"

	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

// DRWALevelDBCommittedReader exposes the exact-key committed reader that the
// writer adapter installs for a native LevelDB persister.
func DRWALevelDBCommittedReader(persister any) func([][]byte, func([]byte, []byte, bool) bool) error {
	if read := drwaLevelDBCommittedReader(persister); read != nil {
		return read
	}
	return nil
}

// CloseDRWALevelDBUnderPersister closes the LevelDB below a native persister
// while the persister still holds its handle, so reads return LevelDB errors.
func CloseDRWALevelDBUnderPersister(persister any) error {
	value := reflect.ValueOf(persister).Elem().FieldByName("baseLevelDb").Elem().FieldByName("db")
	return (*(**goleveldb.DB)(value.Addr().UnsafePointer())).Close()
}

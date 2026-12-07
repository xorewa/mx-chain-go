package factory

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
)

// OriginalStorageOrigin is construction metadata only. It has no state
// access, raw path, record count or completeness claim about a D16 class.
type OriginalStorageOrigin struct {
	Unit      dataRetriever.UnitType
	Placement string
}

const (
	OriginalPlacementWithin  = "configured_original_database"
	OriginalPlacementNone    = "explicitly_not_applicable"
	OriginalPlacementUnknown = "unknown"
)

// OriginalStorageOrigins is retained only by the qualification-enabled native
// data factory. It records the actual storer object returned by an owning
// constructor, not a second list of expected storage units.
type OriginalStorageOrigins struct {
	root       string
	placements map[storage.Storer]string
}

func newOriginalStorageOrigins(path storage.PathManagerHandler, capture bool) *OriginalStorageOrigins {
	if !capture || check.IfNil(path) {
		return nil
	}
	return &OriginalStorageOrigins{root: path.DatabasePath(), placements: make(map[storage.Storer]string)}
}

// originalPersisterOrigins captures the actual successfully constructed
// persister paths at their existing owner, including any effective redirection.
// It freezes after the enclosing storage-unit constructor finishes.
type originalPersisterOrigins struct {
	root                                  string
	mu                                    sync.Mutex
	frozen, observed, persistent, outside bool
}

func (o *OriginalStorageOrigins) begin(factory *persisterFactory) {
	if o != nil && factory != nil {
		factory.originalOrigins = &originalPersisterOrigins{root: o.root}
	}
}

func (o *originalPersisterOrigins) observe(path string, memory bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.frozen {
		return
	}
	o.observed = true
	if memory {
		return
	}
	o.persistent = true
	if !insideOriginalDatabase(o.root, path) {
		o.outside = true
	}
}

func insideOriginalDatabase(root, path string) bool {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (o *originalPersisterOrigins) finish() string {
	if o == nil {
		return OriginalPlacementUnknown
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.frozen = true
	if !o.observed || o.outside {
		return OriginalPlacementUnknown
	}
	if !o.persistent {
		return OriginalPlacementNone
	}
	return OriginalPlacementWithin
}

func (o *OriginalStorageOrigins) remember(storer storage.Storer, factory *persisterFactory) {
	if o == nil || factory == nil {
		return
	}
	o.rememberPlacement(storer, factory.originalOrigins.finish())
}

func (o *OriginalStorageOrigins) rememberPlacement(storer storage.Storer, placement string) {
	if o == nil || check.IfNil(storer) || !reflect.TypeOf(storer).Comparable() {
		return
	}
	o.placements[storer] = placement
}

// Explicit non-persistence is only the actual selected native memory
// persister. The disabled trie index is recorded at its own constructor.
func originalMemoryPersister(dbType string, numShards int32) bool {
	return storageunit.DBType(dbType) == storageunit.MemoryDB && numShards < minNumShards
}

// Snapshot reads only the live constructed unit roster, never any Storer
// record method. Additional units not created by this owner stay unknown.
// A mismatched or unavailable original-root selection cannot qualify a row.
func (o *OriginalStorageOrigins) Snapshot(service dataRetriever.StorageService, originalRoot string) ([]OriginalStorageOrigin, bool) {
	if check.IfNil(service) {
		return nil, false
	}
	units := service.GetAllStorers()
	if len(units) == 0 {
		return nil, false
	}
	bound := o != nil && o.root == originalRoot && originalRoot != ""
	out := make([]OriginalStorageOrigin, 0, len(units))
	for unit, storer := range units {
		placement := OriginalPlacementUnknown
		if bound && !check.IfNil(storer) && reflect.TypeOf(storer).Comparable() {
			if observed, ok := o.placements[storer]; ok {
				placement = observed
			}
		}
		out = append(out, OriginalStorageOrigin{Unit: unit, Placement: placement})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Unit < out[j].Unit })
	return out, true
}

// OriginalStorageOwnership returns the existing factory's observational
// construction metadata; no reader or storage operation is exposed.
func (psf *StorageServiceFactory) OriginalStorageOwnership() *OriginalStorageOrigins {
	if psf == nil {
		return nil
	}
	return psf.originalStorageOrigins
}

package d16qualification

import (
	"encoding"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// The observation JSON domain is a finite acyclic type graph, not an
// interface or arbitrary caller value. This structural regression supports
// the independently reviewed unreachable-guard disposition while keeping
// every defensive serialization check in product code.
func TestQualD16OrdinaryObservationJSONTypeDomain(t *testing.T) {
	jsonMarshaler := reflect.TypeFor[json.Marshaler]()
	textMarshaler := reflect.TypeFor[encoding.TextMarshaler]()
	active := make(map[reflect.Type]bool)
	checked := make(map[reflect.Type]bool)
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		require.False(t, active[typ], "recursive observation type: %s", typ)
		if checked[typ] {
			return
		}
		active[typ] = true
		defer delete(active, typ)
		for _, candidate := range []reflect.Type{typ, reflect.PointerTo(typ)} {
			require.False(t, candidate.Implements(jsonMarshaler), "%s has custom JSON", candidate)
			require.False(t, candidate.Implements(textMarshaler), "%s has custom text", candidate)
		}
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				visit(typ.Field(i).Type)
			}
		case reflect.Pointer, reflect.Slice:
			visit(typ.Elem())
		case reflect.Bool, reflect.String,
			reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			// Only finite ordinary JSON scalar types are present.
		default:
			t.Fatalf("unsupported observation JSON type %s (%s)", typ, typ.Kind())
		}
		checked[typ] = true
	}
	visit(reflect.TypeFor[Observation]())
	require.Positive(t, len(checked))
	_, err := json.Marshal(Observation{})
	require.NoError(t, err)
}

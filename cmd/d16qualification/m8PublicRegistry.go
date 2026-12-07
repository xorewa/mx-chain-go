//go:build drwa_d16_qualification

package main

import (
	"encoding/json"
	"io"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The caller supplies only already-public member bytes and independently
// chosen construction bounds. This command has no state or file reader.
type m8RegistryRequest struct {
	Registry, Catalogue   []byte
	Bounds                drwa.M8PublicRegistryBounds
	Schema                drwa.M8PublicReference
	CompareTo             *drwa.M8PublicReference
	Declaration           *drwa.M8PublicMemberDeclaration                    `json:",omitempty"`
	ConstructionBounds    *drwa.M8PublicCatalogueConstructionBounds          `json:",omitempty"`
	OrdinaryMetadata      *drwa.M8OrdinaryMetadataSelection                  `json:",omitempty"`
	OrdinaryOutput        *drwa.M8OrdinaryOutputSelection                    `json:",omitempty"`
	BootstrapPublicLabels *systemSmartContracts.M8BootstrapPublicLabelsInput `json:",omitempty"`
	SP2PublicationSource  *sp2PublicationSourceRequest                       `json:",omitempty"`
}

type m8RegistryResult struct {
	Descriptor            drwa.M8PublicSchemaReadback
	Compatibility         *drwa.M8PublicCompatibilityReadback `json:",omitempty"`
	Disposition           string
	ConstructedMembers    *drwa.M8PublicMemberBytes                             `json:",omitempty"`
	PublicDeclaration     *drwa.M8PublicMemberDeclaration                       `json:",omitempty"`
	OrdinaryMetadata      *drwa.M8OrdinaryMetadataReadback                      `json:",omitempty"`
	OrdinaryOutput        *drwa.M8OrdinaryOutputReadback                        `json:",omitempty"`
	BootstrapPublicLabels *systemSmartContracts.M8BootstrapPublicLabelsMaterial `json:",omitempty"`
	SP2PublicationSource  *sp2PublicationSourceMaterial                         `json:",omitempty"`
}

func readM8Registry(request *m8RegistryRequest, out io.Writer) error {
	if request == nil {
		return errBinding
	}
	var built *drwa.M8PublicMemberBytes
	registryBytes, catalogueBytes := request.Registry, request.Catalogue
	if request.Declaration != nil {
		if len(registryBytes) != 0 || len(catalogueBytes) != 0 || request.ConstructionBounds == nil ||
			request.Bounds != request.ConstructionBounds.M8PublicRegistryBounds {
			return errBinding
		}
		encoded, err := drwa.BuildM8PublicMembers(*request.Declaration, *request.ConstructionBounds)
		if err != nil {
			return errBinding
		}
		built = &encoded
		registryBytes, catalogueBytes = encoded.Registry, encoded.Catalogue
	} else if request.ConstructionBounds != nil && request.Bounds != request.ConstructionBounds.M8PublicRegistryBounds {
		return errBinding
	}
	registry, err := drwa.ConstructM8PublicRegistry(registryBytes, catalogueBytes, request.Bounds)
	if err != nil {
		return errBinding
	}
	descriptor, ok := registry.SchemaReadback(request.Schema)
	if !ok {
		return errBinding
	}
	result := m8RegistryResult{Descriptor: descriptor, ConstructedMembers: built, Disposition: "development_structural_readback_not_release_acceptance"}
	if request.ConstructionBounds != nil {
		decl, err := drwa.ReadM8PublicCatalogueDeclarations(registryBytes, catalogueBytes, *request.ConstructionBounds)
		if err != nil {
			return errBinding
		}
		result.PublicDeclaration = &decl
	}
	if request.OrdinaryMetadata != nil {
		metadata, ok := registry.OrdinaryMetadataReadback(request.Schema, *request.OrdinaryMetadata)
		if !ok {
			return errBinding
		}
		result.OrdinaryMetadata = &metadata
	}
	if request.OrdinaryOutput != nil {
		output, ok := registry.OrdinaryOutputReadback(request.Schema, *request.OrdinaryOutput)
		if !ok {
			return errBinding
		}
		result.OrdinaryOutput = &output
	}
	if request.BootstrapPublicLabels != nil {
		labels := systemSmartContracts.MeasureM8BootstrapPublicLabels(*request.BootstrapPublicLabels)
		result.BootstrapPublicLabels = &labels
	}
	if request.SP2PublicationSource != nil {
		publication, err := readSP2PublicationSource(decision238Publication, map[string][]byte{
			"SYNTHETIC_DISCLOSURE_V1.txt": decision238DocumentV1,
			"SYNTHETIC_DISCLOSURE_V2.txt": decision238DocumentV2,
		}, request.SP2PublicationSource.EffectiveMaxTokenNameLength)
		if err != nil {
			return errBinding
		}
		result.SP2PublicationSource = &publication
	}
	if request.CompareTo != nil {
		compatibility := registry.CompatibilityReadback(request.Schema, *request.CompareTo)
		result.Compatibility = &compatibility
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return errBinding
	}
	return nil
}

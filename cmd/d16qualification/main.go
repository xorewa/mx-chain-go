//go:build drwa_d16_qualification

// Command d16qualification binds already-public owner evidence to supplied
// package bytes. It has no node runtime or filesystem input interface.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
)

type bindingRequest struct {
	M8Registry       *m8RegistryRequest `json:"m8_public_registry,omitempty"`
	Operation        string             `json:"operation,omitempty"`
	Observations     [][]byte           `json:"observations_bytes_base64,omitempty"`
	ManifestBytes    []byte             `json:"manifest_bytes_base64"`
	ObservationBytes []byte             `json:"observation_bytes_base64"`
	ExpectedManifest string             `json:"expected_manifest_sha256"`
	ExpectedNative   string             `json:"expected_native_identity"`
}

var errBinding = errors.New("D16 public qualification binding unavailable")

// decodeOne uses the existing JSON representation; the caller owns all bytes.
// A second JSON value is not part of the single-request contract.
func decodeOne(r io.Reader, value any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(value); err != nil {
		return errBinding
	}
	if dec.Decode(new(any)) != io.EOF {
		return errBinding
	}
	return nil
}

// publicObservation requires that the supplied declaration is representable
// exactly as the existing typed Observation. In particular no default count
// or missing field can be added by decoding, and large uint64s stay exact.
func publicObservation(raw []byte) (d16qualification.Observation, error) {
	var observation d16qualification.Observation
	if err := decodeOne(bytes.NewReader(raw), &observation); err != nil {
		return observation, errBinding
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		return observation, errBinding
	}
	var supplied, projected any
	if decodeOne(bytes.NewReader(raw), &supplied) != nil ||
		decodeOne(bytes.NewReader(encoded), &projected) != nil ||
		!reflect.DeepEqual(supplied, projected) {
		return observation, errBinding
	}
	return observation, nil
}

func bind(in io.Reader, out io.Writer) error {
	var request bindingRequest
	if err := decodeOne(in, &request); err != nil {
		return errBinding
	}
	if request.Operation == "m8_public_registry" {
		if len(request.Observations) != 0 || len(request.ManifestBytes) != 0 || len(request.ObservationBytes) != 0 ||
			request.ExpectedManifest != "" || request.ExpectedNative != "" {
			return errBinding
		}
		return readM8Registry(request.M8Registry, out)
	}
	if request.M8Registry != nil {
		return errBinding
	}
	if request.Operation == "fresh_ceb_disposition" || request.Operation == "fresh_restriction_disposition" || request.Operation == "fresh_inventory_disposition" {
		if len(request.ObservationBytes) != 0 {
			return errBinding
		}
		observations := make([]d16qualification.Observation, 0, len(request.Observations))
		for _, raw := range request.Observations {
			observation, err := publicObservation(raw)
			if err != nil {
				return errBinding
			}
			observations = append(observations, observation)
		}
		var result any
		var err error
		switch request.Operation {
		case "fresh_ceb_disposition":
			result, err = d16qualification.FreshCEBFromOwners(request.ManifestBytes,
				request.ExpectedManifest, request.ExpectedNative, observations)
		case "fresh_restriction_disposition":
			result, err = d16qualification.FreshRestrictionsFromOwners(request.ManifestBytes,
				request.ExpectedManifest, request.ExpectedNative, observations)
		case "fresh_inventory_disposition":
			result, err = d16qualification.FreshInventoryFromOwners(request.ManifestBytes,
				request.ExpectedManifest, request.ExpectedNative, observations)
		}
		if err != nil || json.NewEncoder(out).Encode(result) != nil {
			return errBinding
		}
		return nil
	}
	if request.Operation != "" || request.Observations != nil {
		return errBinding
	}
	observation, err := publicObservation(request.ObservationBytes)
	if err != nil {
		return errBinding
	}
	bound, err := d16qualification.BindManifest(request.ManifestBytes,
		request.ExpectedManifest, request.ExpectedNative, observation)
	if err != nil {
		return errBinding
	}
	if err = json.NewEncoder(out).Encode(bound); err != nil {
		return errBinding
	}
	return nil
}

func main() {
	if len(os.Args) != 1 || bind(os.Stdin, os.Stdout) != nil {
		// Do not include any supplied content, path, or decoder detail.
		fmt.Fprintln(os.Stderr, errBinding)
		os.Exit(1)
	}
}

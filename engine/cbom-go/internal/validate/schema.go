package validate

import (
	"bytes"
	"embed"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas/*.json
var embeddedSchemas embed.FS

const rootSchemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

var (
	compileOnce sync.Once
	compiledSch *jsonschema.Schema
	compileErr  error
)

func loadCompiledSchema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		compiler := jsonschema.NewCompiler()
		resources := map[string]string{
			"http://cyclonedx.org/schema/bom-1.6.schema.json":  "schemas/bom-1.6.schema.json",
			"http://cyclonedx.org/schema/spdx.schema.json":     "schemas/spdx.schema.json",
			"http://cyclonedx.org/schema/jsf-0.82.schema.json": "schemas/jsf-0.82.schema.json",
		}
		for uri, path := range resources {
			raw, err := embeddedSchemas.ReadFile(path)
			if err != nil {
				compileErr = fmt.Errorf("read embedded schema %s: %w", path, err)
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				compileErr = fmt.Errorf("parse embedded schema %s: %w", path, err)
				return
			}
			if err := compiler.AddResource(uri, doc); err != nil {
				compileErr = fmt.Errorf("register schema resource %s: %w", uri, err)
				return
			}
		}

		compiledSch, compileErr = compiler.Compile(rootSchemaURL)
	})

	return compiledSch, compileErr
}

// ValidateCBOM validates a serialized CycloneDX 1.6 CBOM JSON document
// against the embedded official CycloneDX 1.6 JSON Schema.
func ValidateCBOM(jsonBytes []byte) error {
	sch, err := loadCompiledSchema()
	if err != nil {
		return fmt.Errorf("load CycloneDX 1.6 schema: %w", err)
	}

	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(jsonBytes))
	if err != nil {
		return fmt.Errorf("parse CBOM JSON: %w", err)
	}

	if err := sch.Validate(instance); err != nil {
		return fmt.Errorf("CycloneDX 1.6 schema validation failed: %w", err)
	}
	return nil
}

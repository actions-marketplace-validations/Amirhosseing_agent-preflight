package agentpreflight

import (
	"embed"
	"encoding/json"
	"sort"
)

//go:embed schemas/*.schema.json
var schemaFiles embed.FS

var schemaNames = []string{"graph", "inventory", "trust", "egress", "policy"}

// SchemaNames lists the published JSON Schema documents.
func SchemaNames() []string {
	out := make([]string, len(schemaNames))
	copy(out, schemaNames)
	sort.Strings(out)
	return out
}

// Schema returns the JSON Schema document for one output type.
func Schema(name string) ([]byte, bool) {
	for _, known := range schemaNames {
		if known == name {
			raw, err := schemaFiles.ReadFile("schemas/" + name + ".schema.json")
			if err != nil {
				return nil, false
			}
			return raw, true
		}
	}
	return nil, false
}

// ValidateAgainstSchema performs lightweight structural validation of a JSON
// document against a published schema: top-level type, required keys and
// declared property types. It is intentionally dependency-free and covers the
// stable contracts published under schemas/.
func ValidateAgainstSchema(name string, document []byte) error {
	rawSchema, ok := Schema(name)
	if !ok {
		return &SchemaError{Name: name, Message: "unknown schema"}
	}
	var schema map[string]any
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		return &SchemaError{Name: name, Message: "invalid embedded schema: " + err.Error()}
	}
	var value any
	if err := json.Unmarshal(document, &value); err != nil {
		return &SchemaError{Name: name, Message: "invalid JSON: " + err.Error()}
	}
	if err := validateValue(schema, value, "$"); err != nil {
		return &SchemaError{Name: name, Message: err.Error()}
	}
	return nil
}

// SchemaError reports a validation failure.
type SchemaError struct {
	Name    string
	Message string
}

func (e *SchemaError) Error() string { return "schema " + e.Name + ": " + e.Message }

func validateValue(schema map[string]any, value any, path string) error {
	if enum, ok := schema["enum"].([]any); ok {
		match := false
		for _, candidate := range enum {
			if candidate == value {
				match = true
				break
			}
		}
		if !match {
			return validationError(path, "value not in enum")
		}
	}
	if typ, ok := schema["type"].(string); ok {
		switch typ {
		case "object":
			obj, ok := value.(map[string]any)
			if !ok {
				return validationError(path, "expected object")
			}
			if req, ok := schema["required"].([]any); ok {
				for _, key := range req {
					name, _ := key.(string)
					if _, present := obj[name]; !present {
						return validationError(path, "missing required property "+name)
					}
				}
			}
			props, _ := schema["properties"].(map[string]any)
			for key, propSchema := range props {
				child, present := obj[key]
				if !present {
					continue
				}
				if childSchema, ok := propSchema.(map[string]any); ok {
					if err := validateValue(childSchema, child, path+"."+key); err != nil {
						return err
					}
				}
			}
		case "array":
			items, ok := value.([]any)
			if !ok {
				return validationError(path, "expected array")
			}
			if itemSchema, ok := schema["items"].(map[string]any); ok {
				for i, item := range items {
					if err := validateValue(itemSchema, item, path+"["+itoa(i)+"]"); err != nil {
						return err
					}
				}
			}
		case "string":
			if _, ok := value.(string); !ok {
				return validationError(path, "expected string")
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				return validationError(path, "expected boolean")
			}
		case "integer":
			if _, ok := value.(float64); !ok {
				return validationError(path, "expected integer")
			}
		}
	}
	return nil
}

func validationError(path, message string) error {
	return &SchemaError{Name: path, Message: message}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits [20]byte
	pos := len(digits)
	for i > 0 {
		pos--
		digits[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(digits[pos:])
}

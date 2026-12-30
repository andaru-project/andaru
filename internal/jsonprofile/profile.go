// Package jsonprofile validates the application's strict JSON token profile.
package jsonprofile

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"reflect"
	"slices"
)

// maxDepth is how deep the values of a document may nest.
const maxDepth = 32

// Valid reports whether raw is one complete JSON value within the application's token limits.
func Valid(raw []byte, allowNull bool) bool { return valid(raw, allowNull, maxDepth) }

// ValidAround is Valid, nulls allowed, for a value that holds documents, each of them levels deep in it.
func ValidAround(raw []byte, levels int) bool { return valid(raw, true, maxDepth+levels) }

func valid(raw []byte, allowNull bool, depth int) bool {
	decoder := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	complete := false
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			return complete
		}
		if err != nil || complete || decoder.StackDepth() > depth || token.Kind() == 'n' && !allowNull {
			return false
		}
		if token.Kind() == '0' {
			text := token.String()
			if len(text) > 0 && text[0] == '-' {
				text = text[1:]
			}
			if len(text) == 0 || len(text) > 19 || len(text) > 1 && text[0] == '0' {
				return false
			}
			for _, c := range text {
				if c < '0' || c > '9' {
					return false
				}
			}
		}
		if decoder.StackDepth() == 0 {
			complete = true
		}
	}
}

// Unfit is the first key, in order, whose value Valid refuses without nulls, such as an empty value or a fraction.
func Unfit(values map[string]any) (key string, unfit bool) {
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if raw, err := json.Marshal(values[key]); err != nil || !Valid(raw, false) {
			return key, true
		}
	}
	return "", false
}

// PlainTypes is err, a decoder's, with a value refused for a named string type reported as refused for a string: the
// text reaches who wrote the document, and to them the name of a Go type says nothing.
func PlainTypes(err error) error {
	if mismatch, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && mismatch.Type.Kind() == reflect.String {
		mismatch.Type = reflect.TypeFor[string]()
	}
	return err
}

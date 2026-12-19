package dependency

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"unicode/utf8"
)

var errJSON = errors.New("dependency engine: a JSON lockfile is not of the shape asked for")

var rawMessageType = reflect.TypeFor[json.RawMessage]()

// decodeJSON decodes the JSON lockfile data into v, a pointer, as the package
// managers that read them do: npm with JavaScript's JSON.parse, Composer with
// PHP's json_decode. A key names a field only when it is the name in the
// field's json tag exactly, where encoding/json would also take the key in
// another case (so "Version" after "version" would win); a key that comes
// twice keeps its last value, as in both. Bytes that are not UTF-8 are
// refused, as json_decode refuses them, where encoding/json would put U+FFFD
// in their place.
//
// A struct takes only the fields that have a json tag. A map takes every key.
// A json.RawMessage keeps its value as it is written, to be decoded with
// decodeJSON again.
func decodeJSON(data []byte, v any) error {
	rv := reflect.ValueOf(v)
	if !utf8.Valid(data) || rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errJSON
	}
	return decodeExact(data, rv.Elem())
}

func decodeExact(data []byte, v reflect.Value) error {
	if v.Type() == rawMessageType {
		return json.Unmarshal(data, v.Addr().Interface())
	}
	switch v.Kind() {
	case reflect.Pointer:
		if string(data) == "null" {
			v.SetZero()
			return nil
		}
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return decodeExact(data, v.Elem())
	case reflect.Struct:
		var obj map[string]json.RawMessage // null leaves the struct as it is
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			raw, ok := obj[name]
			if !f.IsExported() || name == "" || name == "-" || !ok {
				continue
			}
			if err := decodeExact(raw, v.Field(i)); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return errJSON
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		if obj == nil {
			v.SetZero()
			return nil
		}
		m := reflect.MakeMapWithSize(v.Type(), len(obj))
		for k, raw := range obj {
			e := reflect.New(v.Type().Elem()).Elem()
			if err := decodeExact(raw, e); err != nil {
				return err
			}
			m.SetMapIndex(reflect.ValueOf(k).Convert(v.Type().Key()), e)
		}
		v.Set(m)
		return nil
	case reflect.Slice:
		var list []json.RawMessage
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		if list == nil {
			v.SetZero()
			return nil
		}
		s := reflect.MakeSlice(v.Type(), len(list), len(list))
		for i, raw := range list {
			if err := decodeExact(raw, s.Index(i)); err != nil {
				return err
			}
		}
		v.Set(s)
		return nil
	}
	return json.Unmarshal(data, v.Addr().Interface())
}

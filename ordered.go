package khpayment

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// field is one request item. value is a string, int64, bool, object or []object.
type field struct {
	key   string
	value any
}

// object keeps the specification's field order for both the JSON body and
// TEXT_TO_SIGN, so the two can never disagree.
type object []field

func (o *object) add(key string, value any) { *o = append(*o, field{key, value}) }

func (o *object) addString(key, value string) {
	if value != "" {
		o.add(key, value)
	}
}

func (o object) flatten(out []string) []string {
	for _, f := range o {
		switch v := f.value.(type) {
		case string:
			out = append(out, v)
		case int64:
			out = append(out, strconv.FormatInt(v, 10))
		case bool:
			out = append(out, strconv.FormatBool(v))
		case object:
			out = v.flatten(out)
		case []object:
			for _, item := range v {
				out = item.flatten(out)
			}
		}
	}
	return out
}

func (o object) textToSign() string { return TextToSign(o.flatten(nil)...) }

// MarshalJSON writes the fields in order, without HTML escaping.
func (o object) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	buf.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := enc.Encode(f.key); err != nil {
			return nil, err
		}
		buf.Truncate(buf.Len() - 1) // drop the encoder's newline
		buf.WriteByte(':')
		if err := enc.Encode(f.value); err != nil {
			return nil, err
		}
		buf.Truncate(buf.Len() - 1)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

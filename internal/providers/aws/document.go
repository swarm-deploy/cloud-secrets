package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
)

type selection struct {
	all    bool
	fields []string
}

func parseSelection(tags []types.Tag) (selection, error) {
	var selected selection
	for _, tag := range tags {
		if aws.ToString(tag.Key) != extractTag {
			continue
		}
		if selected.all || selected.fields != nil {
			return selection{}, errors.New("duplicate cloud-secrets.extract tag")
		}
		fields := strings.Fields(aws.ToString(tag.Value))
		if len(fields) == 1 && fields[0] == "@all" {
			selected.all = true
			continue
		}
		if len(fields) == 0 {
			return selection{}, errors.New("empty cloud-secrets.extract tag")
		}
		seen := make(map[string]bool, len(fields))
		for _, field := range fields {
			if !dockerName.MatchString(field) || seen[strings.ToLower(field)] {
				return selection{}, errors.New("invalid or duplicate cloud-secrets.extract field")
			}
			seen[strings.ToLower(field)] = true
		}
		selected.fields = fields
	}
	return selected, nil
}

func (s selection) includes(field string) bool {
	return slices.Contains(s.fields, field) || (field == "" && !s.all && s.fields == nil)
}

// A document is shared only by the loaders returned by a single ListSecrets.
type document struct {
	client  Client
	source  source
	confirm func()
	once    sync.Once
	values  map[string][]byte
	err     error
}

func (d *document) loader(field string) func(context.Context) ([]byte, error) {
	return func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := d.load(ctx); err != nil {
			return nil, err
		}
		value, ok := d.values[field]
		if !ok {
			return nil, errors.New("AWS JSON document no longer contains the selected field")
		}
		return value, nil
	}
}

func (d *document) load(ctx context.Context) error {
	d.once.Do(func() {
		d.values, d.err = d.read(ctx)
		if d.err == nil && d.confirm != nil {
			d.confirm()
		}
	})
	return d.err
}

func (d *document) read(ctx context.Context) (map[string][]byte, error) {
	src := d.source
	out, err := d.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(src.arn), VersionId: aws.String(src.version), VersionStage: aws.String(current),
	})
	if err != nil {
		return nil, safeError("AWS GetSecretValue", err)
	}
	if out == nil || aws.ToString(out.ARN) != src.arn || aws.ToString(out.Name) != src.name ||
		aws.ToString(out.VersionId) != src.version || !slices.Contains(out.VersionStages, current) {
		return nil, errors.New("AWS GetSecretValue returned a different source or AWSCURRENT version")
	}
	if (out.SecretString == nil) == (out.SecretBinary == nil) {
		return nil, errors.New("AWS GetSecretValue returned ambiguous payload")
	}
	value := out.SecretBinary
	if out.SecretString != nil {
		value = []byte(*out.SecretString)
	}
	if len(value) == 0 || len(value) > maxValueLength {
		return nil, errors.New("invalid AWS payload length")
	}
	if src.selection.includes("") {
		return map[string][]byte{"": value}, nil
	}
	return extract(value, src.selection)
}

var errInvalidJSON = errors.New("expected a non-empty JSON object with unique fields for cloud-secrets.extract")

func extract(data []byte, selected selection) (map[string][]byte, error) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, errInvalidJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errInvalidJSON
	}
	seen := make(map[string]bool)
	values := make(map[string][]byte)
	for dec.More() {
		key, keyErr := dec.Token()
		field, ok := key.(string)
		if keyErr != nil || !ok || seen[field] {
			return nil, errInvalidJSON
		}
		seen[field] = true
		var raw json.RawMessage
		if err = dec.Decode(&raw); err != nil {
			return nil, errInvalidJSON
		}
		if !selected.all && !selected.includes(field) {
			continue
		}
		value, valueErr := extractValue(raw)
		if valueErr != nil {
			return nil, valueErr
		}
		values[field] = value
	}
	if len(values) == 0 || (!selected.all && len(values) != len(selected.fields)) {
		return nil, errors.New("cloud-secrets.extract selected a missing field or an empty object")
	}
	return values, nil
}

func extractValue(raw json.RawMessage) ([]byte, error) {
	if bytes.Equal(raw, []byte("null")) {
		return nil, errors.New("cloud-secrets.extract selected a null field")
	}
	if raw[0] != '"' {
		return raw, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil || text == "" {
		return nil, errors.New("cloud-secrets.extract selected an empty or invalid string")
	}
	return []byte(text), nil
}

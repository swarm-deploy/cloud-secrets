package aws

import (
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtract(t *testing.T) {
	t.Parallel()
	data := []byte(`{"text":"a\nb","number":1.230e+4,"ok":true,"nested":{"a":1},"arr":[1, 2]}`)
	result, err := extract(data, selection{all: true})
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{
		"text": []byte("a\nb"), "number": []byte("1.230e+4"), "ok": []byte("true"),
		"nested": []byte(`{"a":1}`), "arr": []byte(`[1, 2]`),
	}, result)
	for _, test := range []struct{ name, data string }{
		{"malformed", `{"a":"synthetic private data"`},
		{"array", `["a"]`},
		{"empty", `{}`},
		{"missing", `{"other":1}`},
		{"null", `{"a":null}`},
		{"empty string", `{"a":""}`},
		{"duplicate", `{"a":1,"a":2}`},
		{"trailing data", `{"a":1}{"b":2}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fields, err := extract([]byte(test.data), selection{fields: []string{"a"}})
			require.Error(t, err)
			assert.Nil(t, fields)
			assert.NotContains(t, err.Error(), "synthetic private data")
		})
	}
}

func TestInvalidExtractTag(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"", "  ", "a a", "a A", "@all a", "a/b", "a@b", "a-"} {
		_, err := parseSelection([]types.Tag{{Key: sdk.String(extractTag), Value: sdk.String(value)}})
		require.Error(t, err)
	}
}

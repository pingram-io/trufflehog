package pingram

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestPingram_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "secret key",
			input: `
				[INFO] Sending request to the pingram API
				[DEBUG] Using Key=pingram_sk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc
				[INFO] Response received: 200 OK
			`,
			want: []string{"pingram_sk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc"},
		},
		{
			name: "personal access token",
			input: `
				[INFO] Sending request to the pingram API
				[DEBUG] Using Key=pingram_pat_0123456789abcdef0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
				[INFO] Response received: 200 OK
			`,
			want: []string{"pingram_pat_0123456789abcdef0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		},
		{
			name: "finds all matches",
			input: `
				[INFO] Sending request to the pingram API
				[DEBUG] Using Key=pingram_sk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc
				[ERROR] Response received 401 UnAuthorized
				[DEBUG] Using Key=pingram_pat_0123456789abcdef0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
				[INFO] Response received: 200 OK
			`,
			want: []string{
				"pingram_sk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc",
				"pingram_pat_0123456789abcdef0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
		{
			name: "invalid pattern",
			input: `
				[INFO] Sending request to the pingram API
				[DEBUG] Using Key=pingram_sk_short.bad.token
				[DEBUG] Using Key=pingram_pk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc
				[ERROR] Response received: 401 UnAuthorized
			`,
			want: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("test %q failed: expected keywords %v to be found in the input", test.name, d.Keywords())
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			require.NoError(t, err)

			if len(results) != len(test.want) {
				t.Errorf("mismatch in result count: expected %d, got %d", len(test.want), len(results))
				return
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
			}

			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}

			if diff := cmp.Diff(expected, actual); diff != "" {
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}

type sequenceTransport struct {
	codes []int
	hosts []string
}

func (s *sequenceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.hosts = append(s.hosts, req.URL.Host)
	code := s.codes[0]
	s.codes = s.codes[1:]
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func TestPingram_VerifyChecksEachRegion(t *testing.T) {
	token := "pingram_sk_aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc"

	t.Run("valid in canada", func(t *testing.T) {
		transport := &sequenceTransport{codes: []int{http.StatusForbidden, http.StatusOK}}
		results, err := Scanner{client: &http.Client{Transport: transport}}.FromData(
			context.Background(), true, []byte(token),
		)
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.True(t, results[0].Verified)
		require.Nil(t, results[0].VerificationError())
		require.Equal(t, []string{"api.pingram.io", "api.ca.pingram.io"}, transport.hosts)
	})

	t.Run("rejected in every region", func(t *testing.T) {
		transport := &sequenceTransport{codes: []int{http.StatusForbidden, http.StatusForbidden, http.StatusForbidden}}
		results, err := Scanner{client: &http.Client{Transport: transport}}.FromData(
			context.Background(), true, []byte(token),
		)
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.False(t, results[0].Verified)
		require.Nil(t, results[0].VerificationError())
		require.Equal(t, []string{"api.pingram.io", "api.ca.pingram.io", "api.eu.pingram.io"}, transport.hosts)
	})
}

package pingram

import (
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// Accounts live in one region, so a key that is valid in Canada or Europe
// is rejected by the US API. Check each regional endpoint.
var verifyURLs = []string{
	"https://api.pingram.io/credential-check",
	"https://api.ca.pingram.io/credential-check",
	"https://api.eu.pingram.io/credential-check",
}

var (
	defaultClient = common.SaneHttpClient()
	// Secret keys are pingram_sk_ plus a JWT. Personal access tokens are
	// pingram_pat_, 32 hex characters, an underscore, and 64 hex characters.
	keyPat = regexp.MustCompile(`\b(pingram_sk_[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|pingram_pat_[a-f0-9]{32}_[a-f0-9]{64})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"pingram_sk_", "pingram_pat_"}
}

// FromData will find and optionally verify Pingram secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for token := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Pingram,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, verificationErr := verifyMatch(ctx, client, token)
			s1.Verified = isVerified
			s1.SetVerificationError(verificationErr, token)
		}

		results = append(results, s1)
	}

	return
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	var indeterminate error
	for _, verifyURL := range verifyURLs {
		verified, err := verifyAt(ctx, client, verifyURL, token)
		if err != nil {
			indeterminate = err
			continue
		}
		if verified {
			return true, nil
		}
	}
	if indeterminate != nil {
		return false, indeterminate
	}
	return false, nil
}

func verifyAt(ctx context.Context, client *http.Client, verifyURL, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		// A rejected credential is a determinate failure for this region.
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Pingram
}

func (s Scanner) Description() string {
	return "Pingram sends email, SMS, and other notifications. Secret keys and personal access tokens can send notifications and manage the account."
}

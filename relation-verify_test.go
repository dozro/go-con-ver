// Copyright 2026 Rye
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package connection_verification

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mockHTTPClient(t *testing.T, handler func(*http.Request) (*http.Response, error)) {
	t.Helper()
	original := httpclient
	httpclient = &http.Client{Transport: roundTripperFunc(handler)}
	t.Cleanup(func() {
		httpclient = original
	})
}

func htmlResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestVerifyWithRelation_MockedHTTP(t *testing.T) {
	tests := []struct {
		name          string
		verification  string
		body          string
		wantVerified  bool
		wantErrSubstr string
	}{
		{
			name:         "matrix.to backlink with raw target",
			verification: "@alice:example.org",
			body: `<html><head></head><body>
				<a rel="me" href="https://matrix.to/#/@alice:example.org">Alice</a>
			</body></html>`,
			wantVerified: true,
		},
		{
			name:         "matrix.to backlink with encoded target",
			verification: "@alice:example.org",
			body: `<html><body>
				<a rel="ME" href="https://matrix.to/#/%40alice%3Aexample.org">Alice</a>
			</body></html>`,
			wantVerified: true,
		},
		{
			name:         "matrix uri backlink in link element",
			verification: "@alice:example.org",
			body: `<html><head>
				<link rel="Me" href="matrix:u/alice:example.org">
			</head><body></body></html>`,
			wantVerified: true,
		},
		{
			name:         "simple link without rel me does not verify",
			verification: "@alice:example.org",
			body: `<html><body>
				<a href="https://matrix.to/#/@alice:example.org">Alice</a>
			</body></html>`,
			wantVerified: false,
		},
		{
			name:         "iframe backlinks are ignored",
			verification: "@alice:example.org",
			body: `<html><body>
				<iframe src="about:blank">
					<a rel="me" href="https://matrix.to/#/@alice:example.org">Alice</a>
				</iframe>
			</body></html>`,
			wantVerified: false,
		},
		{
			name:         "javascript generated backlinks are not executed",
			verification: "@alice:example.org",
			body: `<html><body>
				<script>
					document.write('<a rel="me" href="https://matrix.to/#/@alice:example.org">Alice</a>');
				</script>
			</body></html>`,
			wantVerified: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockHTTPClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					return nil, fmt.Errorf("expected GET request, got %s", req.Method)
				}
				return htmlResponse(http.StatusOK, tc.body), nil
			})

			c := &Connection{
				Uri:                "https://example.org/profile",
				VerificationTarget: tc.verification,
			}

			verified, err := c.VerifyWithRelation(context.Background(), nil)
			if tc.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErrSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErrSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if verified != tc.wantVerified {
				t.Fatalf("expected verified=%v, got %v", tc.wantVerified, verified)
			}
		})
	}
}

func TestVerifyWithRelation_RejectsOversizeResponse(t *testing.T) {
	mockHTTPClient(t, func(req *http.Request) (*http.Response, error) {
		_ = req
		body := strings.Repeat("a", maxHTTPResponseBytes+1)
		return htmlResponse(http.StatusOK, body), nil
	})

	c := &Connection{
		Uri:                "https://example.org/profile",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithRelation(context.Background(), nil)
	if verified {
		t.Fatal("expected verification to fail for oversized response")
	}
	if err == nil {
		t.Fatal("expected an error for oversized response")
	}
	if !strings.Contains(err.Error(), "response exceeded the maximum allowed size") {
		t.Fatalf("unexpected error: %v", err)
	}
}

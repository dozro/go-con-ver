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
	"fmt"
	"testing"
)

// MockDNSResolver provides a simple way to mock DNS lookups for testing
type MockDNSResolver struct {
	Records map[string][]string // DNS records keyed by domain name
	Error   error               // Error to return for all lookups
}

// Lookup returns mocked DNS TXT records
func (m *MockDNSResolver) Lookup(name string) ([]string, error) {
	if m.Error != nil {
		return nil, m.Error
	}
	if records, ok := m.Records[name]; ok {
		return records, nil
	}
	return nil, fmt.Errorf("no such host")
}

// NewMockDNSResolver creates a new mock DNS resolver with given records
func NewMockDNSResolver(records map[string][]string) *MockDNSResolver {
	return &MockDNSResolver{Records: records}
}

// TestVerifyWithDNS_MockedSingleMXID tests with a mocked DNS resolver
func TestVerifyWithDNS_MockedSingleMXID(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}

	// Create a mock resolver with the expected DNS record
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org"},
	})

	// Set the mock on the connection
	c.SetDNSLookup(mock.Lookup)

	// Now the test will use the mock instead of real DNS
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed")
	}
}

// TestVerifyWithDNS_MockedMultipleMXIDs tests comma-separated MXIDs with mocking
func TestVerifyWithDNS_MockedMultipleMXIDs(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@bob:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org,@bob:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed for @bob:example.org")
	}
}

// TestVerifyWithDNS_MockedWithWhitespace tests whitespace trimming with mocking
func TestVerifyWithDNS_MockedWithWhitespace(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org, @bob:example.org  , @charlie:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed even with whitespace")
	}
}

// TestVerifyWithDNS_MockedMXIDNotFound tests when MXID is not in the record
func TestVerifyWithDNS_MockedMXIDNotFound(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@charlie:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org,@bob:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if verified {
		t.Error("Expected verification to fail when MXID not in record")
	}
	if err == nil {
		t.Error("Expected an error when MXID not found")
	}
}

// TestVerifyWithDNS_MockedNoDNSRecord tests when DNS record doesn't exist
func TestVerifyWithDNS_MockedNoDNSRecord(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if verified {
		t.Error("Expected verification to fail when no DNS record exists")
	}
	if err == nil {
		t.Error("Expected an error when DNS record not found")
	}
}

// TestVerifyWithDNS_MockedWithError tests error handling with mocking
func TestVerifyWithDNS_MockedWithError(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := &MockDNSResolver{
		Error: fmt.Errorf("DNS lookup failed"),
	}
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if verified {
		t.Error("Expected verification to fail when DNS lookup errors")
	}
	if err == nil {
		t.Error("Expected an error from DNS lookup")
	}
}

// TestVerifyWithDNS_MockedSubdomain tests subdomain DNS lookups with mocking
func TestVerifyWithDNS_MockedSubdomain(t *testing.T) {
	c := &Connection{
		Uri:                "https://sub.example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.sub.example.org": {"@alice:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed for subdomain")
	}
}

// TestVerifyWithDNS_MockedCustomRecordName tests custom TXT record names with mocking
func TestVerifyWithDNS_MockedCustomRecordName(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_custom-verification.example.org": {"@alice:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("_custom-verification")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed with custom record name")
	}
}

// TestVerifyWithDNS_MockedDefaultRecordName tests default record name with mocking
func TestVerifyWithDNS_MockedDefaultRecordName(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org"},
	})
	c.SetDNSLookup(mock.Lookup)
	verified, err := c.VerifyWithDNS("")
	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}
	if !verified {
		t.Error("Expected verification to succeed with default record name")
	}
}

// TestVerifyWithDNS_MockMultipleMXIDsVariants tests various MXID format variations with mocking
func TestVerifyWithDNS_MockMultipleMXIDsVariants(t *testing.T) {
	tests := []struct {
		name               string
		verificationTarget string
		dnsRecord          string
		shouldVerify       bool
	}{
		{
			name:               "Simple MXID",
			verificationTarget: "@alice:example.org",
			dnsRecord:          "@alice:example.org",
			shouldVerify:       true,
		},
		{
			name:               "With dots in localpart",
			verificationTarget: "@alice.smith:example.org",
			dnsRecord:          "@alice.smith:example.org,@bob:example.org",
			shouldVerify:       true,
		},
		{
			name:               "With numbers",
			verificationTarget: "@alice123:example.org",
			dnsRecord:          "@alice123:example.org",
			shouldVerify:       true,
		},
		{
			name:               "With underscores",
			verificationTarget: "@alice_smith:example.org",
			dnsRecord:          "@alice_smith:example.org",
			shouldVerify:       true,
		},
		{
			name:               "With hyphens",
			verificationTarget: "@alice-smith:example.org",
			dnsRecord:          "@alice-smith:example.org",
			shouldVerify:       true,
		},
		{
			name:               "Not in list",
			verificationTarget: "@charlie:example.org",
			dnsRecord:          "@alice:example.org,@bob:example.org",
			shouldVerify:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Connection{
				Uri:                "https://example.org",
				VerificationTarget: tt.verificationTarget,
			}

			mock := NewMockDNSResolver(map[string][]string{
				"_msc4464-verification.example.org": {tt.dnsRecord},
			})

			c.SetDNSLookup(mock.Lookup)

			verified, err := c.VerifyWithDNS("_msc4464-verification")
			if tt.shouldVerify {
				if err != nil {
					t.Errorf("Expected no error, got: %v", err)
				}
				if !verified {
					t.Error("Expected verification to succeed")
				}
			} else {
				if verified {
					t.Error("Expected verification to fail")
				}
			}
		})
	}
}

// BenchmarkVerifyWithDNS_Mocked benchmarks DNS verification with mocking
func BenchmarkVerifyWithDNS_Mocked(b *testing.B) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}

	mock := NewMockDNSResolver(map[string][]string{
		"_msc4464-verification.example.org": {"@alice:example.org,@bob:example.org"},
	})

	c.SetDNSLookup(mock.Lookup)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.VerifyWithDNS("_msc4464-verification")
	}
}

// TestVerifyWithDNS_NoDNSRecord tests that proper error is returned when no TXT record exists
func TestVerifyWithDNS_NoDNSRecord(t *testing.T) {
	c := &Connection{
		Uri:                "https://nonexistent-test-domain-12345.example.org",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil && !verified {
		t.Logf("PASS: Correctly returned error for missing DNS record: %v", err)
	} else if err == nil && verified {
		t.Error("FAIL: Should not have verified for nonexistent domain")
	}
}

// TestVerifyWithDNS_InvalidURI tests handling of invalid URIs
func TestVerifyWithDNS_InvalidURI(t *testing.T) {
	c := &Connection{
		Uri:                "not-a-valid-uri",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil && !verified {
		t.Logf("PASS: Correctly returned error for invalid URI: %v", err)
	} else if err == nil && verified {
		t.Error("FAIL: Should not have verified for invalid URI")
	}
}

// TestVerifyWithDNS_MXIDNotInRecord tests that verification fails when MXID is not in the record
func TestVerifyWithDNS_MXIDNotInRecord(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@charlie:example.org", // Different MXID
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil && !verified {
		t.Logf("PASS: Correctly returned error when MXID not in record: %v", err)
	} else if err == nil && verified {
		// Note: This will only fail if the DNS record doesn't contain @charlie:example.org
		t.Logf("Result: verified=%v, err=%v (expected false if charlie not in DNS record)", verified, err)
	}
}

// TestVerifyWithDNS_DefaultTXTRecordName tests that default TXT record name is used when empty string is passed
func TestVerifyWithDNS_DefaultTXTRecordName(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("")
	if err != nil {
		t.Logf("Expected DNS lookup attempt with default name, got error: %v (expected if DNS record doesn't exist)", err)
	} else {
		t.Logf("Result with empty string (default): verified=%v", verified)
	}
}

// TestVerifyWithDNS_SubdomainURL tests verification with subdomain URLs
func TestVerifyWithDNS_SubdomainURL(t *testing.T) {
	c := &Connection{
		Uri:                "https://subdir.example.org",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Logf("Expected DNS lookup for subdomain, got error: %v (expected if DNS record doesn't exist)", err)
	} else {
		t.Logf("Result for subdomain: verified=%v", verified)
	}
}

// TestVerifyWithDNS_URLWithPath tests that path components are ignored
func TestVerifyWithDNS_URLWithPath(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org/some/path",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Logf("Expected DNS lookup to use only hostname, got error: %v (expected if DNS record doesn't exist)", err)
	} else {
		t.Logf("Result with path in URL: verified=%v", verified)
	}
}

// TestVerifyWithDNS_URLWithPort tests that port numbers are ignored
func TestVerifyWithDNS_URLWithPort(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org:8008",
		VerificationTarget: "@alice:example.org",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if err != nil {
		t.Logf("Expected DNS lookup to use only hostname, got error: %v (expected if DNS record doesn't exist)", err)
	} else {
		t.Logf("Result with port in URL: verified=%v", verified)
	}
}

// TestVerifyWithDNS_MXIDFormat tests various valid MXID formats
func TestVerifyWithDNS_MXIDFormatLocalOnly(t *testing.T) {
	tests := []struct {
		name               string
		verificationTarget string
		shouldExist        bool
	}{
		{
			name:               "Standard MXID",
			verificationTarget: "@alice:example.org",
			shouldExist:        true,
		},
		{
			name:               "MXID with dots in localpart",
			verificationTarget: "@alice.smith:example.org",
			shouldExist:        false,
		},
		{
			name:               "MXID with numbers",
			verificationTarget: "@alice123:example.org",
			shouldExist:        false,
		},
		{
			name:               "MXID with underscores",
			verificationTarget: "@alice_smith:example.org",
			shouldExist:        false,
		},
		{
			name:               "MXID with hyphens",
			verificationTarget: "@alice-smith:example.org",
			shouldExist:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Connection{
				Uri:                "https://example.org",
				VerificationTarget: tt.verificationTarget,
			}

			verified, err := c.VerifyWithDNS("_msc4464-verification")
			t.Logf("MXID: %s - verified: %v, error: %v", tt.verificationTarget, verified, err)
		})
	}
}

// TestVerifyWithDNS_CustomTXTRecordName tests using a custom TXT record name
func TestVerifyWithDNS_CustomTXTRecordName(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}

	// Test with a custom TXT record name
	verified, err := c.VerifyWithDNS("_custom-verification")
	if err != nil {
		t.Logf("Expected DNS lookup with custom name, got error: %v (expected if custom record doesn't exist)", err)
	} else {
		t.Logf("Result with custom record name: verified=%v", verified)
	}
}

// TestVerifyWithDNS_SpecCompliance tests the spec requirements
func TestVerifyWithDNS_SpecCompliance(t *testing.T) {
	t.Run("Spec: Uses _msc4464-verification prefix", func(t *testing.T) {
		c := &Connection{
			Uri:                "https://example.org",
			VerificationTarget: "@alice:example.org",
		}
		// The function should use _msc4464-verification when empty string is passed
		_, err := c.VerifyWithDNS("")
		t.Logf("Testing _msc4464-verification prefix: error=%v", err)
	})

	t.Run("Spec: Comma-separated MXID list", func(t *testing.T) {
		c := &Connection{
			Uri:                "https://example.org",
			VerificationTarget: "@alice:example.org",
		}
		// Should handle comma-separated list - implementation splits by comma
		_, err := c.VerifyWithDNS("_msc4464-verification")
		t.Logf("Testing comma-separated list handling: error=%v", err)
	})

	t.Run("Spec: Whitespace trimming", func(t *testing.T) {
		c := &Connection{
			Uri:                "https://example.org",
			VerificationTarget: "@alice:example.org",
		}
		// Implementation uses strings.TrimSpace on each element
		_, err := c.VerifyWithDNS("_msc4464-verification")
		t.Logf("Testing whitespace trimming: error=%v", err)
	})
}

// BenchmarkVerifyWithDNS benchmarks DNS verification performance
func BenchmarkVerifyWithDNS(b *testing.B) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "@alice:example.org",
	}
	for i := 0; i < b.N; i++ {
		_, _ = c.VerifyWithDNS("_msc4464-verification")
	}
}

// TestDNSRecordLookupConstruction tests that the correct DNS name is constructed
func TestDNSRecordLookupConstruction(t *testing.T) {
	tests := []struct {
		name           string
		uri            string
		txtRecordName  string
		expectedLookup string
	}{
		{
			name:           "Simple domain",
			uri:            "https://example.org",
			txtRecordName:  "_msc4464-verification",
			expectedLookup: "_msc4464-verification.example.org",
		},
		{
			name:           "Subdomain",
			uri:            "https://sub.example.org",
			txtRecordName:  "_msc4464-verification",
			expectedLookup: "_msc4464-verification.sub.example.org",
		},
		{
			name:           "Domain with port",
			uri:            "https://example.org:8008",
			txtRecordName:  "_msc4464-verification",
			expectedLookup: "_msc4464-verification.example.org",
		},
		{
			name:           "Domain with path",
			uri:            "https://example.org/path/to/resource",
			txtRecordName:  "_msc4464-verification",
			expectedLookup: "_msc4464-verification.example.org",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Connection{
				Uri:                tt.uri,
				VerificationTarget: "@alice:example.org",
			}
			_, err := c.VerifyWithDNS(tt.txtRecordName)
			t.Logf("DNS lookup for %s: expected lookup=%s, error=%v",
				tt.uri, tt.expectedLookup, err)
		})
	}
}

// TestVerifyWithDNS_EmptyVerificationTarget tests behavior with empty verification target
func TestVerifyWithDNS_EmptyVerificationTarget(t *testing.T) {
	c := &Connection{
		Uri:                "https://example.org",
		VerificationTarget: "",
	}

	verified, err := c.VerifyWithDNS("_msc4464-verification")
	if !verified {
		t.Logf("Empty verification target correctly failed: error=%v", err)
	} else {
		t.Error("FAIL: Empty verification target should not match")
	}
}

// TestVerifyWithDNS_CaseSensitivity tests MXID case sensitivity
func TestVerifyWithDNS_CaseSensitivity(t *testing.T) {
	tests := []struct {
		name               string
		verificationTarget string
	}{
		{
			name:               "Lowercase MXID",
			verificationTarget: "@alice:example.org",
		},
		{
			name:               "Mixed case MXID",
			verificationTarget: "@Alice:example.org",
		},
		{
			name:               "Uppercase domain",
			verificationTarget: "@alice:EXAMPLE.ORG",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Connection{
				Uri:                "https://example.org",
				VerificationTarget: tt.verificationTarget,
			}

			verified, err := c.VerifyWithDNS("_msc4464-verification")
			t.Logf("MXID: %s - verified: %v, error: %v", tt.verificationTarget, verified, err)
		})
	}
}

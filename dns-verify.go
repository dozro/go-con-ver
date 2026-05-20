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
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// defaultDNSLookup uses the standard library's net.LookupTXT
var defaultDNSLookup DNSLookupFunc = net.LookupTXT

// SetDNSLookup allows overriding the DNS lookup function (useful for testing)
func (c *Connection) SetDNSLookup(lookupFunc DNSLookupFunc) {
	c.dnsLookup = lookupFunc
}

func (c *Connection) VerifyWithDNS(txtRecordName string) (bool, error) {
	if txtRecordName == "" {
		txtRecordName = "_msc4464-verification"
	}
	parsed, err := url.Parse(c.Uri)
	if err != nil {
		return false, err
	}
	domainName := fmt.Sprintf("%s.%s", txtRecordName, parsed.Hostname())

	// Use the mock if set, otherwise use default
	lookupFunc := c.dnsLookup
	if lookupFunc == nil {
		lookupFunc = defaultDNSLookup
	}

	res, err := lookupFunc(domainName)
	if err != nil {
		return false, err
	}
	if len(res) == 0 {
		return false, errors.New("no TXT records found")
	}
	if len(res) != 1 {
		return false, errors.New("multiple TXT records found, this is not expected or supported")
	}
	lookUpRes := res[0]
	lookUpResCont := strings.Split(lookUpRes, ",")
	for _, resCont := range lookUpResCont {
		if strings.TrimSpace(resCont) == c.VerificationTarget {
			return true, nil
		}
	}
	return false, errors.New("unknown error occurred")
}

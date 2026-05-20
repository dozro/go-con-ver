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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// ConvertMatrixID transforms a matrix ID into the matrix:u/user:domain format.
func convertMatrixID(matrixID string) string {
	if len(matrixID) > 0 && matrixID[0] == '@' {
		matrixID = matrixID[1:]
	}

	user, domain, found := strings.Cut(matrixID, ":")
	if !found {
		return matrixID
	}

	return fmt.Sprintf("matrix:u/%s:%s", user, domain)
}

const maxHTTPResponseBytes = 1024 * 1024

func (c *Connection) VerifyWithRelation(ctx context.Context, linkToCheckAgainst []string) (bool, error) {
	if linkToCheckAgainst == nil || len(linkToCheckAgainst) == 0 {
		linkToCheckAgainst = []string{
			fmt.Sprintf("https://matrix.to/#/%s", c.VerificationTarget),
			fmt.Sprintf("https://matrix.to/#/%s", url.QueryEscape(c.VerificationTarget)),
			convertMatrixID(c.VerificationTarget),
		}
	}
	if ctx == nil {
		var ctxcancel context.CancelFunc
		ctx, ctxcancel = context.WithTimeout(context.TODO(), 3*time.Second)
		defer ctxcancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Uri, nil)
	if err != nil {
		return false, err
	}
	client := httpclient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	if resp.Body == nil {
		return false, errors.New("empty response body")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("http request with status: %s (%d)", resp.Status, resp.StatusCode)
	}
	limitedReader := io.LimitReader(resp.Body, maxHTTPResponseBytes)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return false, err
	}
	var checkBuf [1]byte
	n, checkErr := resp.Body.Read(checkBuf[:])
	if n > 0 || checkErr != io.EOF {
		return false, errors.New("response exceeded the maximum allowed size")
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	return checkLinks(doc, linkToCheckAgainst)
}

func checkLinks(n *html.Node, linkToCheckAgainst []string) (bool, error) {
	if n == nil {
		return false, nil
	}

	if n.Type == html.ElementNode && strings.EqualFold(n.Data, "iframe") {
		return false, nil
	}

	if matchesRelMeLink(n, linkToCheckAgainst) {
		return true, nil
	}

	// Recursively walk the rest of the tree
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		found, err := checkLinks(c, linkToCheckAgainst)
		if err != nil || found {
			return found, err
		}
	}

	return false, nil
}

func matchesRelMeLink(n *html.Node, linkToCheckAgainst []string) bool {
	if n.Type != html.ElementNode {
		return false
	}

	tag := strings.ToLower(n.Data)
	if tag != "a" && tag != "link" {
		return false
	}

	href, rel := elementLinkAttributes(n)
	if !hasRelMe(rel) {
		return false
	}

	for _, allowedLink := range linkToCheckAgainst {
		if href == allowedLink {
			return true
		}
	}

	return false
}

func elementLinkAttributes(n *html.Node) (href string, rel string) {
	for _, attr := range n.Attr {
		switch strings.ToLower(attr.Key) {
		case "href":
			href = strings.TrimSpace(attr.Val)
		case "rel":
			rel = attr.Val
		}
	}

	return href, rel
}

func hasRelMe(rel string) bool {
	for _, relToken := range strings.Fields(strings.ToLower(rel)) {
		if relToken == "me" {
			return true
		}
	}

	return false
}

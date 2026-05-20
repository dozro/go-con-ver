# Connection Verification

![Gitea Last Commit](https://shieldsio.itsrye.uk/gitea/last-commit/odyssey/conver?gitea_url=https%3A%2F%2Fgit.gay&style=for-the-badge)

Tool to verify connections, as per [MSC4464](https://github.com/matrix-org/matrix-spec-proposals/pull/4464)

## Example Usage

```go
con := Connection{
	Uri: "https://example.org/about",
	VerificationTarget: "@alice:example.org"
}

// to use dns based verification
con.Verify(context.Todo(), method.DNS)

// to use relation based verification
con.Verify(context.Todo(), method.RELATION)
```

## Source-Code

- [main repo at git.gay](https://git.gay/odyssey/conver)
- [mirror at codeberg](https://codeberg.org/dozrye/matrix-conver)
- [mirror at github](https://github.com/dozro/go-con-ver)

## Licensing

Feel free to reuse this module, as long as you comply with the Apache 2.0 License.
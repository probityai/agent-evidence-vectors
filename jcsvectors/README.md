# jcsvectors for Go

Test the bytes your JSON canonicalizer emits against embedded RFC 8785 cases. Go library maintainers can run these tests offline once the module is available.

Use Go 1.24 or later for the v0.1.0 release. In a project with a `go.mod` file, add the module and read its API.

```sh
go get github.com/probityai/agent-evidence-vectors/jcsvectors@v0.1.0
go doc github.com/probityai/agent-evidence-vectors/jcsvectors
```

Read the accepted examples with `Canonical()` and the refusal examples with `Reject()`. Check the returned error before comparing cases. Match the actual output of your implementation against the expected bytes. For refusal cases, require your implementation to reject the input.

[Module source for v0.1.0](https://github.com/probityai/agent-evidence-vectors/tree/jcsvectors/v0.1.0/jcsvectors) · [Go package documentation](https://pkg.go.dev/github.com/probityai/agent-evidence-vectors/jcsvectors)

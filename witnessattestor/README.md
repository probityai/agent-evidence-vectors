# Adversarial Execution Evidence for go-witness

Use this Go attestor to collect an externally produced execution report as a step product. It implements the Adversarial Execution Evidence predicate v0.7 for go-witness.

The attestor lives in a separate module. Its workspace connects it to the core module while keeping the core independent of the attestation dependencies.

## Try a checkout

From the repository root, use Go 1.26.4 or later. Check that the workspace contains the core and attestor modules. Then build and run the attestor tests.

```sh
go work edit -json
cd witnessattestor
go build ./...
go test ./...
```

Use the [workspace instructions](https://github.com/probityai/agent-evidence-vectors/blob/main/BUILD-NOTES.md) if the workspace is missing. Successful tests cover the attestor’s handling of the supplied reports. The source of each report remains a separate trust decision.

[Implementation](https://github.com/probityai/agent-evidence-vectors/blob/main/witnessattestor/aee.go)

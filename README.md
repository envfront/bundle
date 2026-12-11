# envfront bundle

Go reference implementation of the [envfront](https://envfront.app) formats. The envfront CLI and the envfront backend both import it, so there is one implementation of signing and verification.

| Package                           | What                                                                                                  |
| --------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `github.com/envfront/bundle`      | Release envelope: canonical payload, hash, Ed25519 sign / verify, version and hash-chain checks       |
| `github.com/envfront/bundle/keys` | Client-side key material: user key (X25519, Argon2id passphrase + recovery key), grants (wrapped key) |

```sh
go get github.com/envfront/bundle
```

## Test vectors

`testdata/vectors.json` and `keys/testdata/vectors.json` are the interop contract. The TypeScript SDK (`@envfront/core`) and the dashboard verify against copies of the same files.

```sh
go test ./...            # checks the committed vectors
go test ./... -update    # regenerates them after a format change; copy them to the other implementations
```

## License

MIT

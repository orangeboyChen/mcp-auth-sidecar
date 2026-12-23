# Repository instructions

- Develop on a focused branch and open a pull request against `main`. Keep implementation commits off `main` and use English Conventional Commits.
- Keep source comments, runtime logs, README, project documentation, and pull requests in English.
- Prefer the Go standard library. Add dependencies only when they serve a concrete requirement. Keep PostgreSQL as the only persistent state store. Use GORM for persistence, migrations, and database test fixtures. Use model operations and typed GORM clauses for every database statement.
- Preserve Streamable HTTP methods, payloads, MCP headers, streaming, and cancellation. Never send sidecar credentials upstream or log passwords, secrets, database URLs, or private payloads.
- Serialize schema changes across replicas and make migrations safe to execute repeatedly. Keep token consumption, rotation, and revocation transactional.
- Use Ginkgo v2 and Gomega for behavior and HTTP integration tests. Use generated GoMock mocks for narrow boundaries such as DNS. Always exercise PostgreSQL behavior against a dedicated real test database, with synthetic data and credentials.
- Run `gofmt`, `go mod tidy -diff`, `go mod verify`, `go generate ./...`, `go vet ./...`, and `go build ./...` before submitting.
- Set `TEST_DATABASE_URL` to a dedicated disposable PostgreSQL database. Run `go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...`. Enforce at least 90% overall statement coverage with `./scripts/check-coverage.sh coverage.out`.
- Run the image smoke test for changes that affect runtime behavior or packaging. CI must build and run both Linux amd64 and arm64 images on matching native GitHub-hosted runners.
- Keep releases manual. Run the full checks and smoke test both digest-addressed GHCR images before publishing a verified multi-platform version tag and its GitHub Release. Merge or release only with explicit authorization.

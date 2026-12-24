# Interoperability tests

The adapter exposes ts-mls through the MLS WG gRPC interface. `pnpm test:interop` starts ts-mls and a reference client, runs the MLS WG test runner, and stops both servers on success or failure. OpenMLS is the default; set `INTEROP_REFERENCE=mlspp` to use MLS++.

## CI

The `test-interop` matrix in [CI](../.github/workflows/ci.yml) runs OpenMLS and MLS++ separately on pull requests and the existing CI push branches. It pins the MLS WG runner, OpenMLS 0.8.0, and MLS++ revisions, Rust dependencies, and protobuf generators. JSON transcripts and server logs are uploaded as `interop-results-openmls` and `interop-results-mlspp` only when the corresponding job fails.

The finished reference binaries are cached separately by reference, OS image, architecture, workflow contents (including the pinned revisions and toolchain versions), the OpenMLS lockfile, and the MLS++ build files. A cache hit skips the reference checkouts, compiler setup, protobuf generators, and builds. MLS++ still installs its shared runtime libraries on a cache hit. Binaries are saved immediately after a successful build, before adapter checks and tests, so a later test failure does not discard them. JS dependencies use the pnpm store cache and are installed with frozen lockfiles on every run.

The default [CI scenarios](configs/ci.json) cover:

- Welcome/join with and without a path secret, external ratchet trees, and PSKs.
- Application messages in order, out of order, and across epochs.
- Empty commits, Add/Update/Remove proposals, forced paths, and application messages after membership changes.
- External PSKs by reference and value, and resumption PSKs by value.
- External joins, external joins with PSKs, and replacement of an existing member.

MLS++ also runs the [extended scenarios](configs/extended.json):

- ReInit with changed ciphersuite, group ID, or extensions, separate or shared proposer/committer/welcomer roles, external trees, and forced paths.
- Branch with extensions, external trees, and forced paths.
- NewMemberAdd and external-signer Add, Remove, PSK, GroupContextExtensions, and ReInit proposals, including multiple signers.
- GroupContextExtensions and resumption PSKs by reference and value.

Each script runs in both public and private handshake modes, for every reference/ts-mls actor assignment, starting from shared ciphersuites 1, 2, and 3. ReInit can switch to another mutually supported ciphersuite. The harness rejects empty results, missing role assignments, and runs without mixed-implementation cases. OpenMLS runs 408 cases; MLS++ runs those plus 792 extended cases.

## Run locally

Install Node.js, pnpm, Go 1.27.4, Rust 1.92.0, and `protoc`, then install the JS dependencies from the repository root:

```sh
pnpm install --frozen-lockfile
pnpm --dir interop install --ignore-workspace --frozen-lockfile --ignore-scripts
```

Build the reference tools (the same revisions and commands used by CI):

```sh
git clone https://github.com/mlswg/mls-implementations.git .interop/mls-implementations
git -C .interop/mls-implementations checkout cfd450286d1bfd9cd2519b95c80f9771f94a5b1a
git clone https://github.com/openmls/openmls.git .interop/openmls
git -C .interop/openmls checkout 6b85f0edc560b4fe0f5b9266092947a774614f3f

go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.33.0
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.3.0
export PATH="$(go env GOPATH)/bin:$PATH"

protoc -I .interop/mls-implementations/interop/proto \
  --go_out=.interop/mls-implementations/interop/proto --go_opt=paths=source_relative \
  --go-grpc_out=.interop/mls-implementations/interop/proto --go-grpc_opt=paths=source_relative \
  .interop/mls-implementations/interop/proto/mls_client.proto
(cd .interop/mls-implementations && go build -mod=mod -o test-runner ./interop/test-runner)

cp interop/openmls.Cargo.lock .interop/openmls/Cargo.lock
cargo +1.92.0 build --locked --manifest-path .interop/openmls/Cargo.toml -p interop_client
```

Then run:

```sh
MLS_INTEROP_RUNNER=.interop/mls-implementations/test-runner \
OPENMLS_INTEROP_CLIENT=.interop/openmls/target/debug/interop_client \
pnpm test:interop
```

Results are written to `interop/results/`. `INTEROP_RESULTS_DIR`, `OPENMLS_PORT`, and `TS_MLS_PORT` override the output directory and default ports 50051/50053. Server readiness and test execution have timeouts; a failing server or runner makes the command fail.

All relative paths in these environment variables are resolved from the ts-mls repository root, including when pnpm launches the script from `interop/`.

To run another configuration, set `MLS_INTEROP_CONFIGS` to its directory and pass its filename without `.json`, for example `pnpm test:interop application`. The upstream `make run-rs` command starts a **mock**, not the OpenMLS implementation.

To run just the ts-mls server for another harness, use `pnpm --dir interop start -- -p 50053`.

### MLS++

Build the MLS WG runner above. MLS++ does not require Rust. On Ubuntu 24.04, install its C++ dependencies and build the pinned client:

```sh
sudo apt-get update
sudo apt-get install -y cmake ninja-build libssl-dev libprotobuf-dev \
  protobuf-compiler protobuf-compiler-grpc libgrpc++-dev libgflags-dev libicu-dev nlohmann-json3-dev

git clone https://github.com/cisco/mlspp.git .interop/mlspp
git -C .interop/mlspp checkout fc724c3100ce3b5d8565dbd6d93648a440991a8c
git -C .interop/mlspp apply "$PWD/interop/mlspp/branch-tree.patch"
cmake -S interop/mlspp -B .interop/mlspp-build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DMLSPP_SOURCE_DIR="$PWD/.interop/mlspp" \
  -DMLS_IMPLEMENTATIONS_SOURCE_DIR="$PWD/.interop/mls-implementations"
cmake --build .interop/mlspp-build --target mlspp_client --parallel 2

INTEROP_REFERENCE=mlspp \
MLS_INTEROP_RUNNER=.interop/mls-implementations/test-runner \
MLSPP_INTEROP_CLIENT=.interop/mlspp-build/mlspp_client \
pnpm test:interop
```

MLS++ defaults to both `ci` and `extended`; pass `pnpm test:interop extended` to run only the additional cases. `MLSPP_PORT` overrides port 50052. Set `INTEROP_RESULTS_DIR` when keeping results from both reference runs locally.

The [CMake wrapper](mlspp/CMakeLists.txt) uses system dependencies and the runner's pinned protobuf definition, avoiding vcpkg and the upstream client's floating protocol checkout. It disables MLS++ GREASE generation because the pinned version does not advertise outer KeyPackage GREASE extensions in its LeafNode capabilities. This reduces coverage of GREASE sent by MLS++; ts-mls still generates GREASE. When reusing an existing build directory, pass `-DDISABLE_GREASE=ON` to CMake to update its cached setting. The [Branch patch](mlspp/branch-tree.patch) captures the ratchet tree before moving the state into its cache; the unpatched client fails its own external-tree Branch case. The test adapter accepts the unlimited leaf lifetimes generated by MLS++; the library's lifetime policy is unchanged.

## Reference-client limitations

The full upstream scenario collection does not pass against the pinned OpenMLS **interop client**. Its ReInit, Branch, NewMemberAdd, external-signer, and GroupContextExtensions RPCs are unimplemented. The upstream resumption-PSK-by-reference scenario also fails when OpenMLS tries to process its own proposal. MLS++ covers these gaps in its separate CI run. ReInit proposals are tested by reference, as required by the pinned MLS++ client and runner. Unexpected failures are never treated as skips.

CI scenarios use at most three actors. The pinned runner's combination generator aliases slices with larger actor sets, producing duplicate assignments and missing others. The harness checks unique assignments in both handshake modes so expanding a scenario cannot silently reduce coverage.

When updating the OpenMLS revision, regenerate `openmls.Cargo.lock` from that checkout and update the CI revision together. The lockfile also pins the Rust gRPC bindings used by OpenMLS.

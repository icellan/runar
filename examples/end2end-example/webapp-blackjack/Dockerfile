FROM golang:1.26-bookworm AS builder

WORKDIR /src

COPY compilers/go/go.mod compilers/go/go.sum compilers/go/
COPY examples/end2end-example/webapp-blackjack/go.mod examples/end2end-example/webapp-blackjack/go.sum examples/end2end-example/webapp-blackjack/

WORKDIR /src/examples/end2end-example/webapp-blackjack
RUN go mod download

WORKDIR /src
COPY compilers/go/ compilers/go/
COPY examples/end2end-example/webapp-blackjack/ examples/end2end-example/webapp-blackjack/

WORKDIR /src/examples/end2end-example/webapp-blackjack
RUN CGO_ENABLED=1 go build -o /script21 .

# The binary is built with cgo (the Go compiler frontend links go-tree-sitter),
# so it is dynamically linked against glibc and needs a runtime image that has
# it: scratch has no libc and no loader, and `exec /script21` fails there. The
# distroless cc image carries glibc and libstdc++, matches the bookworm builder,
# and runs as a non-root user. The contract source and the static assets are
# embedded in the binary, so nothing else is copied. RPC_URL, RPC_USER and
# RPC_PASS point it at the regtest node; PORT defaults to 8081.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /script21 /script21
EXPOSE 8081
ENTRYPOINT ["/script21"]

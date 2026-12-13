FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p azez-mcp

FROM debian:bookworm-slim
RUN useradd -m -u 1000 mcpuser
COPY --from=builder /app/target/release/azez-mcp /usr/local/bin/azez-mcp
USER mcpuser
ENTRYPOINT ["/usr/local/bin/azez-mcp"]

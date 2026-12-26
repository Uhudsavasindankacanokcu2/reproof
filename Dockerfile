FROM rust:1.83-alpine AS build

RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM scratch
COPY --from=build /src/target/release/reproof /reproof
USER 65532:65532
ENTRYPOINT ["/reproof"]

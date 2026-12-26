.PHONY: build test clippy fmt install clean

build:
	cargo build --release

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

install:
	cargo build --release
	install -m 0755 target/release/reproof /usr/local/bin/reproof

clean:
	cargo clean

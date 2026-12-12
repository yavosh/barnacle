.PHONY: help build clean

help:
	@echo "make build  Build the Barnacle release executable."
	@echo "make clean  Remove local and Linux builds while keeping the test corpus."
	@echo "            Stop running builds and tests before cleaning."

build:
	cargo build --release --locked

clean:
	rm -rf target/debug target/release target/linux/debug target/linux/release

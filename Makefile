.PHONY: help clean

help:
	@echo "make clean  Remove local and Linux builds while keeping the test corpus."
	@echo "            Stop running builds and tests before cleaning."

clean:
	rm -rf target/debug target/release target/linux/debug target/linux/release

.PHONY: run migrate test check php-test smoke clean-db

migrate:
	cargo run -- migrate

run:
	cargo run -- serve

test:
	cargo test

check:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

php-test:
	find php-bridge -name '*.php' -not -path 'php-bridge/vendor/*' -print0 | xargs -0 -n1 php -l
	php php-bridge/tests/run.php

smoke:
	./scripts/smoke.sh

clean-db:
	rm -f storage/paygate.sqlite storage/paygate.sqlite-wal storage/paygate.sqlite-shm

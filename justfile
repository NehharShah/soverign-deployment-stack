set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

setup:
    ./scripts/setup.sh

fmt:
    cargo fmt --all

lint:
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --locked --workspace --all-targets --all-features
    cargo test --locked --workspace --all-features --doc

setup-ci:
    ./scripts/setup-ci.sh

lint-repository:
    ./scripts/lint-repository.sh

package:
    ./scripts/package.sh

test-unit:
    cargo test --locked --bin sovereign

test-integration:
    cargo test --locked --test cli --test issue_008 --test issue_009 --test issue_019 --test issue_020 --test issue_022 --test issue_023 --test issue_024 --test issue_025 --test issue_026 --test issue_027 --test issue_028 --test issue_029 --test issue_030 --test issue_031 --test issue_032 --test issue_033 --test issue_034 --test issue_035 --test issue_036 --test issue_037 --test issue_038 --test issue_039 --test issue_040 --test issue_041 --test issue_042 --test issue_043 --test issue_048 --test issue_050 --test issue_051 --test issue_052 --test issue_053 --test issue_054 --test issue_055 --test issue_056 --test issue_057 --test issue_058 --test issue_059 --test issue_060 --test issue_061 --test issue_063 --test issue_064 --test issue_077 --test issue_078 --test issue_076 --test issue_075 --test issue_079 --test issue_080 --test issue_074 --test issue_073 --test issue_072 --test issue_071 --test issue_070 --test issue_067 --test issue_066 --test issue_065 --test issue_068 --test issue_069 --test issue_081 --test issue_084 --test issue_082 --test issue_083 --test issue_085

test-kvm:
    python3 tests/kvm/issue_084.py --host-checks
    python3 tests/kvm/issue_010.py
    python3 tests/kvm/issue_011.py
    python3 tests/kvm/issue_012.py
    python3 tests/kvm/issue_013.py
    python3 tests/kvm/issue_014.py
    python3 tests/kvm/issue_015.py
    unshare --net python3 tests/kvm/issue_016.py
    unshare --net python3 tests/kvm/issue_358.py
    python3 tests/kvm/issue_017.py
    unshare --net python3 tests/kvm/issue_359.py
    unshare --net python3 tests/kvm/issue_018.py
    python3 tests/kvm/issue_044.py
    unshare --net python3 tests/kvm/issue_045.py
    unshare --net python3 tests/kvm/issue_046.py
    unshare --net python3 tests/kvm/issue_047.py
    unshare --net python3 tests/kvm/issue_048.py
    unshare --net python3 tests/kvm/issue_062.py

prepare-kvm:
    python3 scripts/kvm/prepare.py
    rustup target add x86_64-unknown-linux-musl
    python3 scripts/kvm/prepare_vsock.py
    python3 scripts/kvm/prepare_image.py
    python3 scripts/kvm/prepare_bridge.py
    python3 scripts/kvm/prepare_gateway.py
    python3 scripts/kvm/prepare_ingress.py
    python3 scripts/kvm/prepare_outbound.py
    python3 scripts/kvm/prepare_connector.py
    python3 scripts/kvm/prepare_rce.py

test-kvm-harness:
    cargo build --locked -p sovereign-transport --bin transport-harness
    python3 -m unittest discover -s tests/kvm -p 'test_*.py' -v

test-security:
    unshare --net python3 tests/kvm/issue_018.py
    python3 tests/kvm/issue_044.py
    unshare --net python3 tests/kvm/issue_045.py
    unshare --net python3 tests/kvm/issue_046.py
    unshare --net python3 tests/kvm/issue_047.py
    unshare --net python3 tests/kvm/issue_048.py
    unshare --net python3 tests/kvm/issue_062.py

check:
    ./scripts/check.sh

deps:
    ./scripts/dependencies.sh

demo:
    ./scripts/unavailable.sh 'PHP containment demo' 062

benchmark:
    python3 scripts/benchmark_083.py

#!/usr/bin/env bash
# S2 节点：单测拆分规范。验证：
#   1. auth.rs 的单测已拆到 src/auth/tests.rs，原文件不再有 #[test]；
#   2. 当前测试总数与源码里的测试标记数一致，全部通过；
#   3. fmt、clippy 通过。
# 注：拆分完成时 auth 有 14 个测试。后续节点会继续新增，所以这里只检查不少于 14 个，
# 不再把 14 当作永远不变的上限。
source "$(dirname "$0")/lib.sh"

report_init s2_test_split
build_server

# ---------- 1. 结构检查 ----------
expect "src/auth/tests.rs 存在" "$([ -f "$ROOT/src/auth/tests.rs" ] && echo 1 || echo 0)" "1"
expect "src/auth.rs 里没有 #[test]" "$(grep -c '#\[test\]' "$ROOT/src/auth.rs" || true)" "0"
expect "src/auth.rs 只留一处模块声明" "$(grep -c '#\[cfg(test)\]' "$ROOT/src/auth.rs" || true)" "1"
AUTH_TESTS=$(grep -c '#\[test\]' "$ROOT/src/auth/tests.rs" || true)
expect "tests.rs 至少保留拆分时的 14 个测试（当前 $AUTH_TESTS 个）" \
  "$([ "$AUTH_TESTS" -ge 14 ] && echo 1 || echo 0)" "1"

# ---------- 2. 测试数量与通过情况 ----------
# 全部 src 里 #[test] / #[tokio::test] 的个数应等于 cargo test 通过的个数，证明拆分没丢测试
EXPECTED=$(grep -rhE '#\[(tokio::)?test\]' "$ROOT/src" --include='*.rs' | wc -l)
TEST_OUT="$(cargo test --manifest-path "$ROOT/Cargo.toml" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')"
PASSED="$(printf '%s' "$TEST_OUT" | grep -oE '[0-9]+ passed' | head -1 | cut -d' ' -f1)"
FAILED="$(printf '%s' "$TEST_OUT" | grep -oE '[0-9]+ failed' | head -1 | cut -d' ' -f1)"
expect "测试总数与 #[test] 个数一致（$EXPECTED）" "$PASSED" "$EXPECTED"
expect "没有失败的测试" "$FAILED" "0"

# ---------- 3. fmt / clippy ----------
cargo fmt --manifest-path "$ROOT/Cargo.toml" --check >/dev/null 2>&1
expect "cargo fmt --check 通过" "$?" "0"
cargo clippy --manifest-path "$ROOT/Cargo.toml" --all-targets 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -qE '^error|^warning'
expect "cargo clippy 无告警" "$?" "1"

report_finish

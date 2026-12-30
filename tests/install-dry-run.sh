#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

run_install() {
    (cd "$ROOT_DIR" && bash install.sh "$@")
}

run_tar_validator() {
    local archive_path="$1"
    (
        cd "$ROOT_DIR"
        NAT_TEST_SOURCE_ONLY=1 source "$ROOT_DIR/install.sh"
        validate_tar_asset "$archive_path" "test asset"
    )
}

assert_validator_fails() {
    local archive_path="$1"
    local expected="$2"
    local output status
    set +e
    output="$(run_tar_validator "$archive_path" 2>&1)"
    status=$?
    set -e
    if [ "$status" -eq 0 ]; then
        echo "tar validator unexpectedly succeeded: $archive_path" >&2
        echo "$output" >&2
        exit 1
    fi
    assert_contains "$output" "$expected"
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    if ! grep -F -- "$needle" <<<"$haystack" >/dev/null; then
        echo "missing expected output: $needle" >&2
        echo "$haystack" >&2
        exit 1
    fi
}

assert_not_contains() {
    local haystack="$1"
    local needle="$2"
    if grep -F -- "$needle" <<<"$haystack" >/dev/null; then
        echo "unexpected output: $needle" >&2
        echo "$haystack" >&2
        exit 1
    fi
}

bash -n "$ROOT_DIR/install.sh"
bash -n "$ROOT_DIR/setup.sh"

workspace="$(cat "$ROOT_DIR/Cargo.toml")"
assert_not_contains "$workspace" "nat-console"
assert_not_contains "$workspace" "axum"
assert_not_contains "$workspace" "tower-http"

workflow="$(cat "$ROOT_DIR/.github/workflows/release.yml")"
assert_contains "$workflow" "check_glibc target/release/nat"
assert_not_contains "$workflow" "target/release/nat-console"
assert_not_contains "$workflow" "static"
assert_not_contains "$workflow" "setup-console"

install_script="$(cat "$ROOT_DIR/install.sh")"
menu_script="$(cat "$ROOT_DIR/nat-cli/src/menu.rs" "$ROOT_DIR"/nat-cli/src/menu/*.rs)"
update_script="$(cat "$ROOT_DIR/nat-cli/src/menu/update.rs")"
assert_not_contains "$menu_script" "WebUI"
assert_not_contains "$menu_script" "nat-console"
assert_contains "$menu_script" "16) BBR / Telegram 状态"
assert_contains "$menu_script" "18) 一键更新本项目"
assert_contains "$menu_script" "19) 卸载 / 清理本项目"
assert_contains "$update_script" "1) 更新核心转发 nat，推荐"
assert_contains "$update_script" "2) 指定版本更新核心 nat"
assert_contains "$update_script" "install.sh | bash -s -- {}"
assert_contains "$update_script" "\"--update\", \"--core-only\", \"--use-release\""

uninstall_common="$(cat "$ROOT_DIR/nat-common/src/uninstall.rs")"
assert_not_contains "$uninstall_common" "Console"
assert_not_contains "$uninstall_common" "All"
assert_not_contains "$uninstall_common" "nat-console"

readme="$(cat "$ROOT_DIR/README.md")"
assert_contains "$readme" "CLI-first"
assert_contains "$readme" "nat --menu"
assert_not_contains "$readme" "--with-console"
assert_not_contains "$readme" "--console-only"
assert_not_contains "$readme" "--assets-only"
assert_not_contains "$readme" "https://127.0.0.1:5533"
assert_not_contains "$readme" "NAT_CONSOLE"

output="$(run_install --dry-run --core-only --use-release)"
assert_contains "$output" "would use GitHub release:"
assert_contains "$output" "would download GitHub Release asset:"
assert_contains "$output" "would extract release payload and use nat from it"
assert_contains "$output" "would install /usr/local/bin/nat"
assert_contains "$output" "would run systemctl enable nat"
assert_contains "$output" "would run systemctl restart nat"
assert_contains "$output" "would check nat.service active: systemctl is-active nat"
assert_not_contains "$output" "would use mirror release:"
assert_not_contains "$output" "nat-console"
assert_not_contains "$output" "static"

output="$(NAT_TEST_UNAME_M=x86_64 run_install --dry-run --core-only --use-release --version v0.8.2 --mirror-base https://mirror.example.com/nftables-nat-rust-enhanced/)"
assert_contains "$output" "would use mirror release: https://mirror.example.com/nftables-nat-rust-enhanced/v0.8.2"
assert_contains "$output" "would download mirror release asset: https://mirror.example.com/nftables-nat-rust-enhanced/v0.8.2/nftables-nat-rust-enhanced-linux-amd64.tar.gz"
assert_contains "$output" "would fallback to GitHub release if mirror asset download fails:"
assert_not_contains "$output" "nftables-nat-rust-enhanced//v0.8.2"

local_binary_fixture="$ROOT_DIR/install.sh"
output="$(run_install --dry-run --core-only --local-binary "$local_binary_fixture")"
assert_contains "$output" "would use local binary: $local_binary_fixture"
assert_contains "$output" "would use local binary payload: $local_binary_fixture"
assert_contains "$output" "would skip release downloads"
assert_not_contains "$output" "would download GitHub Release asset:"

local_asset_fixture="$ROOT_DIR/README.md"
output="$(run_install --dry-run --core-only --local-asset "$local_asset_fixture")"
assert_contains "$output" "would use local release asset: $local_asset_fixture"
assert_contains "$output" "would use local asset payload: $local_asset_fixture"
assert_contains "$output" "would skip release downloads"
assert_not_contains "$output" "would download GitHub Release asset:"

set +e
output="$(run_install --dry-run --core-only --local-binary "/tmp/nat-missing-binary-$$" 2>&1)"
status=$?
set -e
if [ "$status" -eq 0 ]; then
    echo "--local-binary missing file unexpectedly succeeded" >&2
    echo "$output" >&2
    exit 1
fi
assert_contains "$output" "local binary not found: /tmp/nat-missing-binary-$$"

set +e
output="$(run_install --dry-run --core-only --local-asset "/tmp/nat-missing-asset-$$.tar.gz" 2>&1)"
status=$?
set -e
if [ "$status" -eq 0 ]; then
    echo "--local-asset missing file unexpectedly succeeded" >&2
    echo "$output" >&2
    exit 1
fi
assert_contains "$output" "local asset not found: /tmp/nat-missing-asset-$$.tar.gz"

output="$(run_install --dry-run --core-only --enter-menu)"
assert_contains "$output" "would automatically enter CLI management menu after install:"
assert_contains "$install_script" '"$NAT_MENU_BIN" --menu < /dev/tty > /dev/tty'
assert_contains "$install_script" "当前环境没有可用 TTY，无法自动进入 CLI 菜单。"
assert_contains "$menu_script" "当前环境不支持交互式菜单，请在终端中运行 nat --menu。"
assert_contains "$menu_script" "is_menu_refresh_command"
assert_contains "$menu_script" "\"nat --menu\" | \"nat menu\" | \"menu\" | \"main\" | \"m\""
assert_not_contains "$menu_script" "未自动应用"
assert_contains "$menu_script" "nat.service 通常会自动检测配置变化"
assert_contains "$menu_script" "nft -c 检查、备份当前规则、应用失败自动回滚"
assert_contains "$menu_script" "4) 编辑现有转发规则"
assert_contains "$menu_script" "8) 查看 Stats 流量统计"
assert_not_contains "$menu_script" "查看 stats 流量统计"
assert_contains "$menu_script" "2) 切换统计口径"
assert_contains "$menu_script" "both 双向 out + in，默认推荐"
assert_contains "$menu_script" "BBR / Telegram 状态"
assert_contains "$menu_script" "开启 BBR"
assert_contains "$menu_script" "关闭 BBR"
assert_contains "$menu_script" "按 Enter 返回..."
assert_contains "$menu_script" "配置 Telegram bot_token 和 chat_id"
assert_contains "$menu_script" "设置 Telegram 通知间隔"
assert_not_contains "$menu_script" "prompt_secret"
assert_contains "$menu_script" "请输入 Telegram bot_token"
assert_contains "$menu_script" "mask_bot_token"
assert_contains "$menu_script" "请先配置 Telegram bot_token 和 chat_id。"
assert_contains "$menu_script" "是否启用 Telegram 通知？[y/N]"
assert_contains "$menu_script" "notify_interval_minutes = minutes"
assert_contains "$menu_script" "config.rules[i].set_enabled(enabled)"
assert_contains "$menu_script" "rule.enabled()"
assert_contains "$menu_script" "不会自动放行或封禁来源 IP"
assert_contains "$install_script" "validate_tar_asset \"\$archive_path\" \"release\""
assert_contains "$install_script" "validate_tar_asset \"\$LOCAL_ASSET_PATH\" \"local asset\""
assert_contains "$install_script" "find_unique_nat_binary \"\$tmp_dir/payload\" \"release\""
assert_contains "$install_script" "find_unique_nat_binary \"\$tmp_dir/payload\" \"local asset\""
assert_contains "$update_script" "current_version_for_update"
assert_contains "$update_script" "installed_nat_version"
assert_contains "$update_script" "parse_nat_version_output"
assert_contains "$update_script" "build_version_for_update_display"
assert_not_contains "$menu_script" "当前版本: {}\", env!(\"CARGO_PKG_VERSION\")"
assert_contains "$workflow" 'NAT_BUILD_VERSION="${GITHUB_REF_NAME}" cargo build --release --locked'
assert_contains "$workflow" 'target/release/nat --version | grep -F "${GITHUB_REF_NAME}"'

for deprecated in --with-console --console-only --assets-only; do
    set +e
    output="$(run_install --dry-run "$deprecated" 2>&1)"
    status=$?
    set -e
    if [ "$status" -eq 0 ]; then
        echo "$deprecated unexpectedly succeeded" >&2
        echo "$output" >&2
        exit 1
    fi
    assert_contains "$output" "WebUI / nat-console 已从本项目移除。"
    assert_contains "$output" "--core-only"
    assert_contains "$output" "--update --core-only"
done

mkdir -p "$TMP_ROOT/normal/pkg"
printf '#!/bin/sh\n' > "$TMP_ROOT/normal/pkg/nat"
chmod +x "$TMP_ROOT/normal/pkg/nat"
tar -C "$TMP_ROOT/normal" -czf "$TMP_ROOT/normal.tar.gz" pkg
run_tar_validator "$TMP_ROOT/normal.tar.gz" >/dev/null

mkdir -p "$TMP_ROOT/abs"
printf '#!/bin/sh\n' > "$TMP_ROOT/abs/nat"
tar -C "$TMP_ROOT/abs" --transform='s#^nat#/usr/local/bin/nat#' -czf "$TMP_ROOT/abs.tar.gz" nat >/dev/null 2>&1
assert_validator_fails "$TMP_ROOT/abs.tar.gz" "unsafe test asset tar member uses absolute path"

mkdir -p "$TMP_ROOT/dotdot"
printf '#!/bin/sh\n' > "$TMP_ROOT/dotdot/nat"
tar -C "$TMP_ROOT/dotdot" --transform='s#^nat#../nat#' -czf "$TMP_ROOT/dotdot.tar.gz" nat
assert_validator_fails "$TMP_ROOT/dotdot.tar.gz" "unsafe test asset tar member contains '..'"

mkdir -p "$TMP_ROOT/symlink/pkg"
printf '#!/bin/sh\n' > "$TMP_ROOT/symlink/pkg/target"
ln -s target "$TMP_ROOT/symlink/pkg/nat"
tar -C "$TMP_ROOT/symlink" -czf "$TMP_ROOT/symlink.tar.gz" pkg
assert_validator_fails "$TMP_ROOT/symlink.tar.gz" "unsafe test asset tar member type"

mkdir -p "$TMP_ROOT/hardlink/pkg"
printf '#!/bin/sh\n' > "$TMP_ROOT/hardlink/pkg/target"
ln "$TMP_ROOT/hardlink/pkg/target" "$TMP_ROOT/hardlink/pkg/nat"
tar -C "$TMP_ROOT/hardlink" -czf "$TMP_ROOT/hardlink.tar.gz" pkg
assert_validator_fails "$TMP_ROOT/hardlink.tar.gz" "unsafe test asset tar member type"

mkdir -p "$TMP_ROOT/multiple/pkg" "$TMP_ROOT/multiple/other"
printf '#!/bin/sh\n' > "$TMP_ROOT/multiple/pkg/nat"
printf '#!/bin/sh\n' > "$TMP_ROOT/multiple/other/nat"
tar -C "$TMP_ROOT/multiple" -czf "$TMP_ROOT/multiple.tar.gz" pkg other
assert_validator_fails "$TMP_ROOT/multiple.tar.gz" "contains multiple nat binaries"

mkdir -p "$TMP_ROOT/none/pkg"
printf '#!/bin/sh\n' > "$TMP_ROOT/none/pkg/not-nat"
tar -C "$TMP_ROOT/none" -czf "$TMP_ROOT/none.tar.gz" pkg
assert_validator_fails "$TMP_ROOT/none.tar.gz" "does not contain nat binary"

output="$(run_install --dry-run --update --core-only --use-release)"
assert_contains "$output" "would update only core nat binary and nat.service"
assert_contains "$output" "would preserve user data: /etc/nat.toml /etc/nat.conf /var/lib/nftables-nat-rust/stats.json /etc/nftables-nat/backups"
assert_contains "$output" "would backup old /usr/local/bin/nat and nat.service before replacing"
assert_not_contains "$output" "nat-console"
assert_not_contains "$output" "static"

output="$(run_install --dry-run --update --core-only --local-binary "$local_binary_fixture")"
assert_contains "$output" "would use local binary: $local_binary_fixture"
assert_contains "$output" "would update only core nat binary and nat.service"
assert_contains "$output" "would use local binary payload: $local_binary_fixture"
assert_not_contains "$output" "would download GitHub Release asset:"

output="$(run_install --dry-run --uninstall)"
assert_contains "$output" "would show core-only uninstall menu"
assert_contains "$output" "would remove nat.service and /usr/local/bin/nat"
assert_contains "$output" "would never flush ruleset"
assert_not_contains "$output" "nat-console"
assert_not_contains "$output" "WebUI"

echo "core-only install dry-run checks passed"

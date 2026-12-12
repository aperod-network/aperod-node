#!/usr/bin/env bash
# End-to-end test suite for blockchain/deploy/install-mainnet-validator.sh:
#   1. Insufficient balance (< 100,000 APRO) aborts before creating any files (without python3 on PATH).
#   2. Balance API unreachable aborts fail-closed before creating any files.
#   3. Sufficient balance + decline ("no") completely removes all installed files & never calls apply.
#   4. Sufficient balance + accept ("yes") + stake-v4 CLI failure fails loudly & never calls apply.
#   5. Sufficient balance + accept ("yes") + stake-v4 success (checking --validator-key-file, --keystore,
#      --genesis-hash, APEROD_API_KEY env, no --priv-key in argv) + delayed block confirmation polling.
#   6. Piped execution (`cat install-mainnet-validator.sh | bash -s -- ...`) works cleanly.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/install-mainnet-validator.sh"

bash -n "$INSTALLER"
echo "PASS: bash -n syntax check"

TMP_ROOT="$(mktemp -d)"
MOCK_PID=""
cleanup() {
  if [ -n "$MOCK_PID" ]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

STATE_FILE="${TMP_ROOT}/mock_state.json"
KEYSTORE_FILE="${TMP_ROOT}/wallet.keystore.json"
echo '{"version":1}' > "$KEYSTORE_FILE"
chmod 600 "$KEYSTORE_FILE"

cat > "$STATE_FILE" <<'JSON'
{"balance_base": 0, "balance_status": 200, "apply_calls": [], "confirm_calls": [], "apply_verified": true, "confirm_verify_after": 1, "status_ready_after": 1, "status_calls": 0}
JSON

python3 - "$STATE_FILE" "${TMP_ROOT}/mock_port" <<'PYSRV' &
import http.server, json, sys

state_path = sys.argv[1]
port_path = sys.argv[2]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        with open(state_path, "r", encoding="utf-8") as f:
            st = json.load(f)
        if self.path == "/api/v1/status":
            st["status_calls"] = st.get("status_calls", 0) + 1
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(st, f)
            ready = st["status_calls"] >= st.get("status_ready_after", 1)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"height": 4532635, "syncing": not ready, "utxo_rebuilding": False}).encode())
            return
        if self.path == "/api/v1/blocks/0":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"hash": "f" * 64}).encode())
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        with open(state_path, "r", encoding="utf-8") as f:
            st = json.load(f)
        if self.path == "/balance":
            code = st.get("balance_status", 200)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if code == 200:
                b = int(st.get("balance_base", 0))
                self.wfile.write(json.dumps({"balance": {"confirmed_base": b, "confirmed_apr": b / 1e8}}).encode())
            else:
                self.wfile.write(b'{"error":"unavailable"}')
            return
        if self.path == "/apply":
            st.setdefault("apply_calls", []).append(json.loads(body))
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(st, f)
            code = int(st.get("apply_status", 201))
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            v = bool(st.get("apply_verified", True))
            self.wfile.write(json.dumps({"stakeVerified": v, "adminNotified": v}).encode())
            return
        if self.path == "/confirm":
            st.setdefault("confirm_calls", []).append(json.loads(body))
            cnt = len(st["confirm_calls"])
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(st, f)
            v = cnt >= int(st.get("confirm_verify_after", 1))
            self.send_response(200 if v else 422)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": v, "stakeVerified": v, "adminNotified": v}).encode())
            return
        self.send_response(404)
        self.end_headers()

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(port_path, "w", encoding="utf-8") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PYSRV
MOCK_PID=$!

for _ in $(seq 1 30); do
  [ -s "${TMP_ROOT}/mock_port" ] && break
  sleep 0.1
done
PORT="$(cat "${TMP_ROOT}/mock_port")"
BASE="http://127.0.0.1:${PORT}"

make_mock_bin() {
  local bin_dir="$1"
  local stake_rc="$2"
  mkdir -p "$bin_dir"
  cat > "${bin_dir}/aperod" <<EOF
#!/usr/bin/env bash
if [ "\$1" = "wallet" ] && [ "\$2" = "keygen" ]; then
  echo "Private: $(printf '11%.0s' {1..64})"
  echo "Public:  $(printf '22%.0s' {1..32})"
  exit 0
fi
if [ "\$1" = "validator" ] && [ "\$2" = "stake-v4" ]; then
  # Enforce real stake-v4 contract: API key in env, no --priv-key in argv, required flags present
  if [ -z "\${APEROD_API_KEY:-}" ]; then
    echo "missing APEROD_API_KEY env" >&2
    exit 9
  fi
  for arg in "\$@"; do
    if [ "\$arg" = "--priv-key" ]; then
      echo "forbidden --priv-key argument" >&2
      exit 8
    fi
  done
  echo "\$*" > "${bin_dir}/last_stake_args.txt"
  if [ "${stake_rc}" != "0" ]; then
    echo "simulated stake-v4 failure" >&2
    exit ${stake_rc}
  fi
  echo "Stake v4 submitted: tx=$(printf 'aa%.0s' {1..32})"
  exit 0
fi
echo "unexpected aperod invocation: \$*" >&2
exit 7
EOF
  chmod +x "${bin_dir}/aperod"
  touch "${bin_dir}/aperod-node" "${bin_dir}/mainnet-bootstrap-attest"
  chmod +x "${bin_dir}/aperod-node" "${bin_dir}/mainnet-bootstrap-attest"
}

set_state() {
  python3 - "$STATE_FILE" "$1" "$2" "$3" "$4" "$5" <<'PYSET'
import json, sys
p = sys.argv[1]
st = {
    "balance_base": int(sys.argv[2]),
    "balance_status": int(sys.argv[3]),
    "apply_calls": [],
    "confirm_calls": [],
    "apply_verified": sys.argv[4] == "true",
    "confirm_verify_after": int(sys.argv[5]),
    "status_ready_after": int(sys.argv[6]),
    "status_calls": 0,
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(st, f)
PYSET
}

# ── Test 1: Insufficient balance (< 100,000 APRO) aborts before creating anything, WITHOUT python3 ──
set_state 9999999999999 200 true 1 1
T1="${TMP_ROOT}/t1"
NO_PY_BIN="${TMP_ROOT}/no_py_bin"
mkdir -p "$NO_PY_BIN"
for cmd in bash sh curl sed grep tr head awk uname id; do
  p="$(command -v "$cmd" || true)"
  [ -n "$p" ] && ln -sf "$p" "${NO_PY_BIN}/${cmd}"
done
set +e
OUT1="$(PATH="${NO_PY_BIN}" APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1lowbalance \
  --install-dir "${T1}/opt" --bin-dir "${T1}/bin" --etc-dir "${T1}/etc" --systemd-dir "${T1}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" 2>&1)"
RC1=$?
set -e
[ "$RC1" -eq 1 ] || { echo "FAIL T1: expected exit 1, got $RC1: $OUT1"; exit 1; }
echo "$OUT1" | grep -q "недостаточно средств" || { echo "FAIL T1: missing RU insufficient funds message: $OUT1"; exit 1; }
[ ! -d "${T1}/opt" ] || { echo "FAIL T1: install dir should not be created"; exit 1; }
echo "PASS: Test 1 (insufficient balance aborts fail-closed without python3)"

# ── Test 2: Balance API error aborts fail-closed ──
set_state 0 503 true 1 1
T2="${TMP_ROOT}/t2"
set +e
APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang en \
  --reward-address apro1apierr \
  --install-dir "${T2}/opt" --bin-dir "${T2}/bin" --etc-dir "${T2}/etc" --systemd-dir "${T2}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" >/dev/null 2>&1
RC2=$?
set -e
[ "$RC2" -eq 1 ] || { echo "FAIL T2: expected exit 1, got $RC2"; exit 1; }
[ ! -d "${T2}/opt" ] || { echo "FAIL T2: install dir should not be created on API error"; exit 1; }
echo "PASS: Test 2 (balance API failure aborts fail-closed)"

# ── Test 3: Balance >= 100,000 APRO + decline ("no") removes everything & never notifies admin ──
set_state 10000000000000 200 true 1 1
T3="${TMP_ROOT}/t3"
make_mock_bin "${T3}/bin" 0
set +e
OUT3="$(APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1sufficient \
  --install-dir "${T3}/opt" --bin-dir "${T3}/bin" --etc-dir "${T3}/etc" --systemd-dir "${T3}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" --confirm-stake no 2>&1)"
RC3=$?
set -e
[ "$RC3" -eq 2 ] || { echo "FAIL T3: expected exit 2 on decline, got $RC3: $OUT3"; exit 1; }
[ ! -e "${T3}/opt" ] || { echo "FAIL T3: install dir was not removed"; exit 1; }
[ ! -e "${T3}/sys/aperod-node.service" ] || { echo "FAIL T3: systemd unit was not removed"; exit 1; }
[ ! -e "${T3}/etc/node.yaml" ] || { echo "FAIL T3: node.yaml symlink was not removed"; exit 1; }
[ ! -e "${T3}/bin/aperod-node" ] || { echo "FAIL T3: aperod-node binary was not removed"; exit 1; }
APPLY_CNT3="$(python3 -c "import json; print(len(json.load(open('${STATE_FILE}'))['apply_calls']))")"
[ "$APPLY_CNT3" = "0" ] || { echo "FAIL T3: apply API must not be called on decline"; exit 1; }
echo "PASS: Test 3 (decline removes entire installation and never notifies admin)"

# ── Test 4: Balance >= 100,000 APRO + accept ("yes") + stake-v4 fails -> no admin notification ──
set_state 10000000000000 200 true 1 1
T4="${TMP_ROOT}/t4"
make_mock_bin "${T4}/bin" 1
set +e
APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1sufficient \
  --install-dir "${T4}/opt" --bin-dir "${T4}/bin" --etc-dir "${T4}/etc" --systemd-dir "${T4}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" --stake-keystore "$KEYSTORE_FILE" \
  --confirm-stake yes --stake-utxo-txhash "$(printf 'ab%.0s' {1..32})" >/dev/null 2>&1
RC4=$?
set -e
[ "$RC4" -eq 1 ] || { echo "FAIL T4: expected exit 1 when stake-v4 fails, got $RC4"; exit 1; }
APPLY_CNT4="$(python3 -c "import json; print(len(json.load(open('${STATE_FILE}'))['apply_calls']))")"
[ "$APPLY_CNT4" = "0" ] || { echo "FAIL T4: apply API must not be called when stake lock fails"; exit 1; }
echo "PASS: Test 4 (stake-v4 failure aborts without notifying admin)"

# ── Test 5: Delayed node readiness + stake-v4 + delayed block confirmation polling ──
set_state 20000000000000 200 false 2 2
T5="${TMP_ROOT}/t5"
make_mock_bin "${T5}/bin" 0
APEROD_API_KEY="" APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1sufficient \
  --install-dir "${T5}/opt" --bin-dir "${T5}/bin" --etc-dir "${T5}/etc" --systemd-dir "${T5}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" --stake-keystore "$KEYSTORE_FILE" \
  --node-ready-timeout 10 --confirm-poll-interval 0 --confirm-poll-attempts 5 \
  --confirm-stake yes --stake-utxo-txhash "$(printf 'cd%.0s' {1..32})" >/dev/null

python3 - "$STATE_FILE" "${T5}/opt/payload/config/node.yaml" "${T5}/bin/last_stake_args.txt" <<'PYCHK'
import json, sys
st = json.load(open(sys.argv[1]))
assert st["status_calls"] >= 2, f"expected node readiness polling, got {st['status_calls']}"
assert len(st["apply_calls"]) == 1, f"expected 1 apply call, got {st['apply_calls']}"
assert len(st["confirm_calls"]) == 2, f"expected 2 confirm polls before block inclusion, got {st['confirm_calls']}"
call = st["apply_calls"][0]
assert call["stakeConfirmed"] is True, call
assert call["stakeTxHash"] == "aa" * 32, call
cfg = json.load(open(sys.argv[2]))
assert cfg["p2p"]["allowed_peers"] == ["9ed7d6c10e6f21d2bf3f125e42eee1b76687b789bade4c70057f855cf702d11e"], cfg["p2p"]
assert len(cfg["api"]["api_key"]) == 64, "expected generated 64-hex local api_key"
args = open(sys.argv[3]).read()
assert "stake-v4" in args and "--validator-key-file" in args and "--keystore" in args and "--submit" in args, args
assert "--priv-key" not in args, args
PYCHK
echo "PASS: Test 5 (node readiness + stake-v4 + delayed block polling + local api_key + relay TLS pin)"

# ── Test 6: Piped stdin (`cat installer | bash -s -- ...`) works cleanly ──
set_state 20000000000000 200 true 1 1
T6="${TMP_ROOT}/t6"
make_mock_bin "${T6}/bin" 0
cat "$INSTALLER" | APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash -s -- \
  --lang en \
  --reward-address apro1piped \
  --install-dir "${T6}/opt" --bin-dir "${T6}/bin" --etc-dir "${T6}/etc" --systemd-dir "${T6}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" --stake-keystore "$KEYSTORE_FILE" \
  --confirm-stake yes --stake-utxo-txhash "$(printf 'ef%.0s' {1..32})" >/dev/null
echo "PASS: Test 6 (piped stdin execution succeeds)"

# ── Test 7: Wallet confirmation mode (--confirm-stake wallet) prints wallet notice & keeps install ──
set_state 20000000000000 200 false 1 1
T7="${TMP_ROOT}/t7"
make_mock_bin "${T7}/bin" 0
T7_OUT="${TMP_ROOT}/t7_out.txt"
APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1walletconfirm \
  --install-dir "${T7}/opt" --bin-dir "${T7}/bin" --etc-dir "${T7}/etc" --systemd-dir "${T7}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" \
  --confirm-stake wallet > "$T7_OUT"

python3 - "$STATE_FILE" "$T7_OUT" "${T7}/opt/payload/config/node.yaml" <<'PYT7'
import json, os, sys
st = json.load(open(sys.argv[1]))
out = open(sys.argv[2], encoding="utf-8").read()
assert os.path.isfile(sys.argv[3]), "node.yaml must remain installed in wallet confirm mode"
assert len(st["apply_calls"]) == 1, f"expected 1 apply call, got {st['apply_calls']}"
assert st["apply_calls"][0]["stakeConfirmed"] is False, st["apply_calls"][0]
assert st["apply_calls"][0]["address"] == "apro1walletconfirm", st["apply_calls"][0]
assert "Telegram-кошелёк" in out and "нативный кошелёк" in out and "подтвердить перевод стейка" in out, out
assert "apro1walletconfirm" in out, out
PYT7
echo "PASS: Test 7 (wallet confirmation mode prints Telegram/Native wallet stake notice)"

# ── Test 8: Wallet confirmation mode fails loudly when /apply returns HTTP 500 ──
set_state 20000000000000 200 false 1 1
python3 -c "import json; d=json.load(open('${STATE_FILE}')); d['apply_status']=500; json.dump(d, open('${STATE_FILE}','w'))"
T8="${TMP_ROOT}/t8"
make_mock_bin "${T8}/bin" 0
set +e
APEROD_INSTALL_SKIP_ROOT_CHECK=1 APEROD_INSTALL_TEST_MODE=1 bash "$INSTALLER" \
  --lang ru \
  --reward-address apro1walletfail \
  --install-dir "${T8}/opt" --bin-dir "${T8}/bin" --etc-dir "${T8}/etc" --systemd-dir "${T8}/sys" \
  --balance-api-url "${BASE}/balance" --apply-api-url "${BASE}/apply" --confirm-stake-api-url "${BASE}/confirm" \
  --stake-node-url "${BASE}" \
  --confirm-stake wallet >/dev/null 2>&1
RC8=$?
set -e
[ "$RC8" -eq 1 ] || { echo "FAIL T8: expected exit 1 when /apply returns 500, got $RC8"; exit 1; }
echo "PASS: Test 8 (wallet confirmation mode fails closed on /apply HTTP 500)"

echo "ALL 8 INSTALLER TESTS PASSED"

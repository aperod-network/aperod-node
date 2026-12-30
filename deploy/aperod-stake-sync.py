#!/usr/bin/env python3
"""
Aperod external validator stake/unstake sync helper.

Runs on the validator's own server (e.g. via systemd timer every 15s).
Pulls wallet-verified pending stake/unstake requests from api.aperod.com using
an Ed25519 signature from the local validator.key, submits them to the local
Go node (http://127.0.0.1:8545/api/v1/admin/*), acknowledges broadcast, and
triggers on-chain confirmation + admin notification.

Private validator.key never leaves the validator host.
Zero external Python dependencies (stdlib-only RFC 8032 Ed25519 fallback).
"""

import hashlib
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request

# ── Pure-Python RFC 8032 Ed25519 (stdlib fallback) ────────────────────────────
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _ed_xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _ed_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * _D * T1 * T2) % _P
    D = (2 * Z1 * Z2) % _P
    E, F, G, H = (B - A) % _P, (D - C) % _P, (D + C) % _P, (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _ed_mul(P, e: int):
    Q = (0, 1, 1, 0)
    R = P
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, R)
        R = _ed_add(R, R)
        e >>= 1
    return Q


def _ed_encode_point(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x = (X * zi) % _P
    y = (Y * zi) % _P
    b = bytearray(y.to_bytes(32, "little"))
    b[31] |= (x & 1) << 7
    return bytes(b)


def ed25519_pubkey_and_sign(seed32: bytes):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        sk = Ed25519PrivateKey.from_private_bytes(seed32)
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return pub, lambda msg: sk.sign(msg)
    except Exception:
        h = hashlib.sha512(seed32).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        prefix = h[32:]
        pub = _ed_encode_point(_ed_mul(_B, a))

        def sign(msg: bytes) -> bytes:
            r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
            R = _ed_encode_point(_ed_mul(_B, r))
            k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
            s = (r + k * a) % _L
            return R + s.to_bytes(32, "little")

        return pub, sign


def load_validator_seed(key_path: str) -> bytes:
    raw = open(key_path, "rb").read()
    if len(raw) in (32, 64):
        return raw[:32]
    text = raw.decode("utf-8", errors="ignore").strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", text) or re.fullmatch(r"[0-9a-fA-F]{128}", text):
        return bytes.fromhex(text[:64])
    raise ValueError(f"Unsupported validator key format in {key_path} ({len(raw)} bytes)")


def detect_api_key(config_path: str) -> str:
    env_key = os.environ.get("APEROD_API_KEY", "").strip()
    if env_key:
        return env_key
    if os.path.isfile(config_path):
        txt = open(config_path, "r", encoding="utf-8", errors="ignore").read()
        try:
            parsed = json.loads(txt)
            if isinstance(parsed, dict):
                api_obj = parsed.get("api")
                if isinstance(api_obj, dict) and isinstance(api_obj.get("key"), str) and api_obj["key"].strip():
                    return api_obj["key"].strip()
                if isinstance(parsed.get("api_key"), str) and parsed["api_key"].strip():
                    return parsed["api_key"].strip()
        except Exception:
            pass
        m = re.search(r'^\s*["\']?(?:api_key|key)["\']?\s*:\s*["\']?([^"\'\s,#]+)["\']?', txt, re.M)
        if m:
            return m.group(1).strip()
    return ""


def http_json(url: str, payload: dict, headers: dict | None = None, timeout: int = 25) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "User-Agent": "aperod-stake-sync/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"raw": raw}
        return exc.code, data


def derive_payment_blind(hs_scalar_hex: str, amount_napr: int) -> bytes:
    hs = bytes.fromhex(hs_scalar_hex)
    wide = hashlib.sha512(b"aperod-pay-blind-v1" + hs + struct.pack("<Q", amount_napr)).digest()
    scalar = int.from_bytes(wide, "little") % _L
    return scalar.to_bytes(32, "little")


def build_signed_stake_deposit_extra_hex(pub_bytes: bytes, sign_fn, pending_stake: dict) -> str:
    action = 1  # StakeDeposit
    amount = int(pending_stake["amount_napr"])
    burn_tx_hash = bytes.fromhex(pending_stake["utxo_txhash"])
    burn_out_idx = int(pending_stake["utxo_out_idx"])
    blind_hex = (pending_stake.get("blind_hex") or "").strip()
    if len(blind_hex) == 64:
        burn_blind = bytes.fromhex(blind_hex)
    else:
        burn_blind = derive_payment_blind(pending_stake["hs_scalar_hex"], amount)

    sign_msg = hashlib.sha256(
        b"aperod/stake/v2"
        + bytes([action])
        + pub_bytes
        + struct.pack(">Q", amount)
        + burn_tx_hash
        + struct.pack(">I", burn_out_idx)
    ).digest()
    sig = sign_fn(sign_msg)

    base = (
        bytes([action])
        + pub_bytes
        + struct.pack(">Q", amount)
        + sig
        + burn_tx_hash
        + struct.pack(">I", burn_out_idx)
        + burn_blind
    )
    proof_keys = ("key_image_hex", "proof_a_hex", "proof_b_hex", "proof_z_hex")
    if all(isinstance(pending_stake.get(k), str) and len(pending_stake[k].strip()) == 64 for k in proof_keys):
        extra = base + b"".join(bytes.fromhex(pending_stake[k].strip()) for k in proof_keys)
    else:
        extra = base
    return extra.hex()


def main() -> int:
    key_path = os.environ.get("APEROD_VALIDATOR_KEY", "/etc/aperod/validator.key")
    config_path = os.environ.get("APEROD_NODE_CONFIG", "/etc/aperod/node.yaml")
    api_base = os.environ.get("APEROD_PUBLIC_API", "https://api.aperod.com").rstrip("/")
    local_node = os.environ.get("APEROD_LOCAL_NODE", "http://127.0.0.1:8545").rstrip("/")

    if not os.path.isfile(key_path):
        print(f"aperod-stake-sync: validator key not found at {key_path}", file=sys.stderr)
        return 1

    seed = load_validator_seed(key_path)
    pub_bytes, sign_fn = ed25519_pubkey_and_sign(seed)
    pub_hex = pub_bytes.hex()
    local_headers = {}
    api_key = detect_api_key(config_path)
    if api_key:
        local_headers["X-API-Key"] = api_key

    ts = int(time.time() * 1000)
    pull_msg = f"aperod:stake-pull:v1:{pub_hex}:{ts}".encode("utf-8")
    pull_sig = sign_fn(pull_msg).hex()
    code, data = http_json(
        f"{api_base}/api/v1/staking/node-pull-pending",
        {"pub_key": pub_hex, "timestamp": ts, "signature": pull_sig},
    )
    if code != 200:
        print(f"aperod-stake-sync: pull failed HTTP {code}: {data}", file=sys.stderr)
        return 1

    pending_stake = data.get("pending")
    if isinstance(pending_stake, dict):
        tx_hash = None
        if api_key:
            deposit_body = {
                "pub_key": pending_stake["pub_key"],
                "amount_napr": int(pending_stake["amount_napr"]),
                "utxo_txhash": pending_stake["utxo_txhash"],
                "utxo_out_idx": int(pending_stake["utxo_out_idx"]),
                "blind_hex": pending_stake.get("blind_hex", ""),
                "hs_scalar_hex": pending_stake.get("hs_scalar_hex", ""),
            }
            for k in ("key_image_hex", "proof_a_hex", "proof_b_hex", "proof_z_hex"):
                if pending_stake.get(k):
                    deposit_body[k] = pending_stake[k]
            sc, sdata = http_json(f"{local_node}/api/v1/admin/stake-deposit", deposit_body, headers=local_headers, timeout=30)
            if sc in (200, 201) and isinstance(sdata.get("tx_hash"), str):
                tx_hash = sdata["tx_hash"].lower()

        if not tx_hash:
            # Sign StakeDeposit locally with validator.key and relay ONLY the signed tx_extra_hex
            tx_extra_hex = build_signed_stake_deposit_extra_hex(pub_bytes, sign_fn, pending_stake)
            b_ts = int(time.time() * 1000)
            b_msg = f"aperod:stake-broadcast:v1:{pub_hex}:{tx_extra_hex}:{b_ts}".encode("utf-8")
            b_sig = sign_fn(b_msg).hex()
            bc, bdata = http_json(
                f"{api_base}/api/v1/staking/node-broadcast-signed",
                {
                    "pub_key": pub_hex,
                    "tx_extra_hex": tx_extra_hex,
                    "timestamp": b_ts,
                    "signature": b_sig,
                    "kind": "stake",
                },
                timeout=30,
            )
            if bc != 200 or not isinstance(bdata.get("tx_hash"), str):
                print(f"aperod-stake-sync: relay broadcast failed HTTP {bc}: {bdata}", file=sys.stderr)
                return 1
            tx_hash = bdata["tx_hash"].lower()
        else:
            ack_ts = int(time.time() * 1000)
            ack_msg = f"aperod:stake-ack:v1:{pub_hex}:{tx_hash}:{ack_ts}".encode("utf-8")
            ack_sig = sign_fn(ack_msg).hex()
            http_json(
                f"{api_base}/api/v1/staking/node-confirm-broadcast",
                {"pub_key": pub_hex, "tx_hash": tx_hash, "timestamp": ack_ts, "signature": ack_sig, "kind": "stake"},
            )

        print(f"aperod-stake-sync: broadcast StakeDeposit tx_hash={tx_hash}")
        # Poll /api/validators/confirm-stake so admin Telegram alert fires once included in a block
        for _ in range(12):
            time.sleep(5)
            cc, cdata = http_json(
                f"{api_base}/api/validators/confirm-stake",
                {"pubKey": pub_hex, "stakeTxHash": tx_hash},
            )
            if cc == 200 and cdata.get("stakeVerified") is True:
                print(f"aperod-stake-sync: on-chain stake verified (adminNotified={cdata.get('adminNotified')})")
                break

    pending_unstake = data.get("pending_unstake")
    if isinstance(pending_unstake, dict):
        mode = pending_unstake.get("mode", "full")
        if mode == "partial" and pending_unstake.get("amount_napr"):
            u_path = "/api/v1/admin/partial-unstake"
            u_body = {"pub_key": pub_hex, "amount_napr": int(pending_unstake["amount_napr"])}
        else:
            u_path = "/api/v1/admin/full-unstake"
            u_body = {"pub_key": pub_hex}
        uc, udata = http_json(f"{local_node}{u_path}", u_body, headers=local_headers, timeout=30)
        if uc not in (200, 201) or not isinstance(udata.get("tx_hash"), str):
            print(f"aperod-stake-sync: local unstake failed HTTP {uc}: {udata}", file=sys.stderr)
            return 1
        tx_hash = udata["tx_hash"].lower()
        print(f"aperod-stake-sync: broadcast StakeWithdraw tx_hash={tx_hash}")
        ack_ts = int(time.time() * 1000)
        ack_msg = f"aperod:stake-ack:v1:{pub_hex}:{tx_hash}:{ack_ts}".encode("utf-8")
        ack_sig = sign_fn(ack_msg).hex()
        http_json(
            f"{api_base}/api/v1/staking/node-confirm-broadcast",
            {"pub_key": pub_hex, "tx_hash": tx_hash, "timestamp": ack_ts, "signature": ack_sig, "kind": "unstake"},
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

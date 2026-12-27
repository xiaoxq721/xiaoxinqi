# -*- coding: utf-8 -*-
"""
wb_link_bridge.py — switch后台 与 WorkBuddy 桌面端 / wb-switch / dsh-connect-workbuddy 插件 生态联动桥

能力：
1. 解密 WorkBuddy 桌面端 $wbEncrypted 字段（AES-256-GCM + 官方 at-rest key），扫描桌面当前/历史登录账号。
2. 写入桌面端登录态（加密写入 ~/.workbuddy/auth/workbuddy-desktop.info，可备份、可重启桌面端）。
3. 读写 DSH dsh-connect-workbuddy 插件号池：
   - 直接写 vault（owner="plugin"，插件内可自动续期 RT、签到、领福利）并做同 uid 去重；
   - 通过插件本地 HTTP（带本机签名 dsh-auth cookie）触发重扫、清除屏蔽、加入轮询成员、开关号池、切换当前账号；
   - 读取插件侧每个账号的实时积分 / 签到状态。
4. 与 wb-switch 双向同步：合并 accounts.json、回写 credit_usage_snapshots.json 实时积分与签到日志。
5. 工具一键登录/续期成功后自动推送到插件 vault（auto_sync_on_save）。

纯 Python + 标准库（AES-GCM 优先用 cryptography，回退 pycryptodome），兼容 PyInstaller --windowed。
"""

import base64
import datetime
import glob
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

HOME = os.path.expanduser("~")
DSH_HOME = os.path.join(HOME, ".dsh")
VAULT_ROOT = os.path.join(DSH_HOME, "workbuddy-vault")
VAULT_CN_DIR = os.path.join(VAULT_ROOT, "cn")
CRED_YAML = os.path.join(DSH_HOME, ".credentials.yaml")
CORDIS_PATCH = os.path.join(DSH_HOME, "profiles", "desktop", "cordis.patch.yml")

WB_SWITCH_DIR = os.path.join(HOME, ".wb-switch")
WB_DB_FILE = os.path.join(WB_SWITCH_DIR, "accounts.json")
WB_BACKUP_DIR = os.path.join(WB_SWITCH_DIR, "backups")
WB_CRED_SNAP_FILE = os.path.join(WB_SWITCH_DIR, "credit_usage_snapshots.json")
WB_AUTO_CK_LOG_FILE = os.path.join(WB_SWITCH_DIR, "auto_checkin_logs.json")
WB_EXE_JSON = os.path.join(WB_SWITCH_DIR, "workbuddy_exe.json")

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
if not os.path.isdir(OUT_DIR):
    _cand_out = os.path.join(HOME, ".wb-link-tool", "output")
    if os.path.isdir(_cand_out):
        OUT_DIR = _cand_out
    else:
        OUT_DIR = os.path.join(HOME, ".wb-link-tool", "输出")
POOL_EXTRA_FILE = os.path.join(HOME, ".wb-link-tool", "pool_extra_accounts.json")
WB_SWITCH_BACKUP_DIR = os.path.join(WB_SWITCH_DIR, "backups")

PLUGIN_BASE_PATH = "/plugins/dsh-connect-workbuddy"
DEFAULT_DOMAIN = "www.codebuddy.cn"

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)

# AES-GCM 后端：优先 cryptography，回退 Crypto
_AES_BACKEND = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
    _AES_BACKEND = "cryptography"
except Exception:
    _CryptoAESGCM = None
try:
    if _AES_BACKEND is None:
        from Crypto.Cipher import AES as _PyCryptoAES
        _AES_BACKEND = "pycryptodome"
    else:
        _PyCryptoAES = None
except Exception:
    _PyCryptoAES = None


def _b64u_enc(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(s):
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64_std_enc(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64_std_dec(s):
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _run_hidden(args, timeout=15, env=None):
    p = subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, env=env, creationflags=_CREATE_NO_WINDOW,
    )
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def decode_jwt(token):
    try:
        part = token.split(".")[1]
        data = _b64u_dec(part)
        return json.loads(data.decode("utf-8", "replace"))
    except Exception:
        return {}


def _atomic_write_json(path, obj, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + f".bridge-{os.getpid()}-{uuid.uuid4().hex[:6]}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except Exception:
            pass
    os.replace(tmp, path)


def _read_json(path):
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8-sig") as f:
                return json.load(f)
    except Exception:
        pass
    return None


def plugin_account_id(uid="", uin="", nickname=""):
    stable = uin or uid or nickname or "unknown"
    return hashlib.sha256(f"workbuddy\0{stable}".encode("utf-8")).hexdigest()[:24]


# ---------------------------------------------------------------------------
# WorkBuddy 桌面端 at-rest 密钥 & 字段加解密
# ---------------------------------------------------------------------------
_KEY_LOCK = threading.Lock()
_KEY_CACHE = {"key": None, "exe": None, "tried_at": 0.0}


def find_workbuddy_exe_candidates():
    out = []
    env_exe = (os.environ.get("WORKBUDDY_APP_EXECUTABLE") or "").strip()
    if env_exe:
        out.append(env_exe)
    j = _read_json(WB_EXE_JSON)
    if isinstance(j, dict):
        for v in j.values():
            if isinstance(v, str) and v.lower().endswith(".exe"):
                out.append(v)
    out.append(r"D:\workbuddy\WorkBuddy.exe")
    for base in (os.environ.get("LOCALAPPDATA", ""), os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        if base:
            for sub in (r"Programs\workbuddy", r"Programs\WorkBuddy", r"workbuddy", r"WorkBuddy"):
                out.append(os.path.join(base, sub, "WorkBuddy.exe"))

    expanded = []

    def add(p):
        p = os.path.normpath(p)
        if p not in expanded and os.path.isfile(p):
            expanded.append(p)

    for p in out:
        d = os.path.dirname(p) if p else ""
        # 版本化子目录优先（5.12.x/5.13.x 根目录 WorkBuddy.exe 是 .NET 引导 stub，真 Electron 是 versions/<ver>/WorkBuddy-app.exe）
        for pat in ("versions/*/.versioned-layout-complete.json",):
            for meta in glob.glob(os.path.join(d, pat)):
                try:
                    mj = json.load(open(meta, encoding="utf-8"))
                    mname = os.path.basename(mj.get("executable") or "")
                    mver = mj.get("version") or ""
                    if mname and mver:
                        add(os.path.join(d, "versions", mver, mname))
                except Exception:
                    pass
        for pat in ("versions/*/WorkBuddy-app.exe", "versions/*/WorkBuddyAI-app.exe", "versions/*/WorkBuddy.exe",
                    "app-*/WorkBuddy.exe", "app-*/WorkBuddy-app.exe"):
            for vp in sorted(glob.glob(os.path.join(d, pat)), reverse=True):
                add(vp)
        # activation.record 第 4 行是版本号
        try:
            rec = os.path.join(d, "activation.record")
            if os.path.isfile(rec):
                lines = open(rec, encoding="utf-8", errors="replace").read().splitlines()
                if len(lines) >= 4:
                    ver = lines[3].strip()
                    if re.match(r"^\d[\w.\-+]*$", ver):
                        for nm in ("WorkBuddy-app.exe", "WorkBuddyAI-app.exe", "WorkBuddy.exe"):
                            add(os.path.join(d, "versions", ver, nm))
        except Exception:
            pass
        if p:
            add(p)
    # 注册表兜底
    if not expanded:
        for hive in (r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"):
            try:
                rc, so, _ = _run_hidden(["reg", "query", hive, "/s", "/f", "DisplayIcon", "/d"], timeout=6)
                if rc == 0:
                    for m in re.finditer(r"DisplayIcon\s+REG_SZ\s+([^\r\n]+WorkBuddy[^\r\n]*\.exe)", so, re.I):
                        raw = m.group(1).strip().strip('"')
                        raw = raw.split(",")[0].strip().strip('"')
                        if os.path.isfile(raw):
                            add(raw)
            except Exception:
                pass
            if expanded:
                break
    # 优先非根目录的版本化 exe（如果有），同时保留根目录作备选
    expanded.sort(key=lambda p: (0 if os.path.dirname(p).lower() != "d:\\workbuddy" else 1))
    return expanded


_KEY_JS = ("try{process.stdout.write(process._linkedBinding('electron_browser_workbuddy_storage').loggerGet())}"
           "catch(e){process.exitCode=3;process.stderr.write(String(e&&e.message||e))}")


def get_at_rest_key(force=False, log=None):
    with _KEY_LOCK:
        now = time.time()
        if not force and _KEY_CACHE["key"] is not None:
            return _KEY_CACHE["key"]
        if not force and _KEY_CACHE["key"] is None and now - _KEY_CACHE["tried_at"] < 60:
            return None
        _KEY_CACHE["tried_at"] = now
        for exe in find_workbuddy_exe_candidates():
            env = dict(os.environ)
            env["ELECTRON_RUN_AS_NODE"] = "1"
            try:
                rc, so, se = _run_hidden([exe, "-e", _KEY_JS], timeout=12, env=env)
                txt = (so or "").strip()
                if not txt.startswith("{"):
                    # 有些壳会打印 activation-log 前缀，取最后一个 JSON 对象
                    idx = txt.rfind('{"version"')
                    if idx == -1:
                        idx = txt.rfind("{")
                    txt = txt[idx:] if idx != -1 else txt
                pj = json.loads(txt)
                sec = pj.get("atRestSecretKey")
                if isinstance(sec, str) and sec:
                    key = hashlib.sha256(sec.encode("utf-8")).digest()
                    _KEY_CACHE["key"] = key
                    _KEY_CACHE["exe"] = exe
                    if log:
                        log(f"已获取 WorkBuddy 桌面端加密密钥（来自 {exe}）")
                    return key
            except Exception as e:
                if log:
                    log(f"候选桌面端取密钥失败 {exe}: {e}")
        return None


def _field_aad(key_id, suite):
    def lp(s):
        b = s.encode("utf-8") if isinstance(s, str) else bytes(s)
        return struct.pack(">I", len(b)) + b
    return (b"WB-AAD\x00" + b"\x01" + lp("WBEV1") + lp("sym-v1")
            + struct.pack(">I", int(suite)) + lp(key_id) + b"\x02\x00\x00")


def is_encrypted_field(v):
    return isinstance(v, dict) and v.get("$wbEncrypted") == 1 and isinstance(v.get("envelope"), str)


def decrypt_field(v, key=None):
    if isinstance(v, str):
        return v
    if not is_encrypted_field(v):
        return "" if v is None else (v if isinstance(v, str) else str(v))
    if key is None:
        key = get_at_rest_key()
    if key is None:
        raise RuntimeError("无法获取桌面端 at-rest 密钥")
    env = json.loads(_b64_std_dec(v["envelope"]).decode("utf-8"))
    key_id = env["keyId"]
    expected = hashlib.sha256(key).hexdigest()[:16]
    if key_id != expected:
        # 密钥可能轮换，重取一次
        key = get_at_rest_key(force=True)
        if key is None or hashlib.sha256(key).hexdigest()[:16] != key_id:
            raise RuntimeError(f"桌面端密钥 keyId 不匹配 ({key_id})")
    suite = int(env["suite"])
    nonce = _b64_std_dec(env["nonce"])
    ct = _b64_std_dec(env["ciphertext"])
    tag = _b64_std_dec(env["authTag"])
    aad = _field_aad(key_id, suite)
    if _AES_BACKEND == "cryptography":
        pt = _CryptoAESGCM(key).decrypt(nonce, ct + tag, aad)
    elif _AES_BACKEND == "pycryptodome":
        c = _PyCryptoAES.new(key, _PyCryptoAES.MODE_GCM, nonce=nonce)
        c.update(aad)
        pt = c.decrypt_and_verify(ct, tag)
    else:
        raise RuntimeError("缺少 AES-GCM 库（cryptography / pycryptodome）")
    return pt.decode("utf-8")


def encrypt_field(text, key=None, suite=1):
    if key is None:
        key = get_at_rest_key()
    if key is None:
        raise RuntimeError("无法获取桌面端 at-rest 密钥用于写入")
    key_id = hashlib.sha256(key).hexdigest()[:16]
    nonce = os.urandom(12)
    aad = _field_aad(key_id, suite)
    raw = (text or "").encode("utf-8")
    if _AES_BACKEND == "cryptography":
        out = _CryptoAESGCM(key).encrypt(nonce, raw, aad)
        ct, tag = out[:-16], out[-16:]
    elif _AES_BACKEND == "pycryptodome":
        c = _PyCryptoAES.new(key, _PyCryptoAES.MODE_GCM, nonce=nonce)
        c.update(aad)
        ct, tag = c.encrypt_and_digest(raw)
    else:
        raise RuntimeError("缺少 AES-GCM 库（cryptography / pycryptodome）")
    env = {
        "suite": int(suite),
        "keyId": key_id,
        "nonce": _b64_std_enc(nonce),
        "authTag": _b64_std_enc(tag),
        "ciphertext": _b64_std_enc(ct),
    }
    return {"$wbEncrypted": 1, "envelope": _b64_std_enc(json.dumps(env, separators=(",", ":")).encode("utf-8"))}


# ---------------------------------------------------------------------------
# 桌面端 .info 文件扫描与写入
# ---------------------------------------------------------------------------
DESKTOP_LIVE_INFO = os.path.join(HOME, ".workbuddy", "auth", "workbuddy-desktop.info")
EXTENSION_LIVE_INFO = os.path.join(os.environ.get("LOCALAPPDATA", os.path.join(HOME, "AppData", "Local")),
                                   "CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")


def _desktop_info_files(include_history=True, history_limit=80):
    files = []
    for live in (DESKTOP_LIVE_INFO, EXTENSION_LIVE_INFO):
        if os.path.isfile(live):
            files.append((live, True))
        if include_history:
            d = os.path.dirname(live)
            baks = sorted(glob.glob(os.path.join(d, "workbuddy-desktop.*.info")), key=lambda p: os.path.getmtime(p), reverse=True)
            for b in baks[:history_limit]:
                files.append((b, False))
    if include_history and os.path.isdir(WB_SWITCH_BACKUP_DIR):
        wb_baks = sorted(glob.glob(os.path.join(WB_SWITCH_BACKUP_DIR, "workbuddy-desktop*.info")),
                         key=lambda p: os.path.getmtime(p), reverse=True)
        for b in wb_baks[:max(history_limit, 120)]:
            files.append((b, False))
    return files


def _decrypt_doc_field(doc, path_list, key):
    cur = doc
    for p in path_list:
        if not isinstance(cur, dict):
            return ""
        cur = cur.get(p)
    if cur is None:
        return ""
    if is_encrypted_field(cur):
        try:
            return decrypt_field(cur, key)
        except Exception:
            return ""
    return cur if isinstance(cur, str) else ("" if cur is None else str(cur))


def read_desktop_accounts(include_history=True, log=None):
    """读取桌面端（含 IDE 扩展目录）当前与历史登录文件，解密 $wbEncrypted 字段。返回按 uid 合并的账号列表。"""
    files = _desktop_info_files(include_history=include_history)
    if not files:
        return []
    has_enc = False
    for fp, _ in files[:4]:
        d = _read_json(fp)
        if isinstance(d, dict) and is_encrypted_field((d.get("auth") or {}).get("accessToken")):
            has_enc = True
            break
    key = get_at_rest_key(log=log) if has_enc else None
    by_uid = {}
    for fp, is_live in files:
        doc = _read_json(fp)
        if not isinstance(doc, dict):
            continue
        auth = doc.get("auth") or {}
        acc = doc.get("account") or {}
        at = _decrypt_doc_field(doc, ["auth", "accessToken"], key)
        rt = _decrypt_doc_field(doc, ["auth", "refreshToken"], key)
        if not at.startswith("ey"):
            continue
        atp = decode_jwt(at)
        uid = acc.get("uid") or atp.get("sub") or ""
        if not uid:
            continue
        uin = str(acc.get("uin") or "")
        # uin 本身也可能加密
        if isinstance(acc.get("uin"), dict):
            uin = _decrypt_doc_field(doc, ["account", "uin"], key) or ""
        nick = _decrypt_doc_field(doc, ["account", "nickname"], key) or atp.get("preferred_username") or ""
        phone = _decrypt_doc_field(doc, ["account", "phoneNumber"], key) or ""
        if isinstance(nick, str) and (nick.startswith("{") or nick == "None"):
            nick = atp.get("preferred_username") or ""
        if isinstance(phone, str) and phone.startswith("{"):
            phone = ""
        if not phone or "*" in phone:
            jp = atp.get("phone_number") or ""
            if isinstance(jp, str) and jp and ("*" not in jp):
                phone = jp
        def _ms(v):
            try:
                iv = int(v or 0)
                return iv if iv > 10 ** 11 else iv * 1000
            except Exception:
                return 0
        lrt_ms = _ms(auth.get("lastRefreshTime")) or (int(atp.get("iat") or 0) * 1000)
        exp_ms = _ms(auth.get("expiresAt")) or (int(atp.get("exp") or 0) * 1000)
        try:
            mt_ms = int(os.path.getmtime(fp) * 1000)
        except Exception:
            mt_ms = 0
        if os.path.dirname(fp).lower() == os.path.normpath(WB_SWITCH_BACKUP_DIR).lower():
            label = "wb-switch备份"
        else:
            label = "桌面端当前" if (is_live and fp == DESKTOP_LIVE_INFO) else ("扩展端当前" if is_live else "桌面端历史")
        rec = {
            "uid": str(uid), "nickname": str(nick or ""), "phone": str(phone or ""),
            "uin": uin, "at": at, "rt": rt if isinstance(rt, str) and rt.startswith("ey") else "",
            "domain": auth.get("domain") or DEFAULT_DOMAIN,
            "exp_ms": exp_ms, "lrt_ms": lrt_ms or mt_ms, "ts": max(lrt_ms, mt_ms if is_live else 0, lrt_ms),
            "src_label": label, "path": fp, "is_live": is_live,
        }
        cur = by_uid.get(str(uid))
        score = (2 if is_live else 1, rec["lrt_ms"] or rec["ts"])
        if cur is None:
            cur = dict(rec, _all=[])
            by_uid[str(uid)] = cur
        cur["_all"].append(rec)
        if not cur.get("uin") and uin:
            cur["uin"] = uin
        if not cur.get("phone") and phone:
            cur["phone"] = phone
        if score > (2 if cur.get("is_live") else 1, cur.get("lrt_ms") or 0):
            saved_all = cur["_all"]
            saved_uin = cur["uin"] or uin
            saved_phone = cur["phone"] or phone
            by_uid[str(uid)] = dict(rec, _all=saved_all)
            by_uid[str(uid)]["uin"] = saved_uin
            by_uid[str(uid)]["phone"] = saved_phone
        # 保存一个更好看的昵称
        if nick and len(nick) <= 24 and "*" not in nick and not cur.get("nickname"):
            cur["nickname"] = nick

    out = []
    for u, e in by_uid.items():
        # 候选 token 按签发时间排
        cands = sorted(e["_all"], key=lambda r: (r["lrt_ms"] or 0, r["exp_ms"] or 0), reverse=True)
        toks, seen_at = [], set()
        for r in cands:
            if r["at"] in seen_at:
                continue
            seen_at.add(r["at"])
            toks.append({"at": r["at"], "rt": r["rt"], "ts": r["lrt_ms"] or r["ts"], "exp_ms": r["exp_ms"], "src": r["src_label"]})
        e["tokens"] = toks[:5]
        for k in ("_all", "at", "rt"):
            e.pop(k, None)
        out.append(e)
    return out


def is_desktop_running():
    try:
        rc, so, _ = _run_hidden(["tasklist", "/FI", "IMAGENAME eq WorkBuddy.exe", "/FO", "CSV", "/NH"], timeout=5)
        return "WorkBuddy.exe" in so
    except Exception:
        return False


def restart_desktop_app(exe_path=None, log=None):
    launchers = []
    if exe_path:
        launchers.append(exe_path)
    j = _read_json(WB_EXE_JSON)
    if isinstance(j, dict) and j.get("cn"):
        launchers.append(j["cn"])
    launchers.append(r"D:\workbuddy\WorkBuddy.exe")
    key_exe = _KEY_CACHE.get("exe")
    if key_exe and os.path.basename(key_exe).lower() in ("workbuddy.exe", "workbuddyai.exe"):
        launchers.append(key_exe)
    if key_exe:
        # 若没有根目录启动器，用版本目录本体
        launchers.append(key_exe)
    for cmd in (["taskkill", "/IM", "WorkBuddy.exe"], ["taskkill", "/IM", "workbuddy.exe"]):
        try:
            _run_hidden(cmd, timeout=5)
        except Exception:
            pass
    time.sleep(2.0)
    try:
        _run_hidden(["taskkill", "/F", "/IM", "WorkBuddy.exe"], timeout=5)
    except Exception:
        pass
    time.sleep(0.5)
    target = next((p for p in launchers if p and os.path.isfile(p) and "versions" not in p.lower()), None)
    if not target:
        target = next((p for p in launchers if p and os.path.isfile(p)), None)
    if not target:
        if log:
            log("未找到 WorkBuddy.exe 可执行文件，请手动打开桌面端")
        return False
    subprocess.Popen([target], cwd=os.path.dirname(target), creationflags=_DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP)
    if log:
        log(f"已启动 WorkBuddy 桌面端: {target}")
    return True


def write_desktop_login(account, restart=False, log=None):
    """
    把账号写入 WorkBuddy 桌面端登录文件（使用桌面端加密格式）。
    account: dict，含 uid/nickname/phone/uin/at/rt/exp_ms/rt_exp_ms/domain
    """
    def emit(m):
        if log:
            log(m)

    at = account.get("at") or account.get("access_token") or ""
    rt = account.get("rt") or account.get("refresh_token") or ""
    uid = account.get("uid") or decode_jwt(at).get("sub") or ""
    if not at.startswith("ey") or not uid:
        return False, "缺少有效的 access_token 或 uid"
    atp = decode_jwt(at)
    rtp = decode_jwt(rt)
    now_ms = int(time.time() * 1000)
    now_s = now_ms // 1000
    exp_ms = int(account.get("exp_ms") or int(atp.get("exp") or (now_s + 2419200)) * 1000)
    rt_exp_ms = int(account.get("rt_exp_ms") or int(rtp.get("exp") or (now_s + 2591999)) * 1000)
    key = get_at_rest_key(log=log)
    if key is None:
        return False, "无法获取 WorkBuddy 桌面端加密密钥，无法写入加密登录文件"

    old_live = _read_json(DESKTOP_LIVE_INFO)
    if not isinstance(old_live, dict):
        old_live = {}
    old_auth = old_live.get("auth") or {}
    # 沿用现有 suite（若可读出）
    suite = 1
    if is_encrypted_field(old_auth.get("accessToken")):
        try:
            env = json.loads(_b64_std_dec(old_auth["accessToken"]["envelope"]).decode("utf-8"))
            suite = int(env.get("suite") or 1)
        except Exception:
            suite = 1

    nick = account.get("nickname") or atp.get("preferred_username") or uid[:8]
    phone = account.get("phone") or ""
    uin = account.get("uin") or ""
    domain = account.get("domain") or "www.workbuddy.cn"
    if "workbuddy.cn" not in domain and "codebuddy" not in domain:
        domain = "www.workbuddy.cn"
    # WorkBuddy 桌面国区惯例 domain 为 www.workbuddy.cn（插件两域均认）

    def enc(s):
        return encrypt_field(str(s or ""), key=key, suite=suite) if s else ""

    auth_enc = {
        "accessToken": encrypt_field(at, key=key, suite=suite),
        "refreshToken": encrypt_field(rt, key=key, suite=suite) if rt else "",
        "tokenType": "Bearer",
        "domain": domain,
        "expiresIn": max(1, exp_ms // 1000 - now_s),
        "refreshExpiresIn": max(1, rt_exp_ms // 1000 - now_s),
        "expiresAt": exp_ms,
        "refreshExpiresAt": rt_exp_ms,
        "lastRefreshTime": now_ms,
        "notBeforePolicy": 0,
        "scope": old_auth.get("scope") if isinstance(old_auth.get("scope"), str) and "$" not in str(old_auth.get("scope")) else "acr offline_access profile basic roles email web-origins",
        "sessionState": atp.get("sid") or old_auth.get("sessionState") or "",
    }
    if not isinstance(auth_enc["refreshToken"], dict):
        auth_enc.pop("refreshToken", None)

    acc_enc = {
        "uid": uid,
        "nickname": enc(nick),
        "phoneNumber": enc(phone) if phone else "",
        "uin": uin,
        "type": "personal",
        "lastLogin": True,
        "pluginEnabled": True,
        "isCurrentOneIdPersonal": True,
        "isCurrentOneIdEnterprise": False,
        "areaInfoComplete": False,
        "accountType": "",
        "oneidAccountId": "",
        "idp": "",
        "isAdmin": False,
        "isCreator": False,
        "isFirstLogin": False,
        "logOutEnable": True,
        "loginMethod": "sms",
        "wecomStatus": "non_wecom",
        "deployStatus": {"statusCode": 0, "statusMsg": "", "detailMsg": ""},
        "sso": {"domain": "", "domainModifiedTimes": 0},
    }
    if not acc_enc["phoneNumber"]:
        acc_enc["phoneNumber"] = ""
    if not uin:
        # 若旧账号有 uin 但不同号，不沿用旧 uin
        pass

    ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    written = []

    # 1) 主桌面端 ~/.workbuddy/auth/workbuddy-desktop.info（加密）
    os.makedirs(os.path.dirname(DESKTOP_LIVE_INFO), exist_ok=True)
    if os.path.isfile(DESKTOP_LIVE_INFO):
        bak = DESKTOP_LIVE_INFO + f".bak-linktool-{ts_tag}"
        try:
            shutil.copy2(DESKTOP_LIVE_INFO, bak)
        except Exception:
            pass
    doc = dict(old_live)
    doc["auth"] = auth_enc
    doc["account"] = acc_enc
    # accounts / allAccounts 列表同步把当前号放第一位并标 lastLogin
    old_accs = doc.get("accounts") if isinstance(doc.get("accounts"), list) else []
    new_list = [acc_enc]
    for a in old_accs:
        if isinstance(a, dict) and a.get("uid") and a.get("uid") != uid:
            a2 = dict(a)
            a2["lastLogin"] = False
            new_list.append(a2)
    doc["accounts"] = new_list
    if isinstance(doc.get("allAccounts"), list):
        old_all = [a for a in doc["allAccounts"] if isinstance(a, dict) and a.get("uid") != uid]
        for a in old_all:
            a["lastLogin"] = False
        doc["allAccounts"] = [acc_enc] + old_all
    _atomic_write_json(DESKTOP_LIVE_INFO, doc, mode=0o600)
    written.append(DESKTOP_LIVE_INFO)
    emit(f"已加密写入 WorkBuddy 桌面端登录文件: {DESKTOP_LIVE_INFO}")

    # 2) CodeBuddyExtension 的 auth 文件（该文件原本为明文，按它原有格式写明文，保持一致）
    if os.path.isfile(EXTENSION_LIVE_INFO):
        try:
            ext_old = _read_json(EXTENSION_LIVE_INFO) or {}
            ext_bak = EXTENSION_LIVE_INFO + f".bak-linktool-{ts_tag}"
            shutil.copy2(EXTENSION_LIVE_INFO, ext_bak)
            ext_auth = dict(ext_old.get("auth") or {})
            ext_auth.update({
                "accessToken": at, "refreshToken": rt, "tokenType": "Bearer",
                "domain": "www.codebuddy.cn", "expiresAt": exp_ms, "refreshExpiresAt": rt_exp_ms,
                "expiresIn": max(1, exp_ms // 1000 - now_s), "refreshExpiresIn": max(1, rt_exp_ms // 1000 - now_s),
                "lastRefreshTime": now_ms,
            })
            ext_acc = dict(ext_old.get("account") or {})
            ext_acc.update({"uid": uid, "nickname": nick, "phoneNumber": phone or (ext_acc.get("phoneNumber") or ""), "lastLogin": True})
            if uin:
                ext_acc["uin"] = uin
            ext_doc = dict(ext_old)
            ext_doc["auth"] = ext_auth
            ext_doc["account"] = ext_acc
            _atomic_write_json(EXTENSION_LIVE_INFO, ext_doc)
            written.append(EXTENSION_LIVE_INFO)
            emit(f"已同步扩展端登录文件: {EXTENSION_LIVE_INFO}")
        except Exception as e:
            emit(f"同步扩展端登录文件失败（不影响主桌面端）: {e}")

    if restart:
        restart_desktop_app(log=log)
    elif is_desktop_running():
        emit("提示：WorkBuddy 桌面端当前正在运行，若它稍后覆盖了登录文件或界面未刷新，重启桌面端即可生效。")
    return True, f"已写入桌面端登录（{nick}），共 {len(written)} 个文件", written


# ---------------------------------------------------------------------------
# DSH dsh-connect-workbuddy 插件 HTTP 与签名 cookie
# ---------------------------------------------------------------------------
_PLUGIN_LOCK = threading.Lock()
_PLUGIN_PORT_CACHE = {"port": None, "base": None, "ts": 0}


def _listening_tcp_ports():
    ports = []
    try:
        rc, so, _ = _run_hidden(["netstat", "-ano", "-p", "TCP"], timeout=8)
        for ln in so.splitlines():
            if "LISTENING" not in ln:
                continue
            parts = ln.split()
            if len(parts) < 2:
                continue
            loc = parts[1]
            if not (loc.startswith("127.0.0.1:") or loc.startswith("0.0.0.0:") or loc.startswith("[::]:") or loc.startswith("localhost:")):
                continue
            try:
                p = int(loc.rsplit(":", 1)[1])
                if 1024 <= p <= 65535 and p not in ports:
                    ports.append(p)
            except Exception:
                pass
    except Exception:
        pass
    return ports


def _probe_plugin_port(port, timeout=4.0):
    url = f"http://127.0.0.1:{port}{PLUGIN_BASE_PATH}/usage?region=cn"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status != 200:
                return None
            txt = r.read().decode("utf-8", "replace")
            try:
                j = json.loads(txt)
            except Exception:
                return None
            if isinstance(j, dict) and (isinstance(j.get("pool"), dict) or "accounts" in j) and ("accountId" in j or "accounts" in j or "status" in j):
                return port
    except Exception:
        return None
    return None


def find_plugin_server(force=False):
    with _PLUGIN_LOCK:
        now = time.time()
        if not force and _PLUGIN_PORT_CACHE["port"] and now - _PLUGIN_PORT_CACHE["ts"] < 120:
            # 快速复核缓存端口仍存活
            if _probe_plugin_port(_PLUGIN_PORT_CACHE["port"], timeout=5.0):
                return _PLUGIN_PORT_CACHE["port"]
        ports = _listening_tcp_ports()
        cached = _PLUGIN_PORT_CACHE.get("port")
        if cached and cached in ports and not force and now - _PLUGIN_PORT_CACHE["ts"] < 3600:
            # 缓存端口仍在监听：插件可能只是正忙，保留缓存端口，避免误全盘重扫
            _PLUGIN_PORT_CACHE["ts"] = now
            return cached
        # 优先当前已知 53064 或最近缓存端口
        preferred = []
        for p in (_PLUGIN_PORT_CACHE.get("port"), 53064, 53000, 3000, 8080):
            if p and p in ports and p not in preferred:
                preferred.append(p)
        ordered = preferred + [p for p in ports if p not in preferred]
        found = None
        with ThreadPoolExecutor(max_workers=24) as ex:
            for res in ex.map(_probe_plugin_port, ordered):
                if res:
                    found = res
                    break
        _PLUGIN_PORT_CACHE["port"] = found
        _PLUGIN_PORT_CACHE["ts"] = now
        return found


def _read_browser_session_secret():
    try:
        if not os.path.isfile(CRED_YAML):
            return None
        txt = open(CRED_YAML, encoding="utf-8").read()
        m = re.search(r"(?m)^\s{2}client-connection/browser-session:\s*\n(?:.*\n){1,8}?\s*secret:\s*['\"]?([A-Za-z0-9_\-=]+)['\"]?\s*$", txt)
        if m:
            return _b64u_dec(m.group(1))
        # 宽松匹配
        idx = txt.find("client-connection/browser-session:")
        if idx != -1:
            sub = txt[idx:idx + 500]
            m2 = re.search(r"secret:\s*['\"]?([A-Za-z0-9_\-=]+)['\"]?", sub)
            if m2:
                return _b64u_dec(m2.group(1))
    except Exception:
        pass
    return None


def mint_plugin_cookie(port):
    secret = _read_browser_session_secret()
    if not secret:
        return ""
    authority = f"127.0.0.1:{port}"
    cname = "dsh-auth-" + _b64u_enc(hashlib.sha256(authority.encode("utf-8")).digest())
    now_ms = int(time.time() * 1000)
    payload = {
        "version": 1,
        "deviceKind": "browser",
        "nonce": _b64u_enc(os.urandom(16)),
        "authority": authority,
        "issuedAt": now_ms,
        "expiresAt": now_ms + 3600 * 1000,
    }
    body = _b64u_enc(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64u_enc(hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest())
    return f"{cname}=v1.{body}.{sig}"


def plugin_request(method, path, body=None, params=None, timeout=30, auth=True):
    """
    调用本机 DSH dsh-connect-workbuddy HTTP 接口。
    path: 如 '/usage'（自动补 /plugins/dsh-connect-workbuddy 前缀）
    返回 (status, json_or_dict, raw_text)
    """
    port = find_plugin_server()
    if not port:
        return 0, {"error": "未检测到运行中的 DSH dsh-connect-workbuddy 插件服务"}, ""
    qs = ""
    if params:
        clean = {k: v for k, v in params.items() if v is not None}
        if clean:
            qs = "?" + urllib.parse.urlencode(clean)
    full_path = path if path.startswith("/plugins/") else (PLUGIN_BASE_PATH + (path if path.startswith("/") else "/" + path))
    url = f"http://127.0.0.1:{port}{full_path}{qs}"
    headers = {
        "Accept": "application/json",
        "Origin": f"http://127.0.0.1:{port}",
        "User-Agent": "wb-link-tool-bridge/1.0",
    }
    if auth:
        ck = mint_plugin_cookie(port)
        if ck:
            headers["Cookie"] = ck
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw), raw
            except Exception:
                return r.status, {"raw": raw}, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw), raw
        except Exception:
            return e.code, {"error": raw[:200]}, raw
    except Exception as e:
        if path == "/usage":
            _PLUGIN_PORT_CACHE["ts"] = 0  # 仅 usage 网络异常时才重扫端口，避免普通 4xx 触发全盘端口扫描
        return -1, {"error": str(e)}, ""


def dsh_rpc(endpoint, args=None, timeout=20):
    """
    调用 DSH 宿主 Typert RPC（HTTP unary /api/<ns>/<method>），走 settings/update 可立即更新内存 volatile 引用并落盘。
    返回 (ok: bool, value_or_error)
    """
    port = find_plugin_server()
    if not port:
        return False, "未检测到运行中的 DSH 服务"
    url = f"http://127.0.0.1:{port}/api/{endpoint}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Origin": f"http://127.0.0.1:{port}",
        "Cookie": mint_plugin_cookie(port),
        "User-Agent": "wb-link-tool-bridge/1.0",
    }
    body = {
        "type": "client-request",
        "rpcId": "wb-bridge-" + uuid.uuid4().hex[:12],
        "method": endpoint,
        "payload": {"args": args or {}},
    }
    req = urllib.request.Request(url, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
            res = j.get("result") or {}
            if res.get("ok"):
                return True, res.get("value")
            return False, res.get("error")
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:200]}"
    except Exception as e:
        return False, str(e)


def plugin_get_saved_account_id():
    """读取插件当前配置的账号选择（accounts.cn），不受 pool 临时轮换 rotatedAccountId 干扰。"""
    ok, val = dsh_rpc("settings/describe", {}, timeout=15)
    if ok and isinstance(val, dict):
        for row in val.get("namespaces") or []:
            if isinstance(row, dict) and row.get("ns") == "dsh-connect-workbuddy":
                acc = (row.get("value") or {}).get("accounts") or {}
                if isinstance(acc, dict):
                    return acc.get("cn")
    try:
        if os.path.isfile(CORDIS_PATCH):
            txt = open(CORDIS_PATCH, encoding="utf-8").read()
            m = re.search(r"- id:\s*dsh-connect-workbuddy\n\s+name:\s*dsh-connect-workbuddy\n\s+config:\n(?:.*\n)*?\s+accounts:\n\s+cn:\s*([A-Za-z0-9]+)", txt)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


def plugin_set_saved_account_id(aid):
    """通过 settings/update 立即切换插件国区当前选中账号（内存即时生效 + 持久化到 cordis.patch.yml）。"""
    ok, val = dsh_rpc("settings/update", {"ns": "dsh-connect-workbuddy", "patch": {"accounts": {"cn": aid}}}, timeout=20)
    if ok:
        return True, val
    st, j, _ = plugin_request("POST", "/__save", body={"field": "accounts", "value": {"cn": aid}}, timeout=20)
    if st == 200 and isinstance(j, dict) and j.get("ok") is not False:
        return True, j
    return False, f"{val}; /__save fallback HTTP {st}: {j}"


_POOL_PREF_KEYS = (
    "enabled", "cascadeGuard", "autoWaitForReset", "targetModelId", "memberAccountIds",
    "orderAccountIds", "creditFloor", "autoCheckin", "growthRedeem", "growthActivity",
    "growthTravel", "refreshCredentials",
)


def _clean_pool_prefs(raw_pool):
    raw_pool = raw_pool if isinstance(raw_pool, dict) else {}
    clean = {}
    for k in _POOL_PREF_KEYS:
        if k in raw_pool:
            clean[k] = raw_pool[k]
    if "probeInputTokens" in raw_pool:
        clean["probeInputTokens"] = raw_pool["probeInputTokens"]
    clean.setdefault("enabled", False)
    clean.setdefault("memberAccountIds", [])
    clean.setdefault("orderAccountIds", [])
    return clean


def plugin_get_usage():
    st, j, _ = plugin_request("GET", "/usage", params={"region": "cn"}, auth=False, timeout=15)
    return j if st == 200 and isinstance(j, dict) else None


def plugin_get_account_credits_map():
    """返回插件侧 {accountId: {"credits": float, "name": str}} 实时积分映射。"""
    st, j, _ = plugin_request("GET", "/account-credits", params={"region": "cn"}, auth=False, timeout=30)
    out = {}
    if st == 200 and isinstance(j, dict) and isinstance(j.get("accounts"), list):
        for a in j["accounts"]:
            if isinstance(a, dict) and a.get("id"):
                try:
                    cr = float(a["credits"]) if a.get("credits") is not None else None
                except Exception:
                    cr = None
                out[a["id"]] = {"credits": cr, "name": a.get("accountName") or ""}
    return out


def plugin_accounts_refresh(timeout=30, clear_dismissals=False):
    """
    刷新插件账号列表。
    clear_dismissals=False（默认，温和模式）：不触碰用户主动隐藏(.dismissed.json)的账号，
    仅等待插件 1 秒扫描缓存过期后重新读取 /usage 返回最新账号列表。
    clear_dismissals=True（完全重扫）：调用插件官方 /accounts/refresh（会清空全部 dismiss 记录，恢复被用户隐藏过的账号）。
    """
    if clear_dismissals:
        st, j, _ = plugin_request("POST", "/accounts/refresh", params={"region": "cn"}, body={}, timeout=timeout)
        return st == 200, j
    # 温和模式：readAll() 的 SCAN_SHARE_WINDOW_MS=1000ms 过期后自动重扫磁盘
    t0 = time.time()
    while time.time() - t0 < 1.15:
        time.sleep(0.2)
    u = plugin_get_usage()
    if u is not None:
        return True, {"accounts": u.get("accounts") or [], "dismissalsCleared": False}
    return False, {"error": "plugin offline"}


def _forget_dismissals_for_ids(account_ids):
    """只从 .dismissed.json 中移除指定 accountIds（不影响其他被用户隐藏的账号）。"""
    ids = {str(x) for x in (account_ids or []) if x}
    if not ids:
        return
    path = os.path.join(VAULT_CN_DIR, ".dismissed.json")
    d = _read_json(path)
    if not isinstance(d, dict) or not isinstance(d.get("accountIds"), list):
        return
    new_ids = [x for x in d["accountIds"] if x not in ids]
    if len(new_ids) == len(d["accountIds"]):
        return
    try:
        if not new_ids:
            os.remove(path)
        else:
            doc = dict(d)
            doc["accountIds"] = new_ids
            _atomic_write_json(path, doc, mode=0o600)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# DSH Vault 读写（owner="plugin" 让插件能自动续期 RT 与签到）
# ---------------------------------------------------------------------------
def _vault_files_map():
    """返回 {file_stem: {"path": fp, "data": dict, "uid": str, "owner": str, "uin": str, "stem": str}}（以真实文件名为主键）"""
    out = {}
    for fp in sorted(glob.glob(os.path.join(VAULT_CN_DIR, "*.json"))):
        bn = os.path.basename(fp)
        if bn.startswith(".") or not bn.endswith(".json"):
            continue
        stem = os.path.splitext(bn)[0]
        if len(stem) != 24:
            continue
        d = _read_json(fp)
        if not isinstance(d, dict) or not isinstance(d.get("auth"), dict):
            continue
        acc = d.get("account") or {}
        owner = d.get("owner") or ("plugin" if d.get("refreshedFrom") else "desktop")
        out[stem] = {
            "path": fp, "data": d, "uid": str(acc.get("uid") or ""),
            "owner": owner, "uin": str(acc.get("uin") or ""), "stem": stem,
        }
    return out


def _to_s(v, default=0):
    try:
        iv = int(v or 0)
        if iv <= 0:
            return default
        return iv // 1000 if iv > 10 ** 11 else iv
    except Exception:
        return default


def _normalize_account(a):
    """兼容 run_batch 结果（_at/_rt）、统一记录（tokens 列表）、wb-switch item（access_token）三种输入。"""
    a = a or {}
    now_ms = int(time.time() * 1000)
    at = a.get("at") or a.get("_at") or a.get("access_token") or ""
    rt = a.get("rt") or a.get("_rt") or a.get("refresh_token") or ""
    exp_ms = int(a.get("exp_ms") or 0)
    toks = a.get("tokens") or []
    if (not at or not rt) and toks:
        valid = [t for t in toks if t.get("at")]
        valid.sort(key=lambda t: (1 if (t.get("rt") and (t.get("exp_ms") or 0) > now_ms) else 0, t.get("ts") or 0, t.get("exp_ms") or 0), reverse=True)
        if valid:
            if not at:
                at = valid[0].get("at") or ""
                exp_ms = exp_ms or int(valid[0].get("exp_ms") or 0)
            if not rt:
                # 仅当找到与 at 配对或更新的 rt 时补充
                for t in valid:
                    if t.get("rt") and (t.get("at") == at or (t.get("ts") or 0) >= (exp_ms - 31 * 86400 * 1000)):
                        rt = t["rt"]
                        break
                if not rt and valid[0].get("rt"):
                    rt = valid[0]["rt"]
    if not exp_ms and at:
        exp_ms = int(decode_jwt(at).get("exp") or 0) * 1000
    atp = decode_jwt(at) if at else {}
    rtp = decode_jwt(rt) if rt else {}
    uid = str(a.get("uid") or atp.get("sub") or "")
    uin = str(a.get("uin") or "")
    if not uin and isinstance(a.get("profile_raw"), dict):
        uin = str(a["profile_raw"].get("uin") or "")
    if "*" in uin:
        uin = ""
    phone = a.get("phone") or (a.get("profile_raw") or {}).get("phoneNumber") or ""
    if not phone and isinstance(atp.get("phone_number"), str) and "*" not in atp["phone_number"]:
        phone = atp["phone_number"]
    out = dict(a)
    out.update({
        "uid": uid, "at": at, "rt": rt, "nickname": a.get("nickname") or "", "phone": phone, "uin": uin,
        "domain": a.get("domain") or DEFAULT_DOMAIN, "exp_ms": exp_ms,
        "rt_exp_ms": int(a.get("rt_exp_ms") or 0) or int(rtp.get("exp") or 0) * 1000,
        "enterprise_id": a.get("enterprise_id") or a.get("enterpriseId") or "",
        "enterprise_name": a.get("enterprise_name") or a.get("enterpriseName") or "",
    })
    return out


def upsert_vault_account(account, owner="plugin", log=None, preserve_fresher=True):
    """
    写入/更新一个账号到插件 vault（国区 cn）。
    自动复用该 uid 已有的 accountId，清理同 uid 的重复 vault 文件（移入备份目录）。
    account 字段：uid, at, rt, nickname, phone, uin, domain, exp_ms, rt_exp_ms, enterprise_id
    返回 (account_id, written_bool, note)
    """
    account = _normalize_account(account)
    at = account.get("at") or account.get("access_token") or ""
    rt = account.get("rt") or account.get("refresh_token") or ""
    atp = decode_jwt(at)
    uid = str(account.get("uid") or atp.get("sub") or "")
    if not uid or not at.startswith("ey"):
        return "", False, "缺少 uid 或有效 access_token"

    vmap = _vault_files_map()
    same_uid = [v for v in vmap.values() if v["uid"] == uid]
    uin = str(account.get("uin") or "")
    if not uin:
        for v in same_uid:
            if v["uin"]:
                uin = v["uin"]
                break

    # 插件的账号 ID 恒等于 workbuddyAccountId(credential) = sha256("workbuddy\0"+(uin or uid))[:24]，
    # 文件名必须与插件内部 id 一致，否则切换 accounts.cn 时插件按内部 id 查找会找不到。
    target_aid = plugin_account_id(uid=uid, uin=uin, nickname=account.get("nickname") or "")

    now_ms = int(time.time() * 1000)
    now_s = now_ms // 1000
    exp_s = _to_s(account.get("exp_ms")) or int(atp.get("exp") or (now_s + 2419200))
    rt_exp_s = _to_s(account.get("rt_exp_ms")) or int(decode_jwt(rt).get("exp") or (now_s + 2591999))

    # 若已存在的插件自有凭证比本次写入的 token 更新且未过期，则保留它的 AT/RT（避免覆盖插件刚续期的新 RT）
    final_at, final_rt, final_exp, final_rt_exp = at, rt, exp_s, rt_exp_s
    if preserve_fresher:
        for v in same_uid:
            old_a = v["data"].get("auth") or {}
            old_at = old_a.get("accessToken") or ""
            old_rt = old_a.get("refreshToken") or ""
            old_exp = _to_s(old_a.get("expiresAt"))
            old_lrt = _to_s(old_a.get("lastRefreshTime")) * 1000
            new_iat = int(atp.get("iat") or 0) * 1000
            if (old_at.startswith("ey") and old_exp > now_s + 300 and old_lrt > new_iat + 60_000):
                # 只有当调用方明确带来更新的 token 时才覆盖
                final_at = old_at
                final_rt = old_rt or rt
                final_exp = old_exp
                final_rt_exp = _to_s(old_a.get("refreshExpiresAt")) or rt_exp_s
                break

    # 找 domain：vault 用插件认的国区域名
    dom = account.get("domain") or DEFAULT_DOMAIN
    if not dom or not isinstance(dom, str):
        dom = DEFAULT_DOMAIN

    nick = account.get("nickname") or atp.get("preferred_username") or uid[:8]
    auth_doc = {
        "accessToken": final_at,
        "refreshToken": final_rt or "",
        "expiresAt": int(final_exp),
        "domain": dom,
        "lastRefreshTime": now_s,
    }
    if final_rt_exp:
        auth_doc["refreshExpiresAt"] = int(final_rt_exp)
    acc_doc = {"uid": uid}
    if account.get("enterprise_id"):
        acc_doc["enterpriseId"] = account["enterprise_id"]
    if nick:
        acc_doc["nickname"] = nick
    if uin:
        acc_doc["uin"] = uin

    doc = {
        "version": 1,
        "accountId": target_aid,
        "refreshedAtMs": now_ms,
        "owner": owner,
        "auth": auth_doc,
        "account": acc_doc,
    }
    # 若旧文件已有 lastRefreshTime 且保留了旧 token，沿用旧 lastRefreshTime
    if final_at != at and same_uid:
        for v in same_uid:
            if (v["data"].get("auth") or {}).get("accessToken") == final_at:
                lrt = _to_s((v["data"]["auth"]).get("lastRefreshTime"))
                if lrt:
                    auth_doc["lastRefreshTime"] = lrt
                break

    target_path = os.path.join(VAULT_CN_DIR, f"{target_aid}.json")
    _atomic_write_json(target_path, doc, mode=0o600)

    # 清理同 uid 的其他重复文件（移入 vault 根目录下的备份子目录，可恢复）
    moved = 0
    if same_uid:
        bak_dir = os.path.join(VAULT_ROOT, "_linktool_dedup_backup")
        for v in same_uid:
            vp = v["path"]
            if os.path.normpath(vp) != os.path.normpath(target_path) and os.path.isfile(vp):
                try:
                    os.makedirs(bak_dir, exist_ok=True)
                    dst_bak = os.path.join(bak_dir, f"{int(time.time()*1000)}_{os.path.basename(vp)}")
                    shutil.move(vp, dst_bak)
                    moved += 1
                except Exception:
                    pass

    # 仅解除本账号的 dismiss 屏蔽（保留其他被用户隐藏的账号不受影响）
    _forget_dismissals_for_ids([target_aid])
    note = "已写入插件 vault"
    if moved:
        note += f"（清理 {moved} 个重复文件）"
    if log:
        log(f"[插件Vault] {nick}（uid={uid[:8]}…）accountId={target_aid} owner={owner} {note}")
    return target_aid, True, note


def write_vault_for_items(accounts, log=None, add_to_pool=False, enable_pool=None):
    """
    批量把账号写入插件 vault（owner=plugin）并触发插件重扫；
    add_to_pool=True 时把这些 accountId 加入插件号池轮询成员（同时确保号池开启，若 enable_pool 未显式指定则保持原开关/默认开）。
    返回 dict 汇总。
    """
    account_ids = []
    written = 0
    for a in accounts:
        aid, ok, _ = upsert_vault_account(a, owner="plugin", log=log)
        if ok and aid:
            written += 1
            if aid not in account_ids:
                account_ids.append(aid)

    # 温和刷新插件账号列表（不清空用户其他 dismiss 记录）
    ok_ref, ref_res = plugin_accounts_refresh(timeout=15, clear_dismissals=False)
    plugin_accounts = (ref_res.get("accounts") or []) if isinstance(ref_res, dict) else []
    plugin_ids_present = {str(a.get("id")) for a in plugin_accounts if isinstance(a, dict) and a.get("id")}
    missing = [aid for aid in account_ids if aid not in plugin_ids_present]
    # 若插件在线且有遗漏（例如扫描延迟），再补一次完全重扫
    if find_plugin_server() and missing:
        ok_ref2, ref_res2 = plugin_accounts_refresh(timeout=30, clear_dismissals=True)
        if ok_ref2 and isinstance(ref_res2, dict) and isinstance(ref_res2.get("accounts"), list):
            plugin_accounts = ref_res2["accounts"]
            plugin_ids_present = {str(a.get("id")) for a in plugin_accounts if isinstance(a, dict) and a.get("id")}
            missing = [aid for aid in account_ids if aid not in plugin_ids_present]
    # 若插件 HTTP 不在线，直接按本地 vault 文件视为写入成功（插件下次启动/定时扫描会读到）
    plugin_online = find_plugin_server() is not None

    pool_summary = {}
    if add_to_pool and account_ids and plugin_online:
        pool_summary = plugin_update_pool_members(add_ids=account_ids, enable_pool=enable_pool, log=log)

    return {
        "written": written,
        "account_ids": account_ids,
        "plugin_online": plugin_online,
        "plugin_accounts_total": len(plugin_accounts) if plugin_online else None,
        "plugin_matched_count": sum(1 for aid in account_ids if aid in plugin_ids_present),
        "missing_in_plugin": missing,
        "rescan_ok": ok_ref,
        "pool": pool_summary,
    }


def plugin_update_pool_members(add_ids=None, remove_ids=None, enable_pool=None, order_ids=None, log=None):
    add_ids = [x for x in (add_ids or []) if x]
    remove_ids = set(remove_ids or [])
    usage = plugin_get_usage()
    cur_pool = (usage or {}).get("pool") or {}
    prefs = _clean_pool_prefs(cur_pool)

    members = []
    for x in (prefs.get("memberAccountIds") or []) + (cur_pool.get("memberAccountIds") or []):
        if isinstance(x, str) and x and x not in members and x not in remove_ids:
            members.append(x)
    for aid in add_ids:
        if aid not in members:
            members.append(aid)

    order = []
    for x in (prefs.get("orderAccountIds") or []):
        if isinstance(x, str) and x in members and x not in order:
            order.append(x)
    for x in (order_ids or add_ids or []):
        if isinstance(x, str) and x in members and x not in order:
            order.append(x)
    for x in members:
        if x not in order:
            order.append(x)

    prefs["memberAccountIds"] = members
    prefs["orderAccountIds"] = order
    if enable_pool is not None:
        prefs["enabled"] = bool(enable_pool)

    # 用 settings/update 更新 regions.cn.pool（mergeLayers 保留 regions.cn 其它字段与 pool 内未列出的键），即时生效
    ok, val = dsh_rpc("settings/update", {"ns": "dsh-connect-workbuddy", "patch": {"regions": {"cn": {"pool": prefs}}}}, timeout=25)
    st = 200 if ok else 500
    j = val if isinstance(val, dict) else {"resp": val}
    if not ok:
        st2, j2, _ = plugin_request("POST", "/__save", body={
            "field": "regions", "value": {"cn": {"pool": prefs}}
        }, timeout=20)
        st = st2
        j = j2 if isinstance(j2, dict) else {"resp": j2}
        ok = st2 == 200 and isinstance(j2, dict) and j2.get("ok") is not False
    if log:
        if ok:
            log(f"[插件号池] 已保存轮询成员 {len(members)} 个，号池开关 enabled={prefs.get('enabled')}（本次新增 {len(add_ids)}）")
        else:
            log(f"[插件号池] 保存轮询成员失败 HTTP {st}: {json.dumps(j, ensure_ascii=False)[:200]}")
    return {"ok": ok, "count": len(members), "member_ids": members, "enabled": prefs.get("enabled"), "status": st, "resp": j}


def plugin_pool_remove_account(uid, from_plugin=False):
    """
    默认 from_plugin=False：只把账号移出插件「号池轮询成员」（不删除插件账号列表与 vault 凭证）。
    from_plugin=True：调用插件 /pool?action=remove 彻底从插件移除该账号（会删 vault 文件并加入 dismiss，慎用）。
    """
    aid = None
    vmap = _vault_files_map()
    for stem, v in vmap.items():
        if v["uid"] == uid:
            # 优先匹配文件名 stem 与 canonical 一致者
            canon = plugin_account_id(uid=v["uid"], uin=v["uin"], nickname="")
            if stem == canon:
                aid = stem
                break
            if not aid:
                aid = stem
    if not aid:
        return False, "该账号不在插件 vault 中"
    if from_plugin:
        st, j, _ = plugin_request("POST", "/pool", params={"region": "cn", "action": "remove", "accountId": aid}, body={}, timeout=20)
        res = plugin_update_pool_members(remove_ids=[aid], log=None)
        ok = res.get("ok") and (st == 200)
        return ok, f"已从插件彻底移除 {aid}（成员数 {res.get('count')}）"
    res = plugin_update_pool_members(remove_ids=[aid], log=None)
    ok = bool(res.get("ok"))
    return ok, f"已移出号池轮询成员（保留插件账号列表），剩余成员 {res.get('count')} 个"


def plugin_switch_current(account, log=None):
    """
    把指定账号设为插件当前使用账号（accounts.cn = accountId），并确保它在 vault 中有效、未被 dismiss。
    account: dict（uid, at, rt, nickname, uin...）
    """
    aid, ok, note = upsert_vault_account(account, owner="plugin", log=log)
    if not ok:
        return False, note

    # 确保插件在线列表里已经出现该 accountId（readAll 1 秒缓存后自动读到）
    if find_plugin_server():
        present = False
        for attempt in range(4):
            u = plugin_get_usage() or {}
            ids = {str(a.get("id")) for a in (u.get("accounts") or []) if isinstance(a, dict) and a.get("id")}
            if aid in ids:
                present = True
                break
            time.sleep(1.0)
        if not present:
            ok_ref, ref_res = plugin_accounts_refresh(timeout=25, clear_dismissals=True)
            if ok_ref and isinstance(ref_res, dict) and isinstance(ref_res.get("accounts"), list):
                ids = {str(a.get("id")) for a in ref_res["accounts"] if isinstance(a, dict) and a.get("id")}
                present = aid in ids
        if not present:
            return False, f"插件账号列表未收录 accountId={aid}，无法切换"

    ok_s, info = plugin_set_saved_account_id(aid)
    if not ok_s:
        return False, f"切换插件当前账号失败: {str(info)[:180]}"

    time.sleep(0.8)
    saved_now = plugin_get_saved_account_id()
    u = plugin_get_usage() or {}
    cur_id = u.get("accountId")
    cur_name = u.get("accountName")
    sel_ids = {str(a.get("id")) for a in (u.get("accounts") or []) if isinstance(a, dict) and a.get("selected")}
    saved_match = (saved_now == aid)
    runtime_match = (aid in sel_ids) or (cur_id == aid)
    if saved_match and runtime_match:
        msg = f"已切换 DSH 插件当前账号为 {account.get('nickname') or cur_name or aid}（accountId={aid}，当前生效={cur_id}，已验证选中）"
    elif saved_match:
        pool_on = bool((u.get("pool") or {}).get("enabled"))
        reason = "号池按积分策略轮换" if pool_on else "插件最近一次池轮换的运行时缓存"
        msg = f"已切换 DSH 插件当前保存账号（accounts.cn={aid}）为 {account.get('nickname') or aid[:8]}；插件界面当前显示号仍为 {cur_name}（{cur_id}），来自{reason}，下一次池外请求/关闭号池即按新保存账号生效"
    else:
        msg = f"已提交切换请求（accountId={aid}），但插件保存的 accounts.cn 仍为 {saved_now}"
        if log:
            log(msg)
        return False, msg
    if log:
        log(msg)
    return True, msg


def plugin_checkin(account_id=None, timeout=120):
    """调用插件自带签到接口 POST /pool?action=checkin（account_id 指定单个或空为全部池成员）。"""
    params = {"region": "cn", "action": "checkin"}
    body = {"accountId": account_id} if account_id else {}
    st, j, _ = plugin_request("POST", "/pool", params=params, body=body, timeout=timeout)
    return st == 200, j


# ---------------------------------------------------------------------------
# 多生态账号汇总与同步
# ---------------------------------------------------------------------------
def _tokens_from_vault():
    out = []
    for aid, v in _vault_files_map().items():
        d = v["data"]
        a = d.get("auth") or {}
        acc = d.get("account") or {}
        at = a.get("accessToken") or ""
        if not isinstance(at, str) or not at.startswith("ey"):
            continue
        atp = decode_jwt(at)
        lrt_ms = _to_s(a.get("lastRefreshTime")) * 1000
        ts = int(d.get("refreshedAtMs") or 0) or lrt_ms or int(atp.get("iat") or 0) * 1000
        out.append({
            "uid": str(acc.get("uid") or atp.get("sub") or ""),
            "nickname": acc.get("nickname") or atp.get("preferred_username") or "",
            "phone": "",
            "uin": str(acc.get("uin") or ""),
            "domain": a.get("domain") or DEFAULT_DOMAIN,
            "enterprise_id": acc.get("enterpriseId") or "",
            "enterprise_name": "",
            "at": at,
            "rt": a.get("refreshToken") or "",
            "exp_ms": _to_s(a.get("expiresAt")) * 1000 or int(atp.get("exp") or 0) * 1000,
            "ts": ts,
            "src_label": f"DSH号池({v['owner']})" if v["owner"] != "plugin" else "DSH号池(自有)",
            "raw_owner": v["owner"],
            "account_id": aid,
        })
    return out


def _tokens_from_wbswitch():
    out = []
    db = _read_json(WB_DB_FILE)
    if not isinstance(db, list):
        return out
    for r in db:
        if not isinstance(r, dict):
            continue
        ar = r.get("auth_raw") or {}
        pr = r.get("profile_raw") or {}
        at = r.get("access_token") or ar.get("accessToken") or ""
        if not isinstance(at, str) or not at.startswith("ey"):
            continue
        atp = decode_jwt(at)
        uid = str(r.get("uid") or pr.get("uid") or atp.get("sub") or "")
        uin = str(pr.get("uin") or "")
        if uin.endswith("****") or "*" in uin:
            uin = ""
        try:
            exp_ms = int(r.get("expiresAt") or 0) or int(atp.get("exp") or 0) * 1000
            ts = int(r.get("refreshedAt") or r.get("createdAt") or 0) or int(atp.get("iat") or 0) * 1000
        except Exception:
            exp_ms, ts = int(atp.get("exp") or 0) * 1000, int(atp.get("iat") or 0) * 1000
        out.append({
            "uid": uid,
            "nickname": r.get("nickname") or pr.get("nickname") or "",
            "phone": pr.get("phoneNumber") or "",
            "uin": uin,
            "domain": r.get("domain") or ar.get("domain") or DEFAULT_DOMAIN,
            "enterprise_id": r.get("enterpriseId") or pr.get("enterpriseId") or "",
            "enterprise_name": r.get("enterpriseName") or pr.get("enterpriseName") or "",
            "at": at,
            "rt": r.get("refresh_token") or ar.get("refreshToken") or "",
            "exp_ms": exp_ms,
            "ts": ts,
            "src_label": "wb-switch",
            "wbswitch_id": r.get("id"),
        })
    return out


def collect_unified_records(include_desktop_history=True):
    """
    从 wb-switch、插件 vault、WorkBuddy 桌面端（解密）、工具输出汇总按 uid 合并的账号列表。
    每项含 tokens 候选（按新鲜度降序）、nickname/phone/uin/sources。
    """
    raw = []
    for x in _tokens_from_wbswitch():
        raw.append(x)
    for x in _tokens_from_vault():
        raw.append(x)

    desktop = read_desktop_accounts(include_history=include_desktop_history)
    for d in desktop:
        for t in d.get("tokens") or []:
            raw.append({
                "uid": d["uid"], "nickname": d.get("nickname") or "",
                "phone": d.get("phone") or "", "uin": d.get("uin") or "",
                "domain": d.get("domain") or DEFAULT_DOMAIN,
                "enterprise_id": "", "enterprise_name": "",
                "at": t["at"], "rt": t.get("rt") or "",
                "exp_ms": t.get("exp_ms") or 0, "ts": t.get("ts") or 0,
                "src_label": t.get("src") or "桌面端",
            })

    # 工具输出目录（仅在 OUT_DIR 存在时）
    scan_dirs = []
    for d in (os.path.join(HOME, ".wb-link-tool", "输出"), OUT_DIR, os.path.join(HOME, ".wb-link-tool", "output"),
              os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")):
        if d and os.path.isdir(d) and d not in scan_dirs:
            scan_dirs.append(d)
    for folder in scan_dirs:
        if not os.path.isdir(folder):
            continue
        for fp in sorted(glob.glob(os.path.join(folder, "*.json"))):
            bn = os.path.basename(fp)
            if bn.startswith("账号积分与签到统计"):
                continue
            if not (bn.startswith("wb_") or "导入" in bn):
                continue
            obj = _read_json(fp)
            items = obj if isinstance(obj, list) else ([obj] if isinstance(obj, dict) else [])
            for r in items:
                if not isinstance(r, dict):
                    continue
                pr = r.get("profile_raw") or {}
                ar = r.get("auth_raw") or {}
                at = r.get("access_token") or ar.get("accessToken") or ""
                if not isinstance(at, str) or not at.startswith("ey"):
                    continue
                atp = decode_jwt(at)
                uid = str(r.get("uid") or pr.get("uid") or atp.get("sub") or "")
                if not uid:
                    continue
                try:
                    ts = int(r.get("refreshedAt") or r.get("createdAt") or 0) or int(os.path.getmtime(fp) * 1000)
                except Exception:
                    ts = int(atp.get("iat") or 0) * 1000
                src_phone = (r.get("_source") or {}).get("phone") if isinstance(r.get("_source"), dict) else ""
                raw.append({
                    "uid": uid, "nickname": r.get("nickname") or pr.get("nickname") or "",
                    "phone": pr.get("phoneNumber") or src_phone or "",
                    "uin": str(pr.get("uin") or ""),
                    "domain": r.get("domain") or ar.get("domain") or DEFAULT_DOMAIN,
                    "enterprise_id": r.get("enterpriseId") or "", "enterprise_name": r.get("enterpriseName") or "",
                    "at": at, "rt": r.get("refresh_token") or ar.get("refreshToken") or "",
                    "exp_ms": int(r.get("expiresAt") or int(atp.get("exp") or 0) * 1000), "ts": ts,
                    "src_label": "工具输出",
                })

    # 后台手动导入库 POOL_EXTRA_FILE
    extra = _read_json(POOL_EXTRA_FILE)
    if isinstance(extra, list):
        for r in extra:
            if not isinstance(r, dict):
                continue
            at = r.get("access_token") or ""
            if not isinstance(at, str) or not at.startswith("ey"):
                continue
            atp = decode_jwt(at)
            uid = str(r.get("uid") or atp.get("sub") or "")
            if not uid:
                continue
            raw.append({
                "uid": uid, "nickname": r.get("nickname") or "", "phone": r.get("phone") or "",
                "uin": r.get("uin") or "", "domain": r.get("domain") or DEFAULT_DOMAIN,
                "enterprise_id": r.get("enterprise_id") or "", "enterprise_name": r.get("enterprise_name") or "",
                "at": at, "rt": r.get("refresh_token") or "",
                "exp_ms": int(atp.get("exp") or 0) * 1000, "ts": int(r.get("ts") or 0),
                "src_label": "后台导入",
            })

    by_uid = {}
    for x in raw:
        uid = x.get("uid")
        if not uid or not x.get("at"):
            continue
        if uid not in by_uid:
            by_uid[uid] = {
                "uid": uid, "nickname": x.get("nickname") or "", "phone": x.get("phone") or "",
                "uin": x.get("uin") or "", "domain": x.get("domain") or DEFAULT_DOMAIN,
                "enterprise_id": x.get("enterprise_id") or "", "enterprise_name": x.get("enterprise_name") or "",
                "sources": [], "_nicks": [], "_toks": {},
            }
        e = by_uid[uid]
        lbl = x.get("src_label") or "其他"
        short_src = lbl.split("(")[0] if lbl.startswith("DSH号池") else lbl
        if short_src not in e["sources"]:
            e["sources"].append(short_src)
        if not e["uin"] and x.get("uin"):
            e["uin"] = x["uin"]
        if not e["phone"] and x.get("phone"):
            e["phone"] = x["phone"]
        if not e["enterprise_id"] and x.get("enterprise_id"):
            e["enterprise_id"] = x["enterprise_id"]
            e["enterprise_name"] = x.get("enterprise_name") or ""
        nk = x.get("nickname") or ""
        if nk and nk not in ("-",) and not (nk.startswith("{")):
            prio = 5 if ("****" not in nk and not re.match(r"^\d{6,}$", nk)) else 3
            if re.match(r"^1\d{10}$", nk) or "*" in nk:
                prio = 2
            e["_nicks"].append((prio, x.get("ts") or 0, nk))
        at = x["at"]
        if at not in e["_toks"]:
            e["_toks"][at] = {
                "at": at, "rt": x.get("rt") or "", "ts": x.get("ts") or 0,
                "exp_ms": x.get("exp_ms") or 0, "src": lbl,
                "domain": x.get("domain") or DEFAULT_DOMAIN,
            }
        else:
            old = e["_toks"][at]
            if x.get("rt") and not old["rt"]:
                old["rt"] = x["rt"]
            old["ts"] = max(old["ts"], x.get("ts") or 0)

    out = []
    for uid, e in by_uid.items():
        toks = sorted(e["_toks"].values(), key=lambda t: (t.get("ts") or 0, t.get("exp_ms") or 0, 1 if t.get("rt") else 0), reverse=True)
        nicks = sorted(e["_nicks"], key=lambda v: (v[0], v[1]), reverse=True)
        nick = nicks[0][2] if nicks else (e["phone"] or uid[:8])
        e["nickname"] = nick
        e["tokens"] = toks[:5]
        e["at"] = toks[0]["at"] if toks else ""
        e["rt"] = toks[0].get("rt") or "" if toks else ""
        e["exp_ms"] = toks[0].get("exp_ms") or 0 if toks else 0
        del e["_nicks"]
        del e["_toks"]
        out.append(e)
    out.sort(key=lambda a: a.get("nickname") or "")
    return out


def merge_accounts_into_wbswitch(accounts, log=None):
    """把统一记录合并写入 wb-switch accounts.json（按 uid 去重，保留已有 id/createdAt）。"""
    os.makedirs(WB_BACKUP_DIR, exist_ok=True)
    existing = _read_json(WB_DB_FILE)
    if not isinstance(existing, list):
        existing = []
    if existing:
        try:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            shutil.copy2(WB_DB_FILE, os.path.join(WB_BACKUP_DIR, f"accounts.bridge-backup.{ts}.json"))
        except Exception:
            pass

    by_uid = {str(x.get("uid")): x for x in existing if isinstance(x, dict) and x.get("uid")}
    added = updated = 0
    for a in accounts:
        a = _normalize_account(a)
        uid = a.get("uid")
        at = a.get("at") or (a.get("tokens")[0]["at"] if a.get("tokens") else "")
        rt = a.get("rt") or (a.get("tokens")[0].get("rt") if a.get("tokens") else "")
        if not uid or not at:
            continue
        atp = decode_jwt(at)
        exp_ms = int(a.get("exp_ms") or 0) or int(atp.get("exp") or 0) * 1000
        now_ms = int(time.time() * 1000)
        iat_ms = int(atp.get("iat") or 0) * 1000 or now_ms
        dom = a.get("domain") or DEFAULT_DOMAIN
        nick = a.get("nickname") or atp.get("preferred_username") or uid[:8]
        phone = a.get("phone") or ""
        uin = a.get("uin") or ""
        rt_exp_ms = (int(decode_jwt(rt).get("exp") or 0) * 1000) if rt else 0
        item = {
            "id": str(uuid.uuid4()), "uid": uid, "nickname": nick, "email": None,
            "enterpriseName": a.get("enterprise_name") or None, "enterpriseId": a.get("enterprise_id") or None,
            "access_token": at, "refresh_token": rt or "", "token_type": "Bearer", "domain": dom,
            "expiresAt": exp_ms, "refreshExpiresAt": rt_exp_ms,
            "auth_raw": {
                "accessToken": at, "refreshToken": rt or "", "tokenType": "Bearer", "domain": dom,
                "expiresIn": max(1, exp_ms // 1000 - now_ms // 1000),
            },
            "profile_raw": {"uid": uid, "nickname": nick, "uin": uin, "phoneNumber": phone, "type": "personal"},
            "createdAt": now_ms, "variant": "cn", "refreshedAt": iat_ms, "credentials_encrypted": False,
        }
        if uid in by_uid:
            old = by_uid[uid]
            item["id"] = old.get("id") or item["id"]
            item["createdAt"] = old.get("createdAt") or item["createdAt"]
            # 保留库内已有更新的 refreshedAt（若旧记录来自更新的登录会话）
            try:
                old_ra = int(old.get("refreshedAt") or 0)
                if old_ra and old_ra <= now_ms and (item["access_token"] == (old.get("access_token") or "") or old_ra > iat_ms):
                    item["refreshedAt"] = max(old_ra, iat_ms) if item["access_token"] == (old.get("access_token") or "") else old_ra
            except Exception:
                pass
            # 如果旧库里已有未过期的更新 AT，则保留旧 AT 及其配对 RT，避免拉取旧历史 token 覆盖新登录态
            try:
                old_exp = int(old.get("expiresAt") or 0)
            except Exception:
                old_exp = 0
            old_at_cur = old.get("access_token") or ""
            if old_at_cur.startswith("ey") and old_exp > exp_ms and old_exp > now_ms:
                item["access_token"] = old_at_cur
                item["expiresAt"] = old_exp
                item["auth_raw"]["accessToken"] = old_at_cur
                item["auth_raw"]["expiresIn"] = max(1, old_exp // 1000 - now_ms // 1000)
                if old.get("refresh_token"):
                    item["refresh_token"] = old["refresh_token"]
                    item["auth_raw"]["refreshToken"] = old["refresh_token"]
                    item["refreshExpiresAt"] = old.get("refreshExpiresAt") or item["refreshExpiresAt"]
            # 不降级昵称/手机号
            if not item["nickname"] or item["nickname"] in ("-", uid[:8]):
                item["nickname"] = old.get("nickname") or item["nickname"]
            if not item["profile_raw"]["phoneNumber"] and (old.get("profile_raw") or {}).get("phoneNumber"):
                item["profile_raw"]["phoneNumber"] = old["profile_raw"]["phoneNumber"]
            if not item["refresh_token"] and old.get("refresh_token"):
                item["refresh_token"] = old["refresh_token"]
                item["auth_raw"]["refreshToken"] = old["refresh_token"]
            by_uid[uid].update(item)
            updated += 1
        else:
            by_uid[uid] = item
            existing.insert(0, item)
            added += 1
    # 去重保持顺序
    seen, final = set(), []
    for x in existing:
        u = x.get("uid") if isinstance(x, dict) else None
        if not u:
            continue
        if u in seen:
            continue
        seen.add(u)
        if u in by_uid:
            final.append(by_uid[u])
    _atomic_write_json(WB_DB_FILE, final)
    if log:
        log(f"[wb-switch] 已合并写入 accounts.json：更新 {updated} 个、新增 {added} 个，当前共 {len(final)} 个")
    return added, updated


def sync_credits_to_wbswitch(results):
    """
    把工具实测的实时积分/签到状态回写到 wb-switch 的积分快照与自动签到日志，
    使 wb-switch 界面显示的积分与工具保持一致。
    results: run_batch 结果列表（含 uid, nickname, credits, today_checked_in, ck_action, usable）
    """
    if not results:
        return False, "无结果可同步"
    now_ms = int(time.time() * 1000)
    snaps = _read_json(WB_CRED_SNAP_FILE)
    if not isinstance(snaps, list):
        snaps = []
    # 只替换本次实测到积分的账号的最新快照，其余保留历史曲线
    new_points = []
    for r in results:
        if r.get("usable") and r.get("credits") is not None:
            try:
                cr = float(r["credits"])
            except Exception:
                continue
            new_points.append({
                "accountId": r.get("uid"), "accountName": r.get("nickname") or "",
                "remaining": cr, "total": cr, "ts": now_ms, "variant": "cn",
            })
    if new_points:
        # 按 accountId 替换该账号最近一次快照（若很近），否则追加，保持曲线连续
        by_acc = {}
        for s in snaps:
            by_acc.setdefault(s.get("accountId"), []).append(s)
        replaced_ids = {p["accountId"] for p in new_points}
        new_set = {p["accountId"]: p for p in new_points}
        merged = []
        for s in snaps:
            aid = s.get("accountId")
            if aid in replaced_ids:
                # 同一账号只保留新快照（外加历史非今日的用于曲线）
                p = new_set.pop(aid, None)
                if p is not None:
                    merged.append(p)
                    new_set[aid] = p  # 避免后续重复追加
                    replaced_ids.discard(aid)
                continue
            merged.append(s)
        for p in new_points:
            # 若已经在 merged 中追加过就不再追加
            if not any(m.get("accountId") == p["accountId"] and m.get("ts") == p["ts"] for m in merged):
                merged.append(p)
        merged.sort(key=lambda s: s.get("ts") or 0)
        merged = merged[-3000:]
        try:
            _atomic_write_json(WB_CRED_SNAP_FILE, merged)
        except Exception as e:
            return False, f"写入积分快照失败: {e}"

    # 签到日志（wb-switch auto_checkin_logs.json）
    ck_logs = _read_json(WB_AUTO_CK_LOG_FILE)
    if not isinstance(ck_logs, list):
        ck_logs = []
    added_logs = 0
    for r in results:
        if r.get("ck_action") in ("checked", "already"):
            r_ts = int(r.get("checked_at_ms") or now_ms)
            nick = r.get("nickname") or ""
            email = nick if re.match(r"^1\d{10}$", nick) else (r.get("phone") or nick)
            # 避免同一秒重复追加
            dup = any(x.get("accountId") == r.get("uid") and abs(int(x.get("ts") or 0) - r_ts) < 120_000 and x.get("result") == "success" for x in ck_logs[-50:])
            if not dup:
                ck_logs.append({
                    "accountId": r.get("uid"), "email": email or r.get("uid"),
                    "result": "success", "ts": r_ts, "variant": "cn",
                })
                added_logs += 1
    if added_logs:
        try:
            _atomic_write_json(WB_AUTO_CK_LOG_FILE, ck_logs[-500:])
        except Exception:
            pass
    return True, f"已回写 wb-switch 实时积分 {len(new_points)} 条、签到记录 {added_logs} 条"


def switch_wbswitch_active(account):
    """切换 wb-switch 当前激活账号（wb-switch 若有本地切换配置则更新）。"""
    # wb-switch 桌面端识别 ~/.workbuddy/auth/workbuddy-desktop.info 为当前登录
    ok, msg, _ = write_desktop_login(account, restart=False)
    return ok, msg


def best_account_record(uid=None, nickname=None, records=None):
    records = records if records is not None else collect_unified_records(include_desktop_history=False)
    for r in records:
        if uid and r["uid"] == uid:
            return r
    if nickname:
        for r in records:
            if r.get("nickname") == nickname:
                return r
    return None


def status_overview():
    """汇总当前三大组件状态（用于面板展示/测试）。"""
    u = plugin_get_usage()
    d_live = _read_json(DESKTOP_LIVE_INFO)
    d_uid = (d_live or {}).get("account", {}).get("uid")
    d_nick = ""
    if d_live:
        try:
            d_nick = decrypt_field((d_live.get("account") or {}).get("nickname")) if is_encrypted_field((d_live.get("account") or {}).get("nickname")) else str((d_live.get("account") or {}).get("nickname") or "")
        except Exception:
            pass
    wbs = _read_json(WB_DB_FILE)
    vmap = _vault_files_map()
    plugin_pool = (u or {}).get("pool") or {}
    return {
        "plugin_online": u is not None,
        "plugin_port": find_plugin_server(),
        "plugin_current_id": (u or {}).get("accountId"),
        "plugin_accounts_count": len((u or {}).get("accounts") or []),
        "plugin_pool_enabled": plugin_pool.get("enabled"),
        "plugin_pool_members_count": len(plugin_pool.get("memberAccountIds") or []),
        "vault_files_count": len(vmap),
        "wbswitch_accounts_count": len(wbs) if isinstance(wbs, list) else 0,
        "desktop_live_uid": d_uid,
        "desktop_live_nick": d_nick,
        "aes_backend": _AES_BACKEND,
    }


def on_token_refreshed(uid, old_at, new_at, new_rt, log=None):
    """RT 续期后同步桌面端登录文件（仅当桌面当前文件正是旧 AT 时）与后台导入库，避免多端 RT 互相顶号。"""
    try:
        doc = _read_json(DESKTOP_LIVE_INFO)
        if isinstance(doc, dict):
            a = doc.get("auth") or {}
            key = get_at_rest_key() if is_encrypted_field(a.get("accessToken")) else None
            cur_at = _decrypt_doc_field(doc, ["auth", "accessToken"], key)
            cur_uid = str((doc.get("account") or {}).get("uid") or "")
            if cur_at == old_at and (not cur_uid or cur_uid == str(uid)):
                acc = doc.get("account") or {}
                atp = decode_jwt(new_at)
                rtp = decode_jwt(new_rt) if new_rt else {}
                now_s = int(time.time())
                old_rt = _decrypt_doc_field(doc, ["auth", "refreshToken"], key)
                ok, msg, _ = write_desktop_login({
                    "uid": uid, "nickname": _decrypt_doc_field(doc, ["account", "nickname"], key),
                    "phone": _decrypt_doc_field(doc, ["account", "phoneNumber"], key),
                    "uin": str(acc.get("uin") or ""), "at": new_at, "rt": new_rt or old_rt,
                    "exp_ms": int(atp.get("exp") or (now_s + 2419200)) * 1000,
                    "rt_exp_ms": int(rtp.get("exp") or (now_s + 2591999)) * 1000,
                    "domain": a.get("domain") or "www.workbuddy.cn",
                }, restart=False, log=None)
                if ok and log:
                    log("已将续期后的新 Token 同步到 WorkBuddy 桌面端登录文件")
    except Exception as e:
        if log:
            log(f"同步桌面端续期 Token 失败（已忽略）: {e}")

    try:
        extra = _read_json(POOL_EXTRA_FILE)
        if isinstance(extra, list):
            changed = False
            now_ms = int(time.time() * 1000)
            for e in extra:
                if isinstance(e, dict) and e.get("uid") == uid and e.get("access_token") == old_at:
                    e["access_token"] = new_at
                    if new_rt:
                        e["refresh_token"] = new_rt
                    e["ts"] = now_ms
                    changed = True
            if changed:
                _atomic_write_json(POOL_EXTRA_FILE, extra)
    except Exception:
        pass


def pull_all_into_tool_and_wbswitch(log=None, include_desktop_history=True):
    """
    从插件 vault / HTTP 重扫、WorkBuddy 桌面端（解密当前与历史 + wb-switch 备份）、wb-switch、工具输出拉取所有账号，
    合并进 ~/.wb-switch/accounts.json 与后台导入库（pool_extra_accounts.json），供工具面板统一展示与签到。
    """
    def emit(m):
        if log:
            log(m)

    ok_ref, _ = plugin_accounts_refresh(timeout=20)
    if ok_ref:
        emit("已通知 DSH 插件重新扫描本地账号")

    d_live = read_desktop_accounts(include_history=False)
    d_all = read_desktop_accounts(include_history=include_desktop_history)
    emit(f"桌面端解密读取：当前生效 {len(d_live)} 个号，含历史/备份共 {len(d_all)} 个号")

    records = collect_unified_records(include_desktop_history=include_desktop_history)
    # 防复活：已从工具彻底删除且仍在屏蔽名单里的 uid，不再从生态残余里拉回 wb-switch / 账号池
    try:
        _blk = _deleted_uids_set()
        if _blk:
            records = [r for r in records if str(r.get("uid") or "") not in _blk]
    except Exception:
        pass
    a, b = merge_accounts_into_wbswitch(records, log=log)
    emit(f"已合并到 wb-switch 账号库与工具账号池：共 {len(records)} 个唯一账号（新增 {a} / 更新 {b}）")
    return {
        "count": len(records), "uids": [r["uid"] for r in records],
        "wbswitch_added": a, "wbswitch_updated": b,
        "desktop_live": len(d_live), "desktop_total": len(d_all), "extra_added": 0,
    }


DELETED_UIDS_FILE = os.path.join(HOME, ".wb-link-tool", "deleted_uids.json")


def _deleted_uids_set():
    d = _read_json(DELETED_UIDS_FILE)
    if isinstance(d, list):
        return {str(x) for x in d if x}
    return set()


def restore_deleted_uids(uids=None):
    """解除删除屏蔽：uids=None 清空全部屏蔽；否则只解除指定 uid。返回 (解除数量, 剩余屏蔽数)。"""
    cur = _deleted_uids_set()
    before = len(cur)
    if uids is None:
        cur = set()
    else:
        cur -= {str(u) for u in (uids or []) if u}
    _atomic_write_json(DELETED_UIDS_FILE, sorted(cur), mode=0o600)
    return before - len(cur), len(cur)


def _quarantine_copy(fp, qdir):
    os.makedirs(qdir, exist_ok=True)
    base = os.path.basename(fp)
    dst = os.path.join(qdir, base)
    n = 1
    stem, ext = os.path.splitext(base)
    while os.path.exists(dst):
        dst = os.path.join(qdir, f"{stem}_{n}{ext}")
        n += 1
    shutil.copy2(fp, dst)
    return dst


def _quarantine_move(fp, qdir):
    dst = _quarantine_copy(fp, qdir)
    try:
        os.remove(fp)
    except OSError:
        shutil.move(fp, dst)
    return dst


def _rec_all_uids(rec, key=None):
    """从任意格式记录里提取所有可能的 uid（明文 uid/account.uid/JWT sub/加密字段）。"""
    out = set()
    if not isinstance(rec, dict):
        return out
    for k in ("uid", "user_id", "userId"):
        v = rec.get(k)
        if isinstance(v, str) and v and v != "-":
            out.add(v)
    for sub_k in ("account", "accountRaw", "profile_raw", "credential"):
        sub = rec.get(sub_k)
        if isinstance(sub, dict):
            v = sub.get("uid")
            if isinstance(v, str) and v and v != "-":
                out.add(v)

    def _sub_from_tok(tok):
        if isinstance(tok, dict) and is_encrypted_field(tok):
            try:
                tok = decrypt_field(tok, key)
            except Exception:
                return
        if isinstance(tok, str) and tok.startswith("ey"):
            try:
                sub = decode_jwt(tok).get("sub") or ""
                if sub:
                    out.add(str(sub))
            except Exception:
                pass

    _sub_from_tok(rec.get("access_token"))
    _sub_from_tok(rec.get("accessToken"))
    for k in ("auth", "auth_raw", "credential"):
        sub = rec.get(k)
        if isinstance(sub, dict):
            _sub_from_tok(sub.get("accessToken") or sub.get("access_token"))
    return out


def _info_auth_uid(doc, key=None):
    """读取桌面 .info 文件当前 auth 对应的 uid（兼容加密字段）。"""
    if not isinstance(doc, dict):
        return ""
    auth = doc.get("auth") or {}
    if isinstance(auth, dict):
        at = auth.get("accessToken") or ""
        if isinstance(at, dict) and is_encrypted_field(at):
            try:
                at = decrypt_field(at, key)
            except Exception:
                at = ""
        if isinstance(at, str) and at.startswith("ey"):
            s = decode_jwt(at).get("sub") or ""
            if s:
                return str(s)
    acc = doc.get("account") or {}
    if isinstance(acc, dict) and isinstance(acc.get("uid"), str):
        return acc["uid"]
    return ""


def _candidate_account_ids_for_uids(uids, meta=None):
    """根据 uid/uin 计算插件 canonical 24 位 accountId（与插件 workbuddyAccountId 规则一致：uin 优先，其次 uid）。"""
    aids = set()
    meta = meta or {}
    for u in uids:
        m = meta.get(u) or {}
        uin = str(m.get("uin") or "").strip()
        clean_uin = uin if (uin and "*" not in uin) else ""
        try:
            aids.add(plugin_account_id(uid=u, uin=clean_uin, nickname=""))
        except Exception:
            pass
    return {a for a in aids if a and len(a) == 24}


def purge_accounts_everywhere(uids, meta=None, options=None, log=None):
    """
    彻底删除账号的所有本机存储与凭证（不只是隐藏显示），并复检确认 0 残留。

    清除范围（options 控制开关，默认全部开启）：
      - plugin:      插件号池轮询成员、插件当前选中账号、调用插件 /pool?action=remove（清内存凭证+dismiss）、
                     Vault 文件、.dismissed.json 持久屏蔽（防止插件再从本地任何 .info 备份把号扫回 Vault）、
                     session-accounts 与号池轮询状态文件中指向已删账号的引用。
      - wbswitch:    ~/.wb-switch/accounts.json、所有 accounts*.bak* / backups/accounts*.json 备份内的该账号记录、
                     credit_usage_snapshots.json 中相关条目。
      - desktop:     ~/.workbuddy/auth/ 与 IDE 扩展 auth 目录下的 workbuddy-desktop.info、全部 .info 历史文件及
                     .bak-linktool-* 备份，以及 ~/.wb-switch/backups/workbuddy-desktop*.info：
                     当前登录是被删号 → 清空 account/auth 退出登录并移除历史备份中的该号；
                     当前登录不是被删号 → 仅从 accounts/allAccounts 列表剔除被删号（保持 account 与 auth 一致）。
      - exports:     ~/.wb-link-tool/输出/*.json、~/.wb-link-tool/output/*.json、~/Desktop/wb_*.json 等导出文件里
                     属于被删号的记录（整份都是被删号则把文件移除；混合列表则剔除被删项后重写）。
      - pool_extra:  ~/.wb-link-tool/pool_extra_accounts.json 中的被删账号记录。
      - remember:    写入 deleted_uids.json 防复活名单，三方拉取与后台汇总永不再自动识别出来（主动重新导入 JSON 可解除）。

    所有被修改/移除的原始文件都会先复制到 ~/.wb-link-tool/quarantine/ 隔离目录（不在任何账号扫描路径内）。
    """
    def emit(m):
        if log:
            try:
                log(m)
            except Exception:
                pass

    opts = {
        "plugin": True, "wbswitch": True, "desktop": True, "exports": True,
        "pool_extra": True, "remember": True, "restart_desktop": False,
    }
    if isinstance(options, dict):
        opts.update(options)

    uid_set = {str(u).strip() for u in (uids or []) if u and str(u).strip()}
    if not uid_set:
        return {"ok": False, "error": "未指定要删除的 uid", "verified_clean": False, "residual": {}}
    meta = {k: dict(v or {}) for k, v in (meta or {}).items()}
    for u in list(uid_set):
        meta.setdefault(u, {})

    qdir = os.path.join(HOME, ".wb-link-tool", "quarantine", "purge_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:4])
    counts = {
        "vault_files_removed": 0, "pool_members_removed": 0, "plugin_removed_calls": 0,
        "wbswitch_items_removed": 0, "wbswitch_files_touched": 0,
        "desktop_live_logged_out": 0, "desktop_info_files_removed": 0, "desktop_info_lists_cleaned": 0,
        "export_files_removed": 0, "export_items_removed": 0, "export_files_touched": 0,
        "pool_extra_removed": 0, "state_files_cleared": 0, "snapshot_items_removed": 0,
    }
    errors = []

    vault_files = []
    for fp in sorted(glob.glob(os.path.join(VAULT_CN_DIR, "*.json"))):
        bn = os.path.basename(fp)
        if bn.startswith(".") or not bn.endswith(".json"):
            continue
        vault_files.append(fp)
    try:
        key = get_at_rest_key(log=None)
    except Exception:
        key = None

    target_aids = _candidate_account_ids_for_uids(uid_set, meta)
    matched_vault_fps = set()
    for fp in vault_files:
        d = _read_json(fp) or {}
        stem = os.path.splitext(os.path.basename(fp))[0]
        ru = _rec_all_uids(d, key)
        f_aid = str(d.get("accountId") or "")
        if (ru & uid_set) or (stem in target_aids):
            matched_vault_fps.add(fp)
            target_aids.add(stem)
            if len(f_aid) == 24:
                target_aids.add(f_aid)
        if ru & uid_set:
            acc = d.get("account") or {}
            for u in (ru & uid_set):
                if isinstance(acc, dict) and acc.get("uin") and not meta[u].get("uin"):
                    meta[u]["uin"] = str(acc["uin"])
    target_aids |= _candidate_account_ids_for_uids(uid_set, meta)
    emit(f"开始彻底删除 {len(uid_set)} 个账号（涉及插件 accountId 候选 {len(target_aids)} 个）…")

    # 1) 插件：移出号池轮询 + 清插件内存与 Vault + dismiss + 清 saved accounts.cn
    if opts["plugin"]:
        try:
            pres = plugin_update_pool_members(remove_ids=sorted(target_aids), log=None)
            if pres.get("ok"):
                counts["pool_members_removed"] = 1
                emit(f"已从插件号池轮询成员移除相关 accountId（当前剩余成员 {pres.get('count')} 个）")
        except Exception as e:
            errors.append(f"更新插件号池成员异常: {e}")

        for aid in sorted(target_aids):
            try:
                st, _j, _raw = plugin_request("POST", "/pool",
                                              params={"region": "cn", "action": "remove", "accountId": aid},
                                              body={}, timeout=15)
                if st == 200:
                    counts["plugin_removed_calls"] += 1
            except Exception:
                pass

        for fp in vault_files:
            if not os.path.isfile(fp):
                continue
            stem = os.path.splitext(os.path.basename(fp))[0]
            d = _read_json(fp) or {}
            if fp in matched_vault_fps or stem in target_aids or (_rec_all_uids(d, key) & uid_set):
                try:
                    _quarantine_move(fp, qdir)
                    counts["vault_files_removed"] += 1
                except Exception as e:
                    errors.append(f"移除 Vault 文件失败 {os.path.basename(fp)}: {e}")

        try:
            dpath = os.path.join(VAULT_CN_DIR, ".dismissed.json")
            dd = _read_json(dpath)
            exist_ids = list(dd.get("accountIds") or []) if isinstance(dd, dict) else []
            merged_ids = sorted(set(str(x) for x in exist_ids if x) | target_aids)
            if merged_ids != sorted(set(exist_ids)):
                if os.path.isfile(dpath):
                    _quarantine_copy(dpath, qdir)
                doc = dict(dd) if isinstance(dd, dict) else {"version": 1}
                doc["version"] = doc.get("version") or 1
                doc["accountIds"] = merged_ids
                _atomic_write_json(dpath, doc, mode=0o600)
        except Exception as e:
            errors.append(f"写入 .dismissed.json 异常: {e}")

        try:
            cur_sel = plugin_get_saved_account_id()
            if cur_sel and cur_sel in target_aids:
                plugin_set_saved_account_id("")
                emit("插件原保存的当前使用账号正是本次删除的账号，已清空该选中项")
        except Exception:
            pass

        st_dir = os.path.join(DSH_HOME, "state", "workbuddy")
        state_files = []
        if os.path.isdir(st_dir):
            state_files.extend(glob.glob(os.path.join(st_dir, "*.json")))
            state_files.extend(glob.glob(os.path.join(st_dir, "session-accounts", "*.json")))
        state_files.extend(glob.glob(os.path.join(DSH_HOME, ".workbuddy-pool*.json")))
        state_files.extend(glob.glob(os.path.join(DSH_HOME, ".workbuddy-rotation*.json")))
        for sfp in sorted(set(state_files)):
            if not os.path.isfile(sfp):
                continue
            try:
                txt = open(sfp, "r", encoding="utf-8", errors="ignore").read()
                if any(aid in txt for aid in target_aids):
                    _quarantine_move(sfp, qdir)
                    counts["state_files_cleared"] += 1
            except Exception:
                pass

        try:
            plugin_accounts_refresh(timeout=15, clear_dismissals=False)
            emit("已通知插件重新扫描 Vault（保留 dismiss 屏蔽，不会重新识别已删号）")
        except Exception:
            pass

    # 2) wb-switch 账号库 + 所有历史备份 + 快照
    def _filter_record_list(items):
        kept, removed = [], 0
        for it in items:
            if isinstance(it, dict) and (_rec_all_uids(it, key) & uid_set):
                removed += 1
            else:
                kept.append(it)
        return kept, removed

    if opts["wbswitch"]:
        wbs_files = set()
        if os.path.isfile(WB_DB_FILE):
            wbs_files.add(WB_DB_FILE)
        wbs_files.update(glob.glob(os.path.join(WB_SWITCH_DIR, "accounts*.json*")))
        if os.path.isdir(WB_SWITCH_BACKUP_DIR):
            wbs_files.update(glob.glob(os.path.join(WB_SWITCH_BACKUP_DIR, "accounts*.json")))
            wbs_files.update(glob.glob(os.path.join(WB_SWITCH_BACKUP_DIR, "accounts*.json.*")))
        for fp in sorted(wbs_files):
            if not os.path.isfile(fp):
                continue
            d = _read_json(fp)
            try:
                if isinstance(d, list):
                    kept, rm = _filter_record_list(d)
                    if rm:
                        _quarantine_copy(fp, qdir)
                        _atomic_write_json(fp, kept)
                        counts["wbswitch_items_removed"] += rm
                        counts["wbswitch_files_touched"] += 1
                elif isinstance(d, dict) and isinstance(d.get("accounts"), list):
                    kept, rm = _filter_record_list(d["accounts"])
                    if rm:
                        _quarantine_copy(fp, qdir)
                        d2 = dict(d)
                        d2["accounts"] = kept
                        _atomic_write_json(fp, d2)
                        counts["wbswitch_items_removed"] += rm
                        counts["wbswitch_files_touched"] += 1
            except Exception as e:
                errors.append(f"清理 wb-switch 文件 {os.path.basename(fp)} 失败: {e}")
        try:
            if os.path.isfile(WB_CRED_SNAP_FILE):
                sd = _read_json(WB_CRED_SNAP_FILE)
                if isinstance(sd, dict):
                    drop_keys = {k for k in sd.keys() if str(k) in uid_set or str(k) in target_aids}
                    for k, v in sd.items():
                        if isinstance(v, dict) and str(v.get("uid") or v.get("user_id") or "") in uid_set:
                            drop_keys.add(k)
                    if drop_keys:
                        _quarantine_copy(WB_CRED_SNAP_FILE, qdir)
                        for k in drop_keys:
                            sd.pop(k, None)
                        _atomic_write_json(WB_CRED_SNAP_FILE, sd)
                        counts["snapshot_items_removed"] += len(drop_keys)
        except Exception as e:
            errors.append(f"清理 wb-switch 积分快照异常: {e}")
        emit(f"wb-switch：移除账号记录 {counts['wbswitch_items_removed']} 条（涉及 {counts['wbswitch_files_touched']} 个文件，含历史备份）")

    # 3) 桌面端与 IDE 扩展的加密登录文件（.info）及全部历史/备份文件
    live_paths = {os.path.normcase(os.path.abspath(p)) for p in (DESKTOP_LIVE_INFO, EXTENSION_LIVE_INFO)}
    info_paths = set()
    for live in (DESKTOP_LIVE_INFO, EXTENSION_LIVE_INFO):
        d = os.path.dirname(live)
        if os.path.isdir(d):
            info_paths.update(glob.glob(os.path.join(d, "*.info")))
            info_paths.update(glob.glob(os.path.join(d, "*.info.bak*")))
    if os.path.isdir(WB_SWITCH_BACKUP_DIR):
        info_paths.update(glob.glob(os.path.join(WB_SWITCH_BACKUP_DIR, "workbuddy-desktop*.info")))
        info_paths.update(glob.glob(os.path.join(WB_SWITCH_BACKUP_DIR, "workbuddy-desktop*.info.bak*")))
    info_paths.update(p for p, _l in _desktop_info_files(include_history=True, history_limit=10000))
    info_paths = sorted(info_paths)

    if opts["desktop"]:
        for fp in info_paths:
            if not os.path.isfile(fp):
                continue
            doc = _read_json(fp)
            if not isinstance(doc, dict):
                continue
            is_live = os.path.normcase(os.path.abspath(fp)) in live_paths
            try:
                auth_uid = _info_auth_uid(doc, key)
                acc_uid = str((doc.get("account") or {}).get("uid") or "")
                active_hit = (auth_uid in uid_set) or (not auth_uid and acc_uid in uid_set)
                orig_accs = doc.get("accounts") if isinstance(doc.get("accounts"), list) else []
                orig_all = doc.get("allAccounts") if isinstance(doc.get("allAccounts"), list) else []
                keep_accs = [a for a in orig_accs if not (isinstance(a, dict) and str(a.get("uid") or "") in uid_set)]
                keep_all = [a for a in orig_all if not (isinstance(a, dict) and str(a.get("uid") or "") in uid_set)]

                if active_hit:
                    if is_live:
                        _quarantine_copy(fp, qdir)
                        d2 = dict(doc)
                        d2["account"] = {}
                        d2["auth"] = {}
                        d2["accounts"] = keep_accs
                        d2["allAccounts"] = keep_all
                        _atomic_write_json(fp, d2, mode=0o600)
                        counts["desktop_live_logged_out"] += 1
                        emit(f"桌面/扩展当前登录正是被删账号，已清空登录态：{fp}")
                    else:
                        _quarantine_move(fp, qdir)
                        counts["desktop_info_files_removed"] += 1
                elif len(keep_accs) != len(orig_accs) or len(keep_all) != len(orig_all):
                    _quarantine_copy(fp, qdir)
                    d2 = dict(doc)
                    if isinstance(doc.get("accounts"), list):
                        d2["accounts"] = keep_accs
                    if isinstance(doc.get("allAccounts"), list):
                        d2["allAccounts"] = keep_all
                    _atomic_write_json(fp, d2, mode=0o600)
                    counts["desktop_info_lists_cleaned"] += 1
            except Exception as e:
                errors.append(f"清理登录文件 {fp} 失败: {e}")
        emit(f"桌面/扩展登录文件：退出当前登录 {counts['desktop_live_logged_out']} 处，清除历史/备份文件 {counts['desktop_info_files_removed']} 个，剔除账号列表记录 {counts['desktop_info_lists_cleaned']} 个文件")

    # 4) 后台手动导入库 pool_extra_accounts.json
    if opts["pool_extra"]:
        try:
            ex = _read_json(POOL_EXTRA_FILE)
            if isinstance(ex, list):
                kept, rm = _filter_record_list(ex)
                if rm:
                    _quarantine_copy(POOL_EXTRA_FILE, qdir)
                    _atomic_write_json(POOL_EXTRA_FILE, kept)
                    counts["pool_extra_removed"] = rm
        except Exception as e:
            errors.append(f"清理后台导入库失败: {e}")

    # 5) 工具输出目录 / output 目录 / 桌面 wb_*.json 导出文件
    if opts["exports"]:
        out_dirs = []
        for cand in (OUT_DIR, os.path.join(HOME, ".wb-link-tool", "输出"), os.path.join(HOME, ".wb-link-tool", "output")):
            if cand and os.path.isdir(cand) and os.path.normcase(os.path.abspath(cand)) not in [os.path.normcase(os.path.abspath(x)) for x in out_dirs]:
                out_dirs.append(cand)
        exp_files = set()
        for od in out_dirs:
            for fp in glob.glob(os.path.join(od, "*.json")):
                bn = os.path.basename(fp)
                if bn.startswith("账号积分与签到统计") or bn.startswith("."):
                    continue
                exp_files.add(fp)
        exp_files.update(glob.glob(os.path.join(HOME, "Desktop", "wb_*.json")))
        exp_files.update(glob.glob(os.path.join(HOME, "Desktop", "wb-switch可用账号_*.json")))
        for fp in sorted(exp_files):
            if not os.path.isfile(fp):
                continue
            d = _read_json(fp)
            try:
                if isinstance(d, list):
                    kept, rm = _filter_record_list(d)
                    if rm:
                        _quarantine_copy(fp, qdir)
                        if not kept:
                            os.remove(fp)
                            counts["export_files_removed"] += 1
                        else:
                            _atomic_write_json(fp, kept)
                        counts["export_items_removed"] += rm
                        counts["export_files_touched"] += 1
                elif isinstance(d, dict) and isinstance(d.get("accounts"), list):
                    kept, rm = _filter_record_list(d["accounts"])
                    if rm:
                        _quarantine_copy(fp, qdir)
                        d2 = dict(d)
                        d2["accounts"] = kept
                        _atomic_write_json(fp, d2)
                        counts["export_items_removed"] += rm
                        counts["export_files_touched"] += 1
                elif isinstance(d, dict) and (_rec_all_uids(d, key) & uid_set):
                    _quarantine_move(fp, qdir)
                    counts["export_files_removed"] += 1
                    counts["export_files_touched"] += 1
            except Exception as e:
                errors.append(f"清理导出文件 {os.path.basename(fp)} 失败: {e}")
        emit(f"导出 JSON：清除被删账号记录 {counts['export_items_removed']} 条，整文件移除 {counts['export_files_removed']} 个")

    # 6) 防复活名单
    if opts["remember"]:
        cur_blk = _deleted_uids_set() | uid_set
        _atomic_write_json(DELETED_UIDS_FILE, sorted(cur_blk), mode=0o600)

    desktop_warn = ""
    if is_desktop_running():
        if opts.get("restart_desktop") and opts["desktop"]:
            try:
                restart_desktop_app(log=emit)
            except Exception as e:
                desktop_warn = f"桌面端重启失败（请手动重启桌面端）：{e}"
        else:
            desktop_warn = "检测到 WorkBuddy 桌面端正在运行：它在退出时可能回写内存里的旧会话，建议重启一次桌面端确保生效。"

    # 7) 全机来源复检：确认实时存储路径里已无被删账号残留
    residual = {}
    v_left = 0
    for fp in sorted(glob.glob(os.path.join(VAULT_CN_DIR, "*.json"))):
        bn = os.path.basename(fp)
        if bn.startswith("."):
            continue
        d = _read_json(fp) or {}
        stem = os.path.splitext(bn)[0]
        if (_rec_all_uids(d, key) & uid_set) or stem in target_aids:
            v_left += 1
    if v_left:
        residual["插件Vault文件"] = v_left

    w_left = 0
    d = _read_json(WB_DB_FILE)
    if isinstance(d, list):
        w_left = sum(1 for it in d if isinstance(it, dict) and (_rec_all_uids(it, key) & uid_set))
    elif isinstance(d, dict) and isinstance(d.get("accounts"), list):
        w_left = sum(1 for it in d["accounts"] if isinstance(it, dict) and (_rec_all_uids(it, key) & uid_set))
    if w_left:
        residual["wb-switch accounts.json"] = w_left

    if opts["desktop"]:
        info_left = 0
        for fp in info_paths:
            if not os.path.isfile(fp):
                continue
            doc = _read_json(fp)
            if not isinstance(doc, dict):
                continue
            if _info_auth_uid(doc, key) in uid_set:
                info_left += 1
                continue
            for lst_k in ("accounts", "allAccounts"):
                lst = doc.get(lst_k)
                if isinstance(lst, list) and any(isinstance(a, dict) and str(a.get("uid") or "") in uid_set for a in lst):
                    info_left += 1
                    break
        if info_left:
            residual["桌面/扩展 .info 登录文件"] = info_left
    else:
        live_left = 0
        for fp in (DESKTOP_LIVE_INFO, EXTENSION_LIVE_INFO):
            if os.path.isfile(fp):
                doc = _read_json(fp) or {}
                if _info_auth_uid(doc, key) in uid_set:
                    live_left += 1
        if live_left:
            residual["桌面/扩展当前登录"] = live_left

    ex = _read_json(POOL_EXTRA_FILE)
    if isinstance(ex, list):
        ex_left = sum(1 for it in ex if isinstance(it, dict) and str(it.get("uid") or "") in uid_set)
        if ex_left:
            residual["后台导入库"] = ex_left

    if opts["plugin"]:
        try:
            _st_a, ja, _t = plugin_request("GET", "/pool-accounts", params={"region": "cn"}, timeout=12)
            plist = []
            if isinstance(ja, list):
                plist = ja
            elif isinstance(ja, dict):
                plist = ja.get("accounts") or ja.get("items") or []
            if isinstance(plist, list):
                p_left = sum(1 for it in plist if isinstance(it, dict) and str(it.get("id") or "") in target_aids)
                if p_left:
                    residual["插件在线账号列表"] = p_left
        except Exception:
            pass

    verified_clean = (len(residual) == 0)
    summary = (
        f"已彻底删除 {len(uid_set)} 个账号并复检{'通过（所有存储位置 0 残留）' if verified_clean else '发现残留: ' + json.dumps(residual, ensure_ascii=False)}。\n\n"
        f"· DSH 插件：Vault 文件移除 {counts['vault_files_removed']} 个，插件内移除调用成功 {counts['plugin_removed_calls']} 个，号池轮询与当前选择已清理，已加入插件 dismiss 防再收养\n"
        f"· wb-switch：accounts.json 及备份共移除 {counts['wbswitch_items_removed']} 条记录（{counts['wbswitch_files_touched']} 个文件）\n"
        f"· WorkBuddy 桌面/扩展：退出当前登录 {counts['desktop_live_logged_out']} 处，移除历史/备份登录文件 {counts['desktop_info_files_removed']} 个，清理账号列表 {counts['desktop_info_lists_cleaned']} 个文件\n"
        f"· 后台导入库：移除 {counts['pool_extra_removed']} 条；工具/桌面导出 JSON：移除记录 {counts['export_items_removed']} 条、移除单号文件 {counts['export_files_removed']} 个\n"
        f"· 插件会话绑定/轮询状态文件清理 {counts['state_files_cleared']} 个；wb-switch 积分快照清理 {counts['snapshot_items_removed']} 条\n"
        f"· 已写入防复活名单（三方拉取/重扫不会再把它识别回来；以后若主动「导入账号JSON」该号会自动解除屏蔽）\n"
        f"· 所有原始文件修改前已复制备份到隔离目录：\n  {qdir}"
    )
    if desktop_warn:
        summary += "\n\n注意：" + desktop_warn
    if errors:
        summary += "\n\n部分异常提示：\n" + "\n".join(errors[:6])
    emit(summary)
    return {
        "ok": verified_clean and not errors, "verified_clean": verified_clean, "residual": residual,
        "counts": counts, "uids": sorted(uid_set), "account_ids": sorted(target_aids),
        "quarantine_dir": qdir, "summary": summary, "errors": errors, "warnings": [desktop_warn] if desktop_warn else [],
    }


if __name__ == "__main__":
    print(json.dumps(status_overview(), ensure_ascii=False, indent=2))

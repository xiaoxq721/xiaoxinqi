# -*- coding: utf-8 -*-
"""
wb_pool_admin.py
switch后台核心模块：账号积分统计、一键签到、扫码/手机号登录入库、账号删除与三方生态联动。

功能：
1. 汇总本机账号来源：
   - ~/.wb-switch/accounts.json（wb-switch 账号库）
   - ~/.dsh/workbuddy-vault/cn/*.json（DSH WorkBuddy 号池保险库）
   - ~/.wb-link-tool/输出/*.json（本工具历史输出）
   - 桌面 wb_*.json（桌面导出的单号文件）
   - ~/.wb-link-tool/pool_extra_accounts.json（在本后台手动导入的账号）
   按 UID 去重合并，昵称/手机号互补，多来源 token 依次尝试避免误报失效。
2. 统计可用账号数、失效数、可用账号剩余总积分、平均积分、今日已签/未签数、本次新领积分。
3. 一键签到（幂等）：
   - 先查 /v2/billing/meter/checkin-activity-status，今日已签直接跳过、绝不发写请求；
   - 未签才调 /v2/billing/meter/daily-checkin，签到后复查状态与积分确认到账；
   - 可选顺带领取当前 active && !claimed 的新人赠送/补偿积分（同样先查状态再领）。
4. AT 健康时绝不刷 RT（避免轮换旧 RT 影响其他客户端）；仅 AT 401/403 且允许续期时才用 RT 换新 token，
   并把新 token 同步回 accounts.json / vault / 后台导入库，避免旧 RT 被轮换后下次失效。
"""
import concurrent.futures
import datetime
import glob
import json
import os
import queue
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HOME = os.path.expanduser("~")
DATA_DIR = os.path.join(HOME, ".wb-link-tool")
OUT_DIR = os.path.join(DATA_DIR, "输出")
WB_DB_FILE = os.path.join(HOME, ".wb-switch", "accounts.json")
WB_BACKUP_DIR = os.path.join(HOME, ".wb-switch", "backups")
VAULT_CN_DIR = os.path.join(HOME, ".dsh", "workbuddy-vault", "cn")
POOL_EXTRA_FILE = os.path.join(DATA_DIR, "pool_extra_accounts.json")
POOL_REPORT_FILE = os.path.join(OUT_DIR, "账号积分与签到统计.json")
DELETED_UIDS_FILE = os.path.join(DATA_DIR, "deleted_uids.json")

CN_BILLING_HOSTS = ("https://www.workbuddy.cn", "https://www.codebuddy.cn", "https://copilot.tencent.com")
GLOBAL_BILLING_HOSTS = ("https://www.workbuddy.ai", "https://www.codebuddy.ai")
DEFAULT_DOMAIN = "www.workbuddy.cn"
BILLING_UA = "WorkBuddy/4.5.0"

BENEFIT_DEFS = (
    ("gift", "赠送积分", "/billing/meter/check-gift-claimed", "/billing/meter/claim-gift"),
    ("compensation", "补偿积分", "/billing/meter/compensation-status", "/billing/meter/claim-compensation"),
)


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def safe_print(*args, **kwargs):
    if sys.stdout is None:
        return
    try:
        print(*args, **kwargs)
        sys.stdout.flush()
    except Exception:
        pass


def log_time():
    return datetime.datetime.now().strftime("%H:%M:%S")


def decode_jwt(token):
    if not isinstance(token, str) or "." not in token:
        return {}
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        import base64
        raw = base64.urlsafe_b64decode(part.encode("ascii"))
        obj = json.loads(raw.decode("utf-8", "replace"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def fmt_ts(ms_or_s):
    if not ms_or_s:
        return "-"
    ts = ms_or_s / 1000 if ms_or_s > 10**11 else ms_or_s
    tz8 = datetime.timezone(datetime.timedelta(hours=8))
    try:
        return datetime.datetime.fromtimestamp(ts, tz8).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


def fmt_num(x):
    if x is None:
        return "-"
    try:
        v = float(x)
    except Exception:
        return str(x)
    if abs(v - round(v)) < 1e-6:
        return f"{int(round(v)):,}"
    return f"{v:,.2f}"


def save_json_atomic(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def read_json_safe(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return None


def _clean_domain(d):
    if not d or not isinstance(d, str):
        return DEFAULT_DOMAIN
    d = d.strip()
    if "://" in d:
        d = urllib.parse.urlparse(d).netloc or DEFAULT_DOMAIN
    return d.split("/")[0] or DEFAULT_DOMAIN


def _hosts_for_domain(domain):
    if domain and ("workbuddy.ai" in domain or "codebuddy.ai" in domain):
        return GLOBAL_BILLING_HOSTS
    if domain and domain not in ("www.workbuddy.cn", "www.codebuddy.cn"):
        h = "https://" + domain
        return tuple([h] + [x for x in CN_BILLING_HOSTS if x != h])
    return CN_BILLING_HOSTS


def _http_post(url, body_dict, headers, timeout=15):
    data = json.dumps(body_dict or {}).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": BILLING_UA,
    }
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, method="POST", headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw), raw
            except Exception:
                return r.status, None, raw[:300]
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw), raw[:300]
        except Exception:
            return e.code, None, raw[:200]
    except Exception as e:
        return -1, None, str(e)


# ---------------------------------------------------------------------------
# 上游接口封装
# ---------------------------------------------------------------------------
def _billing_headers(at, uid, domain, enterprise_id=""):
    h = {
        "Authorization": "Bearer " + at,
        "X-User-Id": uid or "",
        "X-Domain": domain or DEFAULT_DOMAIN,
        "User-Agent": BILLING_UA,
        "X-Requested-With": "XMLHttpRequest",
        "X-CodeBuddy-Request": "1",
        "Origin": "https://" + (domain or DEFAULT_DOMAIN),
        "Referer": "https://" + (domain or DEFAULT_DOMAIN) + "/",
        "Accept-Language": "zh-CN",
    }
    if enterprise_id:
        h["X-Enterprise-Id"] = enterprise_id
        h["X-Tenant-Id"] = enterprise_id
    return h


def _sum_cycle_accounts(accs):
    """从 get-user-resource 明细里汇总真实可用余额：仅 Status==0 的正常包，累加本周期 CycleCapacityRemainPrecise。
    注意：不能用 CapacityRemainPrecise —— 体验版套餐(CapacityType=4)已用完时 Cycle=0 但 CapacityRemain 仍为面值500。"""
    total = 0.0
    for a in accs:
        if not isinstance(a, dict):
            continue
        try:
            if int(a.get("Status", 0) or 0) != 0:
                continue
        except Exception:
            pass
        v = a.get("CycleCapacityRemainPrecise")
        if v is None:
            v = a.get("CycleCapacityRemain")
        if v is None:
            v = a.get("CapacityRemain")
        try:
            total += float(v or 0)
        except Exception:
            pass
    return total


def query_credits(at, uid, domain=DEFAULT_DOMAIN, enterprise_id="", fixed_host=None):
    """实时查询当前剩余积分（与客户端显示一致） -> (ok, credits_float, pkg_count, http_status, info_str, host_used)。
    优先走官方实时汇总接口 /billing/meter/get-user-resource-summary 的 data.TotalCredits（秒级实时）；
    该接口不可用时回退 get-user-resource 并正确按 CycleCapacityRemainPrecise + Status==0 求和。"""
    hosts = [fixed_host] if fixed_host else _hosts_for_domain(domain)
    last = (False, None, 0, -1, "未请求", hosts[0])
    for host in hosts:
        hdrs = _billing_headers(at, uid, domain, enterprise_id)
        # 1) 官方实时汇总接口（客户端显示同源，含 TotalCredits 字段）
        st_s, js, raws = _http_post(host + "/billing/meter/get-user-resource-summary", {}, hdrs, timeout=12)
        if st_s == 200 and isinstance(js, dict) and js.get("code") == 0 and isinstance(js.get("data"), dict):
            d = js["data"]
            tc = d.get("TotalCredits")
            pkgs = d.get("Packages") or []
            pkg_cnt = 0
            for p in pkgs:
                if isinstance(p, dict):
                    try:
                        pkg_cnt += int(p.get("TotalCount") or 1)
                    except Exception:
                        pkg_cnt += 1
            if tc is not None:
                try:
                    return True, float(tc), pkg_cnt, st_s, "OK(TotalCredits)", host
                except Exception:
                    pass
            # TotalCredits 缺失则用 Packages 的 CycleRemainCapacity 累加
            tot = 0.0
            for p in pkgs:
                if isinstance(p, dict):
                    try:
                        tot += float(p.get("CycleRemainCapacity") or 0)
                    except Exception:
                        pass
            return True, tot, pkg_cnt, st_s, "OK(CycleRemainCapacity)", host
        if st_s in (401, 403):
            msg_s = str(js.get("msg") or js.get("error_description") or "")[:120] if isinstance(js, dict) else str(raws)[:100]
            return False, None, 0, st_s, msg_s or f"HTTP {st_s}", host

        # 2) 回退旧资源明细接口（按本周期剩余 + Status==0 求和）
        st, j, raw = _http_post(
            host + "/v2/billing/meter/get-user-resource",
            {"PageNumber": 1, "PageSize": 50},
            hdrs,
            timeout=15,
        )
        if st == 200 and isinstance(j, dict) and (j.get("code") == 0 or "code" not in j):
            accs = (((j.get("data") or {}).get("Response") or {}).get("Data") or {}).get("Accounts") or []
            if not isinstance(accs, list):
                accs = []
            normal_cnt = sum(1 for a in accs if isinstance(a, dict) and int(a.get("Status", 0) or 0) == 0)
            return True, _sum_cycle_accounts(accs), normal_cnt, st, "OK(CycleCapacityRemainPrecise)", host
        msg = ""
        if isinstance(j, dict):
            msg = str(j.get("msg") or j.get("message") or j.get("error_description") or j.get("error") or "")[:120]
        last = (False, None, 0, st, msg or str(raw)[:100], host)
        if st in (401, 403):
            return last
    return last


def query_checkin_status(at, uid, domain=DEFAULT_DOMAIN, enterprise_id="", host=None):
    """查询今日签到状态（只读）。返回 (ok, st_dict_or_None, msg)"""
    hosts = [host] if host else _hosts_for_domain(domain)
    last_msg = "未请求"
    for h in hosts:
        st, j, raw = _http_post(h + "/v2/billing/meter/checkin-activity-status", {}, _billing_headers(at, uid, domain, enterprise_id), timeout=15)
        if st == 200 and isinstance(j, dict) and j.get("code") == 0:
            d = j.get("data") or {}
            if not isinstance(d, dict):
                d = {}
            def _i(k):
                try:
                    return int(d.get(k) or 0)
                except Exception:
                    return 0
            sd = {
                "active": bool(d.get("active")),
                "today_checked_in": bool(d.get("today_checked_in")),
                "daily_credit": _i("daily_credit") or _i("today_credit") or 100,
                "today_credit": _i("today_credit"),
                "streak_days": _i("streak_days"),
                "cumulative_days": _i("cumulative_days"),
                "total_credits": _i("total_credits"),
                "tomorrow_credit": _i("tomorrow_credit"),
                "is_streak_day": bool(d.get("is_streak_day")),
                "claim_button_text": str(d.get("claim_button_text") or "立即领取"),
                "host": h,
            }
            return True, sd, "OK"
        msg = str(j.get("msg") or j.get("error_description") or "") if isinstance(j, dict) else str(raw)[:80]
        code = j.get("code") if isinstance(j, dict) else st
        last_msg = f"{msg or raw} (code={code}, http={st})".strip()
        if st == 404:
            continue
        # 业务错误（如企业版 10001）或鉴权错误直接返回
        return False, None, last_msg
    return False, None, last_msg


def claim_daily_checkin(at, uid, domain=DEFAULT_DOMAIN, enterprise_id="", host=None):
    """执行签到写操作。返回 (ok, data_dict, msg)"""
    st, j, raw = _http_post(host + "/v2/billing/meter/daily-checkin", {}, _billing_headers(at, uid, domain, enterprise_id), timeout=15)
    if st == 200 and isinstance(j, dict) and j.get("code") == 0:
        d = j.get("data") if isinstance(j.get("data"), dict) else {}
        return True, d, "OK"
    msg = str(j.get("msg") or j.get("error_description") or "") if isinstance(j, dict) else str(raw)[:120]
    code = j.get("code") if isinstance(j, dict) else st
    return False, None, f"{msg or '请求失败'} (code={code}, http={st})"


def fetch_pending_benefits(at, uid, domain=DEFAULT_DOMAIN, enterprise_id="", host=None):
    """读取当前可领取（active 且未领）的赠送/补偿积分列表。"""
    if enterprise_id:
        return []
    h0 = host or _hosts_for_domain(domain)[0]
    found = []
    for kind, name, read_p, _claim_p in BENEFIT_DEFS:
        got = False
        for p in (read_p, "/v2" + read_p):
            st, j, _raw = _http_post(h0 + p, {}, _billing_headers(at, uid, domain, enterprise_id), timeout=12)
            if st == 404:
                continue
            if st == 200 and isinstance(j, dict) and j.get("code") == 0:
                d = j.get("data") if isinstance(j.get("data"), dict) else {}
                if d.get("active") is True and not d.get("claimed"):
                    try:
                        cr = int(d.get("credit_num") or 0)
                    except Exception:
                        cr = 0
                    found.append({"kind": kind, "name": name, "credit_num": cr})
                got = True
            break
        if not got:
            continue
    return found


def claim_one_benefit(at, uid, kind, domain=DEFAULT_DOMAIN, enterprise_id="", host=None):
    claim_p = None
    for k, _n, _r, c in BENEFIT_DEFS:
        if k == kind:
            claim_p = c
            break
    if not claim_p:
        return False, "未知福利类型"
    h0 = host or _hosts_for_domain(domain)[0]
    for p in (claim_p, "/v2" + claim_p):
        st, j, raw = _http_post(h0 + p, {}, _billing_headers(at, uid, domain, enterprise_id), timeout=15)
        if st == 404:
            continue
        if st == 200 and isinstance(j, dict) and j.get("code") == 0:
            return True, "OK"
        msg = str(j.get("msg") or j.get("error_description") or "") if isinstance(j, dict) else str(raw)[:100]
        return False, msg or f"http={st}"
    return False, "端点404"


def refresh_via_rt(at, rt, domain=DEFAULT_DOMAIN):
    """仅在上游 AT 被拒绝时调用：用 refresh token 换新 token 对。返回 (tokens_dict_or_None, msg)"""
    paths = ["/v2/plugin/auth/token/refresh", "/plugin/auth/token/refresh"]
    last = "无响应"
    for host in _hosts_for_domain(domain):
        for p in paths:
            st, j, raw = _http_post(host + p, {}, {
                "Authorization": "Bearer " + at,
                "X-Refresh-Token": rt,
                "X-Auth-Refresh-Source": "workbuddy",
                "X-Domain": domain or DEFAULT_DOMAIN,
                "Accept": "application/json, text/plain, */*",
            }, timeout=15)
            if st == 404:
                continue
            if st == 200 and isinstance(j, dict):
                d = j.get("data") if isinstance(j.get("data"), dict) else j
                nat = d.get("access_token") or d.get("accessToken")
                nrt = d.get("refresh_token") or d.get("refreshToken") or rt
                if nat and isinstance(nat, str):
                    return {"access_token": nat, "refresh_token": nrt, "expires_in": d.get("expires_in"), "token_type": d.get("token_type") or "Bearer"}, "续期成功"
            msg = str(j.get("msg") or j.get("error_description") or "") if isinstance(j, dict) else str(raw)[:100]
            last = f"{msg} (http={st})"
            return None, last
    return None, last


# ---------------------------------------------------------------------------
# wb-switch 原生条目构造 & token 回写同步
# ---------------------------------------------------------------------------
def build_wbswitch_item_local(at, rt, phone="", nickname="", domain=DEFAULT_DOMAIN, enterprise_id="", enterprise_name="", user_id_fallback=""):
    atp = decode_jwt(at)
    rtp = decode_jwt(rt)
    now_ms = int(time.time() * 1000)
    now_s = now_ms // 1000
    at_exp_s = int(atp.get("exp") or (now_s + 2419200))
    rt_exp_s = int(rtp.get("exp") or (now_s + 2591999))
    uid = atp.get("sub") or user_id_fallback
    nick = nickname or atp.get("preferred_username") or phone or uid[:8]
    scope = atp.get("scope") or "acr offline_access openid email profile roles web-origins"
    sid = atp.get("sid") or ""
    d_clean = domain or DEFAULT_DOMAIN
    auth_raw = {
        "accessToken": at,
        "refreshToken": rt,
        "tokenType": "Bearer",
        "domain": d_clean,
        "expiresIn": max(1, at_exp_s - now_s),
        "refreshExpiresIn": max(1, rt_exp_s - now_s),
        "scope": scope,
        "sessionState": sid,
    }
    profile_raw = {
        "uid": uid, "nickname": nick, "uin": "", "type": "personal", "lastLogin": True,
        "isCreator": False, "isAdmin": False, "pluginEnabled": True,
        "deployStatus": {"statusCode": 0, "statusMsg": "", "detailMsg": ""},
        "accountType": "", "sso": {"domain": "", "domainModifiedTimes": 0}, "idp": "",
        "areaInfoComplete": False, "oneidAccountId": "", "isCurrentOneIdEnterprise": False,
        "isCurrentOneIdPersonal": True, "isFirstLogin": False, "phoneNumber": phone or "",
        "enterpriseId": enterprise_id or None, "enterpriseName": enterprise_name or None,
    }
    item = {
        "id": str(uuid.uuid4()), "uid": uid, "nickname": nick, "email": None,
        "enterpriseName": enterprise_name or None, "enterpriseId": enterprise_id or None,
        "access_token": at, "refresh_token": rt, "token_type": "Bearer", "domain": d_clean,
        "expiresAt": at_exp_s * 1000, "refreshExpiresAt": rt_exp_s * 1000,
        "auth_raw": auth_raw, "profile_raw": profile_raw,
        "createdAt": now_ms, "variant": "cn" if "workbuddy.ai" not in d_clean else "global",
        "refreshedAt": now_ms, "credentials_encrypted": False,
    }
    return item


def merge_tokens_into_wbswitch(new_items, log=None):
    """把 wb-switch 格式条目合并写入 ~/.wb-switch/accounts.json（按 uid 去重、先备份）。"""
    if not new_items:
        return 0
    os.makedirs(os.path.dirname(WB_DB_FILE), exist_ok=True)
    os.makedirs(WB_BACKUP_DIR, exist_ok=True)
    items = []
    if os.path.exists(WB_DB_FILE):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        try:
            shutil.copy2(WB_DB_FILE, os.path.join(WB_BACKUP_DIR, f"accounts.before-pool.{ts}.json"))
        except Exception:
            pass
        old = read_json_safe(WB_DB_FILE)
        if isinstance(old, list):
            items = [x for x in old if isinstance(x, dict)]
    for it in new_items:
        uid = it.get("uid")
        new_list = []
        replaced = False
        for x in items:
            if x.get("uid") == uid:
                keep = dict(it)
                if x.get("id"):
                    keep["id"] = x["id"]
                if x.get("createdAt"):
                    keep["createdAt"] = x["createdAt"]
                new_list.append(keep)
                replaced = True
            else:
                new_list.append(x)
        if not replaced:
            new_list.insert(0, it)
        items = new_list
    save_json_atomic(WB_DB_FILE, items)
    if log:
        log(f"已同步 {len(new_items)} 个账号到 wb-switch 库")
    return len(new_items)


def sync_refreshed_token(uid, old_at, new_at, new_rt):
    """把轮换后的新 AT/RT 同步到本地各存储里持有 old_at 的记录，防止旧 RT 失效导致下次掉线。"""
    now_ms = int(time.time() * 1000)
    now_s = now_ms // 1000
    at_exp_s = int(decode_jwt(new_at).get("exp") or (now_s + 2419200))
    rt_exp_s = int(decode_jwt(new_rt).get("exp") or (now_s + 2591999))

    # 1) wb-switch accounts.json
    try:
        if os.path.exists(WB_DB_FILE):
            old = read_json_safe(WB_DB_FILE)
            if isinstance(old, list):
                changed = False
                for x in old:
                    if not isinstance(x, dict) or x.get("uid") != uid:
                        continue
                    if x.get("access_token") == old_at or (x.get("auth_raw") or {}).get("accessToken") == old_at:
                        x["access_token"] = new_at
                        x["refresh_token"] = new_rt
                        x["expiresAt"] = at_exp_s * 1000
                        x["refreshExpiresAt"] = rt_exp_s * 1000
                        x["refreshedAt"] = now_ms
                        ar = x.get("auth_raw")
                        if isinstance(ar, dict):
                            ar["accessToken"] = new_at
                            ar["refreshToken"] = new_rt
                            ar["expiresIn"] = max(1, at_exp_s - now_s)
                            ar["refreshExpiresIn"] = max(1, rt_exp_s - now_s)
                        changed = True
                if changed:
                    os.makedirs(WB_BACKUP_DIR, exist_ok=True)
                    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                    try:
                        shutil.copy2(WB_DB_FILE, os.path.join(WB_BACKUP_DIR, f"accounts.before-rt-sync.{ts}.json"))
                    except Exception:
                        pass
                    save_json_atomic(WB_DB_FILE, old)
    except Exception:
        pass

    # 2) DSH vault 文件（注意 vault 的 expiresAt 单位为秒）
    try:
        for fp in glob.glob(os.path.join(VAULT_CN_DIR, "*.json")):
            d = read_json_safe(fp)
            if not isinstance(d, dict):
                continue
            if (d.get("account") or {}).get("uid") != uid:
                continue
            a = d.get("auth")
            if not isinstance(a, dict) or a.get("accessToken") != old_at:
                continue
            a["accessToken"] = new_at
            a["refreshToken"] = new_rt
            a["expiresAt"] = at_exp_s
            a["refreshExpiresAt"] = rt_exp_s
            a["lastRefreshTime"] = now_s
            d["refreshedAtMs"] = now_ms
            save_json_atomic(fp, d)
    except Exception:
        pass

    # 3) 后台手动导入库
    try:
        extra = read_json_safe(POOL_EXTRA_FILE)
        if isinstance(extra, list):
            changed = False
            for e in extra:
                if isinstance(e, dict) and e.get("uid") == uid and e.get("access_token") == old_at:
                    e["access_token"] = new_at
                    e["refresh_token"] = new_rt
                    e["ts"] = now_ms
                    changed = True
            if changed:
                save_json_atomic(POOL_EXTRA_FILE, extra)
    except Exception:
        pass
    # 4) 桌面端当前登录若正是此账号旧 AT，同步更新（防桌面端旧 RT 顶号）
    try:
        br = _get_bridge()
        if br is not None:
            br.on_token_refreshed(uid, old_at, new_at, new_rt)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 多来源账号汇总
# ---------------------------------------------------------------------------
_BRIDGE_MOD = None


def _get_bridge():
    global _BRIDGE_MOD
    if _BRIDGE_MOD is not None:
        return _BRIDGE_MOD
    try:
        import wb_link_bridge
        _BRIDGE_MOD = wb_link_bridge
        return _BRIDGE_MOD
    except Exception:
        pass
    import importlib.util
    bases = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bases.append(sys._MEIPASS)
    bases.append(os.path.dirname(os.path.abspath(__file__)))
    for base in bases:
        p = os.path.join(base, "wb_link_bridge.py")
        if os.path.exists(p):
            spec = importlib.util.spec_from_file_location("wb_link_bridge", p)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            _BRIDGE_MOD = m
            return m
    return None


def _record_from_raw(rec, src_label, src_path=""):
    """从多种已知 JSON 结构提取统一字段，返回 dict 或 None。"""
    if not isinstance(rec, dict):
        return None
    auth = rec.get("auth") if isinstance(rec.get("auth"), dict) else {}
    auth_raw = rec.get("auth_raw") if isinstance(rec.get("auth_raw"), dict) else {}
    acc = rec.get("account") if isinstance(rec.get("account"), dict) else {}
    acc_raw = rec.get("accountRaw") if isinstance(rec.get("accountRaw"), dict) else {}
    prof = rec.get("profile_raw") if isinstance(rec.get("profile_raw"), dict) else {}

    at = rec.get("access_token") or rec.get("accessToken") or auth.get("accessToken") or auth_raw.get("accessToken") or ""
    rt = rec.get("refresh_token") or rec.get("refreshToken") or auth.get("refreshToken") or auth_raw.get("refreshToken") or ""
    # 加密凭据（例如 WorkBuddy 桌面 auth.info 里的 $wbEncrypted 字典）跳过
    if not isinstance(at, str) or not at.startswith("ey"):
        return None
    if not isinstance(rt, str) or not rt.startswith("ey"):
        rt = ""

    atp = decode_jwt(at)
    uid = rec.get("uid") or acc.get("uid") or acc_raw.get("uid") or atp.get("sub") or ""
    if not uid:
        return None

    nickname = (rec.get("nickname") or acc.get("nickname") or acc_raw.get("nickname")
                or prof.get("nickname") or atp.get("preferred_username") or "")
    phone = (rec.get("phone") or prof.get("phoneNumber") or (rec.get("_source") or {}).get("phone")
             or acc.get("phoneNumber") or acc_raw.get("phoneNumber") or "")
    if not phone:
        # 昵称本身常是手机号或脱敏号，原样保留在昵称里，手机号栏留空
        pass

    domain = _clean_domain(rec.get("domain") or auth.get("domain") or auth_raw.get("domain") or DEFAULT_DOMAIN)
    ent_id = (rec.get("enterpriseId") or prof.get("enterpriseId") or acc.get("enterpriseId")
              or acc_raw.get("enterpriseId") or atp.get("enterpriseId") or "")
    ent_name = (rec.get("enterpriseName") or prof.get("enterpriseName") or acc.get("enterpriseName")
                or acc_raw.get("enterpriseName") or "")

    def _to_ms(v):
        try:
            iv = int(v or 0)
            if iv <= 0:
                return 0
            return iv if iv > 10**11 else iv * 1000
        except Exception:
            return 0

    ts = (int(rec.get("refreshedAtMs") or 0) or _to_ms(rec.get("refreshedAt")) or _to_ms(rec.get("ts"))
          or _to_ms(rec.get("imported_at")) or _to_ms(rec.get("lastRefreshTime"))
          or (int(atp.get("iat") or 0) * 1000))
    if not ts and src_path:
        try:
            ts = int(os.path.getmtime(src_path) * 1000)
        except Exception:
            pass

    uin = str(rec.get("uin") or acc.get("uin") or acc_raw.get("uin") or prof.get("uin") or "")
    if "*" in uin:
        uin = ""
    return {
        "uid": str(uid),
        "nickname": str(nickname or ""),
        "phone": str(phone or ""),
        "uin": uin,
        "domain": domain,
        "enterprise_id": str(ent_id or ""),
        "enterprise_name": str(ent_name or ""),
        "at": at,
        "rt": rt,
        "ts": ts,
        "src": src_label,
        "path": src_path,
    }


def _iter_json_records(obj):
    if isinstance(obj, list):
        for it in obj:
            if isinstance(it, dict):
                yield it
    elif isinstance(obj, dict):
        # 原生导出可能有 accounts 列表
        if isinstance(obj.get("accounts"), list):
            for it in obj["accounts"]:
                if isinstance(it, dict):
                    yield it
        else:
            yield obj


def _is_good_nick(n):
    if not n or n == "-" or n.startswith("uid_"):
        return False
    return True


def collect_pool_accounts():
    """扫描所有来源，按 UID 合并，返回账号列表（每个账号带候选 token 列表与来源）。"""
    raw_records = []
    # 1) wb-switch 账号库
    db = read_json_safe(WB_DB_FILE)
    for r in _iter_json_records(db):
        x = _record_from_raw(r, "wb-switch", WB_DB_FILE)
        if x:
            raw_records.append(x)

    # 2) DSH 号池保险库（国区）
    for fp in sorted(glob.glob(os.path.join(VAULT_CN_DIR, "*.json"))):
        d = read_json_safe(fp)
        for r in _iter_json_records(d):
            x = _record_from_raw(r, "DSH号池", fp)
            if x:
                raw_records.append(x)

    # 3) 本工具输出目录（只扫常见导出前缀，跳过报告文件）
    for fp in sorted(glob.glob(os.path.join(OUT_DIR, "*.json"))):
        bn = os.path.basename(fp)
        if bn.startswith("账号积分与签到统计"):
            continue
        if not (bn.startswith("wb_") or "批量导入" in bn or "导入" in bn):
            continue
        for r in _iter_json_records(read_json_safe(fp)):
            x = _record_from_raw(r, "工具输出", fp)
            if x:
                raw_records.append(x)

    # 4) 桌面 wb_*.json 单号导出
    for fp in sorted(glob.glob(os.path.join(HOME, "Desktop", "wb_*.json"))):
        for r in _iter_json_records(read_json_safe(fp)):
            x = _record_from_raw(r, "桌面JSON", fp)
            if x:
                raw_records.append(x)

    # 5) 后台手动导入库（标记为后台导入，优先级最高用于导入意图）
    extra = read_json_safe(POOL_EXTRA_FILE)
    for e in _iter_json_records(extra):
        r = dict(e) if isinstance(e, dict) else {}
        if r.get("ts") is None:
            r["ts"] = int(r.get("imported_at") or 0)
        x = _record_from_raw(r, "后台导入", POOL_EXTRA_FILE)
        if x:
            # 不人为把旧 token 的时间戳刷成导入时间：保留 token 自身的 lastRefreshTime / JWT iat，保证优先挑最新 token
            _atp = decode_jwt(x["at"])
            _real_ts = int(_atp.get("iat") or 0) * 1000 or x["ts"]
            x["ts"] = min(x["ts"], _real_ts) if _real_ts else x["ts"]
            raw_records.append(x)

    # 6) WorkBuddy 桌面端（含加密 auth.info 解密 + wb-switch 历史备份 .info）
    try:
        br = _get_bridge()
        if br is not None:
            for d in br.read_desktop_accounts(include_history=True):
                for t in (d.get("tokens") or [])[:3]:
                    x = _record_from_raw({
                        "uid": d["uid"], "nickname": d.get("nickname"), "phone": d.get("phone"),
                        "uin": d.get("uin") or "", "domain": d.get("domain") or DEFAULT_DOMAIN,
                        "access_token": t["at"], "refresh_token": t.get("rt") or "", "ts": t.get("ts") or 0,
                    }, t.get("src") or "桌面端", d.get("path") or "")
                    if x:
                        x["uin"] = d.get("uin") or ""
                        raw_records.append(x)
    except Exception:
        pass

    by_uid = {}
    for x in raw_records:
        uid = x["uid"]
        if uid not in by_uid:
            by_uid[uid] = {
                "uid": uid,
                "nickname": x["nickname"],
                "phone": x["phone"],
                "uin": x.get("uin") or "",
                "enterprise_id": x["enterprise_id"],
                "enterprise_name": x["enterprise_name"],
                "domain": x["domain"],
                "sources": [],
                "_tok_map": {},
                "_nick_cands": [],
            }
        e = by_uid[uid]
        if x["src"] not in e["sources"]:
            e["sources"].append(x["src"])
        if not e.get("uin") and x.get("uin"):
            e["uin"] = x["uin"]
        if not e["phone"] and x["phone"]:
            e["phone"] = x["phone"]
        if not e["enterprise_id"] and x["enterprise_id"]:
            e["enterprise_id"] = x["enterprise_id"]
            e["enterprise_name"] = x["enterprise_name"]
        if _is_good_nick(x["nickname"]):
            # 来源优先级：wb-switch / 后台导入 > 工具输出 / 桌面 > DSH号池（后者常用脱敏手机号或“-”）
            prio = {"wb-switch": 4, "后台导入": 4, "桌面端当前": 4, "扩展端当前": 4, "工具输出": 3,
                    "桌面JSON": 3, "wb-switch备份": 3, "DSH号池": 2}.get(x["src"], 1)
            e["_nick_cands"].append((prio, x["ts"], x["nickname"]))
        if x["at"] not in e["_tok_map"]:
            e["_tok_map"][x["at"]] = {
                "at": x["at"], "rt": x["rt"], "ts": x["ts"], "src": x["src"], "domain": x["domain"], "uin": x.get("uin") or "",
            }
        else:
            old = e["_tok_map"][x["at"]]
            if x["rt"] and not old["rt"]:
                old["rt"] = x["rt"]
            old["ts"] = max(old["ts"], x["ts"])

    out = []
    for uid, e in by_uid.items():
        toks = sorted(e["_tok_map"].values(), key=lambda t: (t["ts"], 1 if t["rt"] else 0), reverse=True)
        # 候选里：把“有 RT 的最新 token”优先排前
        nicks = sorted(e["_nick_cands"], key=lambda v: (v[0], v[1]), reverse=True)
        nick = nicks[0][2] if nicks else (e["phone"] or uid[:8])
        e["nickname"] = nick
        e["tokens"] = toks[:4]
        del e["_tok_map"]
        del e["_nick_cands"]
        out.append(e)
    # 防御性兜底：已在全机删除并写入防复活名单的 uid 不再显示/参与统计
    try:
        _raw_blk = read_json_safe(DELETED_UIDS_FILE)
        _blk = {str(x) for x in _raw_blk} if isinstance(_raw_blk, list) else set()
        if _blk:
            out = [e for e in out if str(e["uid"]) not in _blk]
    except Exception:
        pass
    # 按来源顺序：wb-switch 优先，再按昵称排序，方便阅读
    out.sort(key=lambda a: (0 if "wb-switch" in a["sources"] else 1, a["nickname"]))
    return out


def import_accounts_from_files(paths, also_sync_wbswitch=True, log=None):
    """从用户选择的 JSON 文件导入账号到后台导入库（可选同时合并进 wb-switch 账号库）。"""
    extra = read_json_safe(POOL_EXTRA_FILE)
    if not isinstance(extra, list):
        extra = []
    existing_keys = {(e.get("uid"), e.get("access_token")) for e in extra if isinstance(e, dict)}

    errors = []
    touched = []
    added_tokens = 0
    for fp in paths:
        d = read_json_safe(fp)
        recs = list(_iter_json_records(d))
        if not recs:
            errors.append(f"{os.path.basename(fp)}：文件为空或不是有效 JSON")
            continue
        parsed_any = False
        for r in recs:
            x = _record_from_raw(r, "后台导入", fp)
            if not x:
                continue
            parsed_any = True
            now_ms = int(time.time() * 1000)
            x["ts"] = now_ms
            # 如果同 uid 已有更新的 token 在池里，不动其排序但记录本次导入的时间戳
            key = (x["uid"], x["at"])
            if key not in existing_keys:
                existing_keys.add(key)
                added_tokens += 1
            else:
                for e in extra:
                    if isinstance(e, dict) and e.get("uid") == x["uid"] and e.get("access_token") == x["at"]:
                        e["ts"] = now_ms
                        e["imported_at"] = now_ms
            extra.append({
                "uid": x["uid"], "nickname": x["nickname"], "phone": x["phone"],
                "domain": x["domain"], "enterprise_id": x["enterprise_id"], "enterprise_name": x["enterprise_name"],
                "access_token": x["at"], "refresh_token": x["rt"],
                "ts": now_ms, "imported_at": now_ms,
            })
            # 去掉重复 (uid, access_token) 条目，只留最新一条
            seen = set()
            dedup = []
            for item in reversed(extra):
                k = (item.get("uid"), item.get("access_token"))
                if k in seen:
                    continue
                seen.add(k)
                dedup.append(item)
            extra = list(reversed(dedup))
            if x["uid"] not in touched:
                touched.append(x["uid"])

            if also_sync_wbswitch:
                it = build_wbswitch_item_local(
                    x["at"], x["rt"], phone=x["phone"], nickname=x["nickname"],
                    domain=x["domain"], enterprise_id=x["enterprise_id"], enterprise_name=x["enterprise_name"],
                    user_id_fallback=x["uid"],
                )
                try:
                    merge_tokens_into_wbswitch([it])
                except Exception as e:
                    if log:
                        log(f"同步 wb-switch 失败（不影响后台使用）：{e}")
        if not parsed_any:
            errors.append(f"{os.path.basename(fp)}：未识别到有效的 access_token / accessToken")

    save_json_atomic(POOL_EXTRA_FILE, extra)
    # 用户主动重新导入 JSON：自动解除这些 uid 的防复活屏蔽
    if touched:
        try:
            _bd = read_json_safe(DELETED_UIDS_FILE)
            if isinstance(_bd, list) and _bd:
                _tset = set(str(u) for u in touched)
                _nd = [x for x in _bd if str(x) not in _tset]
                if len(_nd) != len(_bd):
                    save_json_atomic(DELETED_UIDS_FILE, _nd)
        except Exception:
            pass
    return {"uids": touched, "added_tokens": added_tokens, "errors": errors}


def purge_accounts_admin(uids, meta=None, options=None, log=None):
    """调用 wb_link_bridge.purge_accounts_everywhere 执行全来源物理删除并复检 0 残留。"""
    br = _get_bridge()
    if br is None:
        raise RuntimeError("未找到 wb_link_bridge 模块，无法执行全来源删除")
    return br.purge_accounts_everywhere(uids, meta=meta, options=options, log=log)


# ---------------------------------------------------------------------------
# 单账号检测 & 签到动作
# ---------------------------------------------------------------------------
def _refresh_and_sync(acct, tok, domain):
    at, rt = tok["at"], tok["rt"]
    if not rt:
        return None, "无 refresh_token"
    nt, msg = refresh_via_rt(at, rt, domain)
    if not nt:
        return None, f"RT续期失败：{msg}"
    new_at, new_rt = nt["access_token"], nt.get("refresh_token") or rt
    ok, credits, pkg_cnt, st, info, host = query_credits(new_at, acct["uid"], domain, acct.get("enterprise_id", ""))
    if not ok:
        return None, f"RT续期后积分接口仍拒绝 ({info})"
    sync_refreshed_token(acct["uid"], at, new_at, new_rt)
    return (new_at, new_rt, host, True), "RT续期成功并已同步本地账号库"


def _fill_checkin_and_benefits(res, at, uid, domain, enterprise_id, host=None):
    ok_ck, sd, msg_ck = query_checkin_status(at, uid, domain, enterprise_id, host=host)
    if ok_ck and sd:
        res["ck_active"] = sd["active"]
        res["today_checked_in"] = sd["today_checked_in"]
        res["streak_days"] = sd["streak_days"]
        res["cumulative_days"] = sd["cumulative_days"]
        res["daily_credit"] = sd["daily_credit"]
        res["total_ck_credits"] = sd["total_credits"]
        res["ck_host"] = sd["host"]
    else:
        res["ck_active"] = None if not enterprise_id else False
        res["today_checked_in"] = None
        res["ck_err"] = msg_ck
        res["ck_host"] = host or _hosts_for_domain(domain)[0]
    res["pending_benefits"] = fetch_pending_benefits(at, uid, domain, enterprise_id, host=res.get("ck_host"))


def inspect_account(acct, allow_refresh=True):
    """检测单个账号可用性、积分、签到状态、待领福利（只读，不签到）。"""
    uid = acct["uid"]
    ent_id = acct.get("enterprise_id") or ""
    domain = acct.get("domain") or DEFAULT_DOMAIN
    first_tok = acct["tokens"][0] if acct["tokens"] else {"at": "", "rt": ""}
    at0_exp = int(decode_jwt(first_tok["at"]).get("exp") or 0)
    rt0_exp = int(decode_jwt(first_tok["rt"]).get("exp") or 0)

    res = {
        "uid": uid,
        "nickname": acct.get("nickname") or uid[:8],
        "phone": acct.get("phone") or "",
        "enterprise_id": ent_id,
        "enterprise_name": acct.get("enterprise_name") or "",
        "domain": domain,
        "sources": list(acct.get("sources") or []),
        "sources_str": "/".join(acct.get("sources") or []),
        "usable": False,
        "refreshed": False,
        "credits": None,
        "credits_text": "-",
        "pkg_count": 0,
        "at_exp": fmt_ts(at0_exp * 1000) if at0_exp else "-",
        "rt_exp": fmt_ts(rt0_exp * 1000) if rt0_exp else "-",
        "ck_active": None,
        "today_checked_in": None,
        "streak_days": 0,
        "cumulative_days": 0,
        "daily_credit": 100,
        "total_ck_credits": 0,
        "pending_benefits": [],
        "status_text": "检测中…",
        "note": "",
        "gained_this_run": 0,
        "ck_action": "",
        "ck_action_msg": "",
        "_at": first_tok["at"],
        "_rt": first_tok["rt"],
        "_host": None,
    }

    last_note = "无可用 token"
    auth_failed = False
    # 依次尝试候选 token（最多前 3 个不同 AT），只要有一份可用即判该账号可用
    tried_at = set()
    for idx, tok in enumerate(acct.get("tokens") or []):
        if idx >= 3:
            break
        at, rt = tok.get("at") or "", tok.get("rt") or ""
        if not at or at in tried_at:
            continue
        tried_at.add(at)
        t_domain = domain or tok.get("domain") or DEFAULT_DOMAIN
        ok, credits, pkg_cnt, st, info, host = query_credits(at, uid, t_domain, ent_id)
        used_at, used_rt = at, rt
        refreshed = False

        if not ok and st in (401, 403):
            auth_failed = True
            last_note = f"AT被拒({info or st})" + ("" if rt else "，且无RT")
            if allow_refresh and rt:
                rres, rmsg = _refresh_and_sync(acct, tok, t_domain)
                if rres:
                    used_at, used_rt, host, refreshed = rres
                    ok = True
                    ok, credits, pkg_cnt, st, info, host = query_credits(used_at, uid, t_domain, ent_id)
                    last_note = rmsg if not ok else last_note
                else:
                    last_note = rmsg

        if ok:
            res["usable"] = True
            res["refreshed"] = refreshed
            res["credits"] = credits
            res["credits_text"] = fmt_num(credits)
            res["pkg_count"] = pkg_cnt
            res["status_text"] = "✅ 可用·RT续期" if refreshed else "✅ 可用"
            at_exp_s = int(decode_jwt(used_at).get("exp") or 0)
            rt_exp_s = int(decode_jwt(used_rt).get("exp") or 0)
            if at_exp_s:
                res["at_exp"] = fmt_ts(at_exp_s * 1000)
            if rt_exp_s:
                res["rt_exp"] = fmt_ts(rt_exp_s * 1000)
            res["_at"] = used_at
            res["_rt"] = used_rt
            res["_host"] = host
            _fill_checkin_and_benefits(res, used_at, uid, t_domain, ent_id, host=host)
            if refreshed:
                res["note"] = "AT过期已自动用RT续期"
            return res
        else:
            if st in (401, 403):
                auth_failed = True
            last_note = f"积分接口失败：{info or st}"

    res["usable"] = False
    res["status_text"] = "❌ 不可用" if auth_failed else "⚠️ 查询失败"
    res["note"] = last_note[:90]
    return res


def perform_checkin(res, claim_benefits=True, log=None):
    """对已检测账号执行签到（内部再次实时查询状态保证幂等）。原地更新并返回 res。"""
    log = log or (lambda _m: None)
    uid = res["uid"]
    name = res.get("nickname") or uid[:8]
    at, domain, ent_id = res.get("_at") or "", res.get("domain") or DEFAULT_DOMAIN, res.get("enterprise_id") or ""
    res["gained_this_run"] = 0
    res["ck_action"] = ""
    res["ck_action_msg"] = ""

    if not res.get("usable") or not at:
        res["ck_action"] = "skip"
        res["ck_action_msg"] = "账号不可用，跳过签到"
        return res

    gained_total = 0
    msgs = []

    # 1) 每日签到：先实时查一次状态，已签不发写请求
    ok_st, sd, msg_st = query_checkin_status(at, uid, domain, ent_id, host=res.get("ck_host"))
    if ok_st and sd:
        res["ck_host"] = sd["host"]
        res["ck_active"] = sd["active"]
        res["today_checked_in"] = sd["today_checked_in"]
        res["streak_days"] = sd["streak_days"]
        res["cumulative_days"] = sd["cumulative_days"]
        res["daily_credit"] = sd["daily_credit"]
        res["total_ck_credits"] = sd["total_credits"]

        if not sd["active"]:
            res["ck_action"] = "inactive"
            msgs.append("签到活动未开启")
        elif sd["today_checked_in"]:
            res["ck_action"] = "already"
            msgs.append(f"今日已签到（连签{sd['streak_days']}天）")
        else:
            ok_c, cdata, cmsg = claim_daily_checkin(at, uid, domain, ent_id, host=sd["host"])
            if ok_c:
                c = 0
                b = 0
                try:
                    c = int(cdata.get("credit") or 0)
                    b = int(cdata.get("bonus_credit") or 0)
                except Exception:
                    pass
                gained_total += c + b
                res["ck_action"] = "checked"
                # 签到后复查状态与积分
                ok_s2, sd2, _ = query_checkin_status(at, uid, domain, ent_id, host=res["ck_host"])
                if ok_s2 and sd2:
                    res["today_checked_in"] = sd2["today_checked_in"]
                    res["streak_days"] = sd2["streak_days"]
                    res["cumulative_days"] = sd2["cumulative_days"]
                    res["total_ck_credits"] = sd2["total_credits"]
                else:
                    res["today_checked_in"] = True
                    res["streak_days"] = int(cdata.get("streak_days") or (res.get("streak_days") or 0) + 1)
                msgs.append(f"签到成功 +{fmt_num(c + b)} 积分，连签 {res['streak_days']} 天")
                log(f"[{log_time()}] {name} 签到成功 +{fmt_num(c + b)}，连签 {res['streak_days']} 天")
            else:
                # 并发/已签错误兜底：复查一次，若已签视为已签到
                ok_s2, sd2, _ = query_checkin_status(at, uid, domain, ent_id, host=res["ck_host"])
                if ok_s2 and sd2 and sd2["today_checked_in"]:
                    res["today_checked_in"] = True
                    res["streak_days"] = sd2["streak_days"]
                    res["total_ck_credits"] = sd2["total_credits"]
                    res["ck_action"] = "already"
                    msgs.append(f"今日已签到（连签{sd2['streak_days']}天）")
                else:
                    res["ck_action"] = "fail"
                    msgs.append(f"签到失败：{cmsg}")
                    log(f"[{log_time()}] {name} 签到失败：{cmsg}")
    else:
        res["ck_action"] = "fail"
        if ent_id or "10001" in str(msg_st):
            msgs.append("企业账号无消费者每日签到")
        else:
            msgs.append(f"签到状态查询失败：{str(msg_st)[:60]}")

    # 2) 可领赠送/补偿福利（先查后领，幂等）
    if claim_benefits and not ent_id:
        pb = fetch_pending_benefits(at, uid, domain, ent_id, host=res.get("ck_host"))
        claimed_names = []
        for item in pb:
            okb, bmsg = claim_one_benefit(at, uid, item["kind"], domain, ent_id, host=res.get("ck_host"))
            if okb:
                gained_total += item.get("credit_num") or 0
                claimed_names.append(f"{item['name']}+{item.get('credit_num', 0)}")
                log(f"[{log_time()}] {name} 领取{item['name']} +{item.get('credit_num', 0)}")
            else:
                msgs.append(f"{item['name']}领取失败({bmsg[:30]})")
        if claimed_names:
            msgs.append("领福利：" + "、".join(claimed_names))
        # 重新读取待领列表（已领的应消失）
        res["pending_benefits"] = fetch_pending_benefits(at, uid, domain, ent_id, host=res.get("ck_host"))
    else:
        res["pending_benefits"] = []

    # 3) 有领取动作时刷新积分显示，确保积分总额与签到同步
    if gained_total > 0 or res.get("ck_action") in ("checked", "already"):
        ok_cr, cr, pc, _st, _inf, _h = query_credits(at, uid, domain, ent_id, fixed_host=res.get("ck_host"))
        if ok_cr:
            res["credits"] = cr
            res["credits_text"] = fmt_num(cr)
            res["pkg_count"] = pc

    res["gained_this_run"] = gained_total
    res["ck_action_msg"] = "；".join(msgs)
    res["note"] = res["ck_action_msg"]
    return res


def checkin_display(res):
    if not res.get("usable"):
        return "—"
    if res.get("ck_action") == "checked":
        s = res.get("streak_days") or 0
        return f"✔ 本次已签(+{fmt_num(res.get('gained_this_run') or 0)})"
    if res.get("ck_action") == "fail":
        return "❌ 签到失败"
    if res.get("ck_active") is False:
        return "➖ 活动未开启" if not res.get("enterprise_id") else "➖ 企业版无签到"
    if res.get("today_checked_in") is True:
        s = res.get("streak_days") or 0
        return f"✔ 已签到" + (f"(连签{s}天)" if s else "")
    if res.get("today_checked_in") is False:
        dc = res.get("daily_credit") or 100
        return f"⏳ 未签到(领{fmt_num(dc)})"
    return "未读取"


# ---------------------------------------------------------------------------
# DSH 插件（dsh-connect-workbuddy）当前使用/号池成员标识计算
# ---------------------------------------------------------------------------
def compute_dsh_plugin_roles(base_accts=None):
    """
    查询 DSH 所用插件 dsh-connect-workbuddy 的实时状态（/usage），计算本表每个 uid 的角色：
      current     -> ⭐ DSH当前使用（插件当前生效账号；号池轮询开启且入池则显示「⭐ 当前用·轮询中」）
      pool_eff    -> ● 号池轮询中（在有效轮询成员内）
      pool_member -> ● 号池成员（在号池成员名单内但未进当前有效轮询）
      vault       -> ○ 仅Vault未入池（在插件账号库/Vault里，但未勾选进号池）
      ""          -> —（不在 DSH 插件中）
    返回 (roles_dict, meta_dict)。纯网络/文件读取，可在后台线程安全调用。
    """
    roles = {}
    meta = {"online": False}
    br = _get_bridge()
    if br is None:
        return roles, meta
    u = br.plugin_get_usage()
    if not isinstance(u, dict):
        return roles, meta

    pool = u.get("pool") or {}
    pool_enabled = bool(pool.get("enabled"))
    members = {x for x in (pool.get("memberAccountIds") or []) if x}
    eff_raw = pool.get("effectiveMemberAccountIds")
    effective = {x for x in (eff_raw if isinstance(eff_raw, list) and eff_raw else (pool.get("memberAccountIds") or [])) if x}
    u_accts = {a.get("id"): a for a in (u.get("accounts") or []) if isinstance(a, dict) and a.get("id")}
    plugin_ids = set(u_accts.keys())

    cur_id = u.get("accountId") or ""
    sel_ids = {aid for aid, a in u_accts.items() if a.get("selected")}
    cur_name = ""
    if cur_id and cur_id in u_accts:
        cur_name = u_accts[cur_id].get("accountName") or ""
    if not cur_name:
        cur_name = u.get("accountName") or ""

    if base_accts is None:
        try:
            base_accts = collect_pool_accounts()
        except Exception:
            base_accts = []

    # 1) 通过本地 Vault 文件里的 JWT sub 精确关联「插件24位 accountId -> 账号 uid」
    uid_pids = {}
    try:
        for fp in glob.glob(os.path.join(VAULT_CN_DIR, "*.json")):
            fid = os.path.basename(fp)[:-5]
            if len(fid) != 24:
                continue
            d = read_json_safe(fp) or {}
            at = ((d.get("auth") or {}).get("accessToken")
                  or (d.get("credential") or {}).get("accessToken") or "")
            sub = str(decode_jwt(at).get("sub") or d.get("uid") or "") if at else str(d.get("uid") or "")
            if sub:
                uid_pids.setdefault(sub, set()).add(fid)
    except Exception:
        pass

    # 2) 再用 canonical hash 规则补齐未落本地 Vault 的候选映射
    for a in base_accts:
        uid = str(a.get("uid") or "")
        if not uid:
            continue
        nicks = [a.get("nickname") or ""]
        uins = [str(a.get("uin") or "")]
        for t in (a.get("tokens") or []):
            at = t.get("at") or ""
            if at:
                tp = decode_jwt(at)
                if tp.get("uin"):
                    uins.append(str(tp["uin"]))
        cands = {br.plugin_account_id(uid, "", nicks[0])}
        for un in uins:
            if un:
                cands.add(br.plugin_account_id(uid, un, ""))
                cands.add(br.plugin_account_id(uid, "", un))
        for c in cands:
            if c in plugin_ids:
                uid_pids.setdefault(uid, set()).add(c)

    for a in base_accts:
        uid = str(a.get("uid") or "")
        pids = uid_pids.get(uid, set())
        is_cur = bool(cur_id and cur_id in pids) or (not cur_id and bool(pids & sel_ids))
        in_members = bool(pids & members)
        in_eff = bool(pids & effective)
        if is_cur:
            role = "current"
            if pool_enabled and in_members:
                badge = "⭐ 当前用·轮询中"
            else:
                badge = "⭐ DSH当前使用"
            nprefix = "⭐"
        elif pool_enabled and in_eff:
            role = "pool_eff"
            badge = "● 号池轮询中"
            nprefix = ""
        elif in_members:
            role = "pool_member"
            badge = "● 号池成员" if pool_enabled else "● 号池成员(池关)"
            nprefix = ""
        elif pids:
            role = "vault"
            badge = "○ 仅Vault未入池"
            nprefix = ""
        else:
            role = ""
            badge = "—"
            nprefix = ""
        roles[uid] = {"dsh_role": role, "dsh_badge": badge, "dsh_nick_prefix": nprefix, "plugin_ids": sorted(pids)}

    meta = {
        "online": True,
        "cur_id": cur_id,
        "cur_name": cur_name,
        "pool_enabled": pool_enabled,
        "member_count": len(members),
        "eff_count": len(effective),
        "plugin_count": len(plugin_ids),
    }
    return roles, meta


def compute_stats(results):
    results = list(results)
    total = len(results)
    usable = [r for r in results if r.get("usable")]
    unusable_cnt = total - len(usable)
    credits_vals = [float(r["credits"]) for r in usable if r.get("credits") is not None]
    total_credits = sum(credits_vals)
    avg_credits = (total_credits / len(credits_vals)) if credits_vals else 0.0
    ck_active_items = [r for r in usable if r.get("ck_active") is True]
    signed_cnt = sum(1 for r in ck_active_items if r.get("today_checked_in"))
    unsigned_cnt = sum(1 for r in ck_active_items if r.get("today_checked_in") is False)
    gained_total = sum(int(r.get("gained_this_run") or 0) for r in results)
    ck_total_credits = sum(int(r.get("total_ck_credits") or 0) for r in usable)
    pending_cnt = sum(1 for r in usable if r.get("pending_benefits"))
    return {
        "total": total,
        "usable": len(usable),
        "unusable": unusable_cnt,
        "total_credits": total_credits,
        "avg_credits": avg_credits,
        "signed_today": signed_cnt,
        "unsigned_today": unsigned_cnt,
        "gained_this_run": gained_total,
        "ck_total_credits": ck_total_credits,
        "pending_benefit_accounts": pending_cnt,
        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def write_report(results):
    """把本次统计快照写入 ~/.wb-link-tool/输出/账号积分与签到统计.json（不写入明文 token）。"""
    stats = compute_stats(results)
    items = []
    for r in results:
        items.append({
            "uid": r["uid"], "nickname": r.get("nickname"), "phone": r.get("phone"),
            "usable": r.get("usable"), "status": r.get("status_text"),
            "credits": r.get("credits"), "pkg_count": r.get("pkg_count"),
            "checkin_status_text": checkin_display(r),
            "today_checked_in": r.get("today_checked_in"),
            "checkin_active": r.get("ck_active"),
            "streak_days": r.get("streak_days"), "cumulative_days": r.get("cumulative_days"),
            "gained_this_run": r.get("gained_this_run") or 0,
            "ck_total_credits": r.get("total_ck_credits"),
            "pending_benefits": r.get("pending_benefits") or [],
            "at_exp": r.get("at_exp"), "rt_exp": r.get("rt_exp"),
            "sources": r.get("sources"), "note": r.get("note"),
        })
    report = {"stats": stats, "accounts": items}
    try:
        save_json_atomic(POOL_REPORT_FILE, report)
    except Exception:
        pass
    return report


def run_batch(collect_or_results, mode="refresh", allow_refresh=True, claim_benefits=True, uids_filter=None, progress_cb=None, log_cb=None):
    """供 CLI 和 GUI 工作线程共同调用的批处理入口。
    mode='refresh' -> 只检测；mode='checkin' -> 先检测（不可用的跳过），可用账号再执行签到。
    返回 (results_list, stats_dict, report_dict)
    """
    log_cb = log_cb or (lambda _m: None)
    if isinstance(collect_or_results, list) and (not collect_or_results or "tokens" in collect_or_results[0]):
        accts = collect_or_results
        if uids_filter is not None:
            uset = set(uids_filter)
            accts = [a for a in accts if a["uid"] in uset]
        total = len(accts)
        results = [None] * total

        def _one(i, a):
            r = inspect_account(a, allow_refresh=allow_refresh)
            results[i] = r
            if progress_cb:
                try:
                    progress_cb(i + 1, total, r, "refresh")
                except Exception:
                    pass
            return r

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(lambda t: _one(*t), enumerate(accts)))
        if mode == "refresh":
            stats = compute_stats(results)
            rep = write_report(results)
            return results, stats, rep
        # 接着对可用账号批量签到
        targets = [(i, r) for i, r in enumerate(results) if r and r.get("usable")]
        ttotal = len(targets)
        tdone = [0]
        lock = threading.Lock()

        def _ck(item):
            i, r = item
            r2 = perform_checkin(r, claim_benefits=claim_benefits, log=log_cb)
            with lock:
                tdone[0] += 1
                if progress_cb:
                    try:
                        progress_cb(tdone[0], ttotal, r2, "checkin")
                    except Exception:
                        pass
            return r2

        if targets:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                list(ex.map(_ck, targets))
        # 不可用的行也保留在结果里
        final_results = [r for r in results if r is not None]
        stats = compute_stats(final_results)
        rep = write_report(final_results)
        return final_results, stats, rep

    # 传入的是已检测的 results 列表，仅对这些执行签到
    results = list(collect_or_results)
    if uids_filter is not None:
        uset = set(uids_filter)
        results = [r for r in results if r["uid"] in uset]
    ttotal = len(results)
    tdone = [0]
    lock = threading.Lock()

    def _ck2(r):
        r2 = perform_checkin(r, claim_benefits=claim_benefits, log=log_cb)
        with lock:
            tdone[0] += 1
            if progress_cb:
                try:
                    progress_cb(tdone[0], ttotal, r2, "checkin")
                except Exception:
                    pass
        return r2

    if results:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            list(ex.map(_ck2, results))
    stats = compute_stats(results)
    rep = write_report(results)
    return results, stats, rep


# ---------------------------------------------------------------------------
# CLI：--stats 查积分统计 / --checkin 一键签到
# ---------------------------------------------------------------------------
def cli_pool(do_checkin=False, claim_benefits=True):
    safe_print(f"[{log_time()}] 正在扫描本机账号（wb-switch / DSH号池 / 工具输出 / 后台导入）...")
    accts = collect_pool_accounts()
    safe_print(f"共发现 {len(accts)} 个不同账号，开始{'查询积分并一键签到' if do_checkin else '查询积分与签到状态'}...")

    def on_progress(done, total, r, phase):
        tag = "签到" if phase == "checkin" else "检测"
        ck = checkin_display(r)
        safe_print(f"  [{tag} {done}/{total}] {r.get('nickname')} ({r.get('phone') or r['uid'][:8]}) "
                   f"{'可用' if r.get('usable') else '不可用'} 积分={r.get('credits_text')} 签到={ck} {r.get('ck_action_msg') or ''}")

    results, stats, _rep = run_batch(
        accts, mode=("checkin" if do_checkin else "refresh"),
        allow_refresh=True, claim_benefits=claim_benefits, progress_cb=on_progress,
        log_cb=lambda m: safe_print("   ", m),
    )
    safe_print("\n================ 账号积分与签到统计 ================")
    for r in results:
        safe_print(f"{(r.get('nickname') or '')[:12]:<12} | {(r.get('phone') or '-'):<16} | {r.get('status_text'):<10} | "
                   f"积分 {r.get('credits_text'):>10} | {checkin_display(r):<20} | {r.get('sources_str')}")
    safe_print("----------------------------------------------------")
    safe_print(f"账号总数：{stats['total']} | 可用：{stats['usable']} | 失效：{stats['unusable']}")
    safe_print(f"可用账号剩余总积分：{fmt_num(stats['total_credits'])}（平均 {fmt_num(stats['avg_credits'])}）")
    safe_print(f"今日已签到：{stats['signed_today']} | 未签到：{stats['unsigned_today']}")
    if do_checkin:
        safe_print(f"本次签到新领积分合计：+{fmt_num(stats['gained_this_run'])}")
    safe_print(f"详细报告已保存：{POOL_REPORT_FILE}")
    return 0


def dump_cli_snapshot(do_checkin):
    """供 --windowed 打包程序调用 CLI 时留下可核验快照（同时仍写统计报告）。"""
    accts = collect_pool_accounts()
    results, stats, rep = run_batch(
        accts, mode=("checkin" if do_checkin else "refresh"),
        allow_refresh=True, claim_benefits=True,
    )
    p = os.path.join(DATA_DIR, "pool_cli_last.json")
    save_json_atomic(p, rep)
    safe_print(f"CLI快照已写入: {p}")
    return results, stats


# ---------------------------------------------------------------------------
# Tkinter 后台管理窗口
# ---------------------------------------------------------------------------
_POOL_WIN = None


def open_pool_admin(parent, embedded=False):
    global _POOL_WIN
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    if embedded:
        old_emb = getattr(parent, "_embedded_pool_win", None)
        if old_emb is not None:
            try:
                if old_emb.winfo_exists():
                    return old_emb
            except Exception:
                pass
    elif _POOL_WIN is not None:
        try:
            if _POOL_WIN.winfo_exists():
                _POOL_WIN.deiconify()
                _POOL_WIN.lift()
                _POOL_WIN.focus_force()
                return _POOL_WIN
        except Exception:
            pass

    if embedded:
        win = tk.Frame(parent, bg="#f1f5f9")
        parent._embedded_pool_win = win
        win.pack(fill="both", expand=True)
    else:
        win = tk.Toplevel(parent)
        _POOL_WIN = win
        win.title("账号积分统计 · 一键签到 · 生态联动后台")
        win.geometry("1400x930")
        win.minsize(1240, 840)

    default_font = ("Microsoft YaHei UI", 10)
    bold_font = ("Microsoft YaHei UI", 10, "bold")

    # 顶部横幅
    top = tk.Frame(win, bg="#1d4ed8", padx=16, pady=10)
    top.pack(fill="x")
    tk.Label(top, text="📊 积分统计 · 一键签到 · 生态联动后台", bg="#1d4ed8", fg="white",
             font=("Microsoft YaHei UI", 13, "bold")).pack(side="left")
    tk.Label(top, text="来源：wb-switch · DSH 插件号池 · WorkBuddy 桌面端(已解密) · 工具输出（双击行看详情/单签）",
             bg="#1d4ed8", fg="#dbeafe", font=("Microsoft YaHei UI", 9)).pack(side="left", padx=16, pady=2)

    # 统计卡片行
    cards_wrap = tk.Frame(win, bg="#f1f5f9", padx=10, pady=10)
    cards_wrap.pack(fill="x")
    card_defs = [
        ("total", "账号总数", "#0f172a"),
        ("usable", "可用 / 失效", "#16a34a"),
        ("credits", "可用账号剩余总积分", "#1d4ed8"),
        ("avg", "平均可用积分", "#0369a1"),
        ("ck", "今日已签 / 未签", "#b45309"),
        ("gained", "本次新领积分", "#dc2626"),
    ]
    card_vals = {}
    for key, title, color in card_defs:
        card = tk.Frame(cards_wrap, bg="white", highlightbackground="#cbd5e1", highlightthickness=1, padx=10, pady=7)
        card.pack(side="left", fill="both", expand=True, padx=3)
        tk.Label(card, text=title, bg="white", fg="#64748b", font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        lbl = tk.Label(card, text="—", bg="white", fg=color, font=("Microsoft YaHei UI", 16, "bold"))
        lbl.pack(anchor="w", pady=(2, 0))
        card_vals[key] = lbl

    # 按钮操作栏（左侧主操作、右侧导入导出，避免窄屏裁切）
    toolbar = ttk.Frame(win, padding=(12, 4))
    toolbar.pack(fill="x")
    btn_refresh = tk.Button(toolbar, text="🔄 刷新积分与状态", bg="#2563eb", fg="white", activebackground="#1d4ed8",
                            font=bold_font, padx=10, pady=5, relief="flat", cursor="hand2")
    btn_refresh.pack(side="left", padx=(0, 6))
    btn_checkin_all = tk.Button(toolbar, text="✅ 一键签到（全部可用账号）", bg="#16a34a", fg="white", activebackground="#15803d",
                                font=("Microsoft YaHei UI", 10, "bold"), padx=12, pady=5, relief="flat", cursor="hand2")
    btn_checkin_all.pack(side="left", padx=6)
    btn_checkin_sel = tk.Button(toolbar, text="签到选中行", font=default_font, padx=8, pady=4)
    btn_checkin_sel.pack(side="left", padx=6)
    btn_del_acct = tk.Button(toolbar, text="🗑 删除选中账号", bg="#dc2626", fg="white", activebackground="#b91c1c",
                             font=("Microsoft YaHei UI", 10, "bold"), padx=10, pady=4, relief="flat", cursor="hand2")
    btn_del_acct.pack(side="left", padx=(2, 6))
    small_font = ("Microsoft YaHei UI", 9)
    btn_export = tk.Button(toolbar, text="导出可用账号JSON", font=small_font, padx=8, pady=4)
    btn_export.pack(side="right", padx=(4, 0))
    btn_sync_wbs = tk.Button(toolbar, text="可用账号写入wb-switch", font=small_font, padx=8, pady=4)
    btn_sync_wbs.pack(side="right", padx=4)
    btn_import = tk.Button(toolbar, text="导入账号JSON", font=small_font, padx=8, pady=4)
    btn_import.pack(side="right", padx=(4, 12))

    # 登录与导入口子独立一行，避免 1366/1400 宽度下按钮被挤出右边界
    loginbar = ttk.Frame(win, padding=(12, 2))
    loginbar.pack(fill="x")
    tk.Label(loginbar, text="账号登录与导入：", font=bold_font, fg="#334155").pack(side="left", padx=(0, 4))
    btn_qr_login = tk.Button(loginbar, text="📱 扫码登录/导入", bg="#059669", fg="white", activebackground="#047857",
                             font=("Microsoft YaHei UI", 9, "bold"), padx=12, pady=4, relief="flat", cursor="hand2")
    btn_qr_login.pack(side="left", padx=(0, 6))
    btn_phone_login = tk.Button(loginbar, text="📲 手机号登录", bg="#2563eb", fg="white", activebackground="#1d4ed8",
                                font=("Microsoft YaHei UI", 9, "bold"), padx=12, pady=4, relief="flat", cursor="hand2")
    btn_phone_login.pack(side="left", padx=(0, 6))
    btn_cb_wake = tk.Button(loginbar, text="⚡ 一键唤醒 CodeBuddy 扫码", bg="#ea580c", fg="white", activebackground="#c2410c",
                            font=("Microsoft YaHei UI", 9, "bold"), padx=12, pady=4, relief="flat", cursor="hand2")
    btn_cb_wake.pack(side="left", padx=(0, 10))
    tk.Label(loginbar, text="登录成功自动写入积分后台、wb-switch 与插件 Vault", font=small_font, fg="#64748b").pack(side="left", padx=(4, 0))

    # 选项 + 筛选行
    optbar = ttk.Frame(win, padding=(12, 2))
    optbar.pack(fill="x")
    var_rt = tk.BooleanVar(value=True)
    var_benefit = tk.BooleanVar(value=True)
    var_auto = tk.BooleanVar(value=False)
    var_only_unsigned = tk.BooleanVar(value=False)
    ttk.Checkbutton(optbar, text="AT失效时自动用RT续期（不发短信）", variable=var_rt).pack(side="left", padx=(0, 10))
    ttk.Checkbutton(optbar, text="顺带领取可领赠送/补偿积分", variable=var_benefit).pack(side="left", padx=(0, 10))
    ttk.Checkbutton(optbar, text="每5分钟自动刷新积分", variable=var_auto).pack(side="left", padx=(0, 10))
    ttk.Checkbutton(optbar, text="仅看未签到", variable=var_only_unsigned).pack(side="left", padx=(0, 14))
    ttk.Label(optbar, text="搜索:", font=default_font).pack(side="left")
    var_search = tk.StringVar()
    ent_search = ttk.Entry(optbar, textvariable=var_search, width=20, font=("Consolas", 10))
    ent_search.pack(side="left", padx=4)

    # 生态联动面板（桌面端 / wb-switch / DSH 插件号池）
    linkf = ttk.LabelFrame(win, text=" 生态联动：WorkBuddy 桌面端 · wb-switch · DSH 插件号池（选中行操作，未选则按提示处理全部/可用） ", padding=(8, 4))
    linkf.pack(fill="x", padx=12, pady=(4, 2))
    lr1 = ttk.Frame(linkf)
    lr1.pack(fill="x", pady=(0, 3))
    btn_link_pull = tk.Button(lr1, text="🔗 从三方拉取账号", bg="#0ea5e9", fg="white", activebackground="#0284c7",
                              font=bold_font, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_link_pull.pack(side="left", padx=(0, 6))
    btn_push_pool = tk.Button(lr1, text="📤 推送插件号池(轮询)", bg="#7c3aed", fg="white", activebackground="#6d28d9",
                              font=bold_font, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_push_pool.pack(side="left", padx=4)
    btn_push_vault = tk.Button(lr1, text="📥 同步进插件Vault", font=small_font, padx=8, pady=4)
    btn_push_vault.pack(side="left", padx=4)
    btn_plugin_cur = tk.Button(lr1, text="🎯 设为插件当前号", font=small_font, padx=8, pady=4)
    btn_plugin_cur.pack(side="left", padx=4)
    btn_desktop_login = tk.Button(lr1, text="💻 登录到桌面端", bg="#ea580c", fg="white", activebackground="#c2410c",
                                  font=small_font, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_desktop_login.pack(side="left", padx=4)
    btn_link_sync_all = tk.Button(lr1, text="🔁 三方互相同步", font=small_font, padx=8, pady=4)
    btn_link_sync_all.pack(side="left", padx=4)

    lr2 = ttk.Frame(linkf)
    lr2.pack(fill="x", pady=(0, 3))
    var_auto_push_vault = tk.BooleanVar(value=False)
    var_sync_snap = tk.BooleanVar(value=True)
    var_auto_pool_add = tk.BooleanVar(value=False)
    ttk.Checkbutton(lr2, text="签到后自动把可用号同步进插件Vault", variable=var_auto_push_vault).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(lr2, text="实时积分/签到结果回写 wb-switch 快照", variable=var_sync_snap).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(lr2, text="「仅同步进Vault」时也同时加入轮询", variable=var_auto_pool_add).pack(side="left", padx=(0, 12))

    lr3 = ttk.Frame(linkf)
    lr3.pack(fill="x")
    var_bridge_status = tk.StringVar(value="联动状态：读取中…")
    tk.Label(lr3, textvariable=var_bridge_status, font=("Microsoft YaHei UI", 9), fg="#334155", anchor="w", justify="left", wraplength=1140).pack(side="left", fill="x", expand=True)
    btn_bridge_status = tk.Button(lr3, text="刷新联动状态", font=small_font, padx=8, pady=2)
    btn_bridge_status.pack(side="right")

    # 进度条 + 状态
    progbar_frame = ttk.Frame(win, padding=(12, 2))
    progbar_frame.pack(fill="x")
    status_lbl = tk.Label(progbar_frame, text="准备就绪", font=("Microsoft YaHei UI", 9), fg="#475569", anchor="w")
    status_lbl.pack(side="left", fill="x", expand=True)
    pbar = ttk.Progressbar(progbar_frame, mode="determinate", length=220, maximum=100)
    pbar.pack(side="right")

    # 表格区
    tree_frame = ttk.LabelFrame(win, text=" 账号明细（⭐紫底=DSH当前使用并置顶  ●=DSH号池成员/轮询中  ○=仅Vault未入池  琥珀=未签到可领  灰=失效） ", padding=6)
    tree_frame.pack(fill="both", expand=True, padx=12, pady=(4, 4))

    cols = ("seq", "nick", "dsh", "phone", "status", "credits", "ck", "streak", "benefit", "at_exp", "src", "note")
    headings = {
        "seq": "序号", "nick": "昵称", "dsh": "DSH插件使用", "phone": "手机号", "status": "可用状态", "credits": "剩余积分",
        "ck": "今日签到", "streak": "连签/累计天数", "benefit": "可领福利", "at_exp": "AT到期时间(北京)",
        "src": "来源", "note": "结果 / 备注",
    }
    widths = {"seq": 38, "nick": 104, "dsh": 136, "phone": 112, "status": 82, "credits": 78, "ck": 130,
              "streak": 88, "benefit": 72, "at_exp": 134, "src": 112, "note": 225}
    anchors = {"seq": "center", "nick": "w", "dsh": "center", "phone": "w", "status": "center", "credits": "e",
               "ck": "w", "streak": "center", "benefit": "center", "at_exp": "center", "src": "w", "note": "w"}
    tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="extended")
    for c in cols:
        tree.heading(c, text=headings[c], command=lambda col=c: sort_by_column(col))
        tree.column(c, width=widths[c], anchor=anchors[c], stretch=(c == "note"), minwidth=60)
    tree.tag_configure("unsigned", background="#fef3c7", foreground="#92400e")
    tree.tag_configure("unusable", background="#f1f5f9", foreground="#64748b")
    tree.tag_configure("checked_now", background="#dcfce7", foreground="#166534")
    tree.tag_configure("busy", background="#dbeafe")
    tree.tag_configure("dsh_current", background="#ede9fe", foreground="#4c1d95")

    ysb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
    xsb = ttk.Scrollbar(tree_frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    ysb.grid(row=0, column=1, sticky="ns")
    xsb.grid(row=1, column=0, sticky="ew")
    tree_frame.rowconfigure(0, weight=1)
    tree_frame.columnconfigure(0, weight=1)

    # 底部日志区
    logf = ttk.LabelFrame(win, text=" 操作日志 ", padding=4)
    logf.pack(fill="x", padx=12, pady=(0, 10))
    log_box = tk.Text(logf, height=6, font=("Consolas", 9), state="disabled", bg="#0f172a", fg="#e2e8f0", wrap="word")
    log_sb = ttk.Scrollbar(logf, orient="vertical", command=log_box.yview)
    log_box.configure(yscrollcommand=log_sb.set)
    log_box.pack(side="left", fill="x", expand=True)
    log_sb.pack(side="right", fill="y")

    # 内部状态
    q = queue.Queue()
    state = {
        "closed": False,
        "busy": False,
        "results": {},      # uid -> inspect result dict
        "base_accts": [],   # collect_pool_accounts 的原始列表
        "sort_col": None,
        "sort_rev": False,
        "gained_total_accum": 0,
        "last_auto_ts": 0,
        "dsh_roles": {},
        "dsh_meta": {},
    }

    def ui_log(msg):
        q.put(("log", f"[{log_time()}] {msg}"))

    def benefit_text(r):
        pb = r.get("pending_benefits") or []
        if not pb:
            return "—"
        tot = sum(int(p.get("credit_num") or 0) for p in pb)
        return f"🎁 +{tot}"

    def row_values(seq, r):
        nick = r.get("nickname") or ""
        if r.get("enterprise_id") and r.get("enterprise_name"):
            nick = f"{nick}(企)" if nick else r["enterprise_name"][:8]
        di = (state.get("dsh_roles") or {}).get(r.get("uid")) or {}
        nprefix = di.get("dsh_nick_prefix") or ""
        if nprefix and not nick.startswith(nprefix):
            nick = nprefix + nick
        dsh_badge = di.get("dsh_badge") or "—"
        st_txt = r.get("streak_days") or 0
        cum = r.get("cumulative_days") or 0
        return (
            seq, nick, dsh_badge, r.get("phone") or "—", r.get("status_text") or "待检测",
            r.get("credits_text") if r.get("credits") is not None else "—",
            ("检测中…" if r.get("status_text") == "检测中…" else ("—" if r.get("status_text") == "待检测" else checkin_display(r))),
            (f"{st_txt}/{cum}" if (st_txt or cum or r.get("today_checked_in") is not None) else "—"),
            benefit_text(r), r.get("at_exp") or "—", r.get("sources_str") or "",
            r.get("note") or "",
        )

    def row_tag(r):
        di = (state.get("dsh_roles") or {}).get(r.get("uid")) or {}
        if di.get("dsh_role") == "current":
            return "dsh_current"
        if r.get("ck_action") == "checked":
            return "checked_now"
        if not r.get("usable"):
            if r.get("status_text") in ("待检测", "检测中…"):
                return ""
            return "unusable"
        if r.get("ck_active") is True and r.get("today_checked_in") is False:
            return "unsigned"
        return ""

    def render_table():
        selected_uids = set()
        for iid in tree.selection():
            selected_uids.add(iid)
        for iid in tree.get_children():
            tree.delete(iid)
        items = list(state["results"].values())
        # 应用筛选
        kw = (var_search.get() or "").strip().lower()
        only_u = var_only_unsigned.get()
        if only_u:
            items = [r for r in items if r.get("usable") and r.get("ck_active") is True and r.get("today_checked_in") is False]
        if kw:
            items = [r for r in items if kw in (r.get("nickname") or "").lower()
                     or kw in (r.get("phone") or "").lower()
                     or kw in (r.get("uid") or "").lower()
                     or kw in (r.get("sources_str") or "").lower()
                     or kw in (((state.get("dsh_roles") or {}).get(r.get("uid")) or {}).get("dsh_badge") or "").lower()]
        # 排序：默认未签到的可用账号排最前，再按积分降序，其次失效垫底
        sc = state["sort_col"]
        rev = state["sort_rev"]
        if sc == "dsh":
            rank = {"current": 0, "pool_eff": 1, "pool_member": 2, "vault": 3, "": 4}
            items.sort(key=lambda r: (rank.get(((state.get("dsh_roles") or {}).get(r.get("uid")) or {}).get("dsh_role", ""), 4), r.get("nickname") or ""), reverse=rev)
        elif sc == "credits":
            items.sort(key=lambda r: (r.get("credits") if r.get("credits") is not None else -1), reverse=rev)
        elif sc == "nick":
            items.sort(key=lambda r: r.get("nickname") or "", reverse=rev)
        elif sc == "phone":
            items.sort(key=lambda r: r.get("phone") or "", reverse=rev)
        elif sc == "streak":
            items.sort(key=lambda r: (r.get("streak_days") or 0), reverse=rev)
        elif sc == "ck":
            items.sort(key=lambda r: (0 if (r.get("ck_active") is True and r.get("today_checked_in") is False) else 1, r.get("nickname") or ""), reverse=rev)
        elif sc == "status":
            items.sort(key=lambda r: 0 if r.get("usable") else 1, reverse=rev)
        else:
            items.sort(key=lambda r: (
                0 if ((state.get("dsh_roles") or {}).get(r.get("uid")) or {}).get("dsh_role") == "current" else 1,
                0 if (r.get("usable") and r.get("ck_active") is True and r.get("today_checked_in") is False) else (2 if not r.get("usable") else 1),
                -(r.get("credits") or 0),
                r.get("nickname") or "",
            ))
        for idx, r in enumerate(items, 1):
            tree.insert("", "end", iid=r["uid"], values=row_values(idx, r), tags=(row_tag(r),))
            if r["uid"] in selected_uids:
                tree.selection_add(r["uid"])

    def update_cards(stats=None):
        if stats is None:
            stats = compute_stats(state["results"].values())
        card_vals["total"].configure(text=str(stats["total"]))
        card_vals["usable"].configure(text=f"{stats['usable']} / {stats['unusable']}")
        card_vals["credits"].configure(text=fmt_num(stats["total_credits"]))
        card_vals["avg"].configure(text=fmt_num(stats["avg_credits"]))
        card_vals["ck"].configure(text=f"{stats['signed_today']} / {stats['unsigned_today']}")
        card_vals["gained"].configure(text="+" + fmt_num(stats["gained_this_run"]))

    def sort_by_column(col):
        if state["sort_col"] == col:
            state["sort_rev"] = not state["sort_rev"]
        else:
            state["sort_col"] = col
            state["sort_rev"] = (col == "credits")
        render_table()

    ent_search.bind("<KeyRelease>", lambda e: render_table())
    var_only_unsigned.trace_add("write", lambda *_: render_table())

    # 首次本地快照立即填入表格（无需等待网络）
    state["base_accts"] = collect_pool_accounts()
    for a in state["base_accts"]:
        first = a["tokens"][0] if a["tokens"] else {}
        at_exp = int(decode_jwt(first.get("at") or "").get("exp") or 0)
        state["results"][a["uid"]] = {
            "uid": a["uid"], "nickname": a.get("nickname") or "", "phone": a.get("phone") or "",
            "sources_str": "/".join(a.get("sources") or []), "sources": a.get("sources") or [],
            "status_text": "待检测", "usable": False, "credits": None, "credits_text": "-",
            "ck_active": None, "today_checked_in": None, "at_exp": fmt_ts(at_exp * 1000) if at_exp else "-",
            "pending_benefits": [], "streak_days": 0, "cumulative_days": 0, "note": "正在后台查询实时积分…",
        }
    render_table()
    update_cards()

    def set_busy(b, text=""):
        state["busy"] = b
        st = "disabled" if b else "normal"
        for btn in (btn_refresh, btn_checkin_all, btn_checkin_sel, btn_del_acct, btn_import, btn_sync_wbs, btn_export,
                    btn_link_pull, btn_push_pool, btn_push_vault, btn_plugin_cur, btn_desktop_login,
                    btn_link_sync_all, btn_bridge_status):
            btn.configure(state=st)
        status_lbl.configure(text=text or ("处理中…" if b else "完成"))

    # ------------------------- 生态联动逻辑 -------------------------
    _status_last_ts = [0.0]

    def refresh_bridge_status_async(force=False):
        now_t = time.time()
        if not force and now_t - _status_last_ts[0] < 20:
            return
        _status_last_ts[0] = now_t

        def _job():
            try:
                br = _get_bridge()
                if br is None:
                    q.put(("link_status_text", "联动状态：未加载 wb_link_bridge 模块"))
                    return
                base_snap = list(state.get("base_accts") or [])
                try:
                    roles, rmeta = compute_dsh_plugin_roles(base_snap)
                    q.put(("dsh_roles", (roles, rmeta)))
                except Exception:
                    roles, rmeta = {}, {}
                ov = br.status_overview()
                if ov["plugin_online"]:
                    cur_label = rmeta.get("cur_name") if rmeta else ""
                    if not cur_label:
                        for uid_k, ri in (roles or {}).items():
                            if ri.get("dsh_role") == "current":
                                cur_label = f"行内账号 {uid_k[:8]}"
                                break
                    cur_label = cur_label or str(ov.get("plugin_current_id") or "")[:8] or "-"
                    p_txt = (f"DSH插件(dsh-connect-workbuddy) 在线(端口 {ov['plugin_port']}) · 当前使用【{cur_label}】 · "
                             f"号池成员 {ov['plugin_pool_members_count']} 个({'轮询开启' if ov['plugin_pool_enabled'] else '轮询关闭'}) · Vault {ov['vault_files_count']} 个")
                else:
                    p_txt = "DSH插件(dsh-connect-workbuddy)：离线（仅写本地 Vault 文件）"
                d_nick = ov.get("desktop_live_nick") or ""
                if not d_nick or d_nick == "-" or str(d_nick).startswith("{"):
                    d_nick = "uid:" + str(ov.get("desktop_live_uid") or "")[:8]
                txt = f"{p_txt}   |   桌面当前：{d_nick}   |   wb-switch：{ov['wbswitch_accounts_count']} 个"
                q.put(("link_status_text", txt))
            except Exception as e:
                q.put(("link_status_text", f"联动状态读取异常: {e}"))
        threading.Thread(target=_job, daemon=True).start()

    def _selected_targets(require_selection=False, usable_only=False):
        sel = list(tree.selection())
        if require_selection and not sel:
            messagebox.showinfo("请先选中账号", "请在表格中点击选中一行（单击行首或任意格），再执行该操作。", parent=win)
            return None
        base_by_uid = {a["uid"]: a for a in state.get("base_accts") or []}
        out = []
        for uid, r in list(state["results"].items()):
            if sel and uid not in sel:
                continue
            if not sel and usable_only and not r.get("usable"):
                continue
            b = base_by_uid.get(uid) or {}
            toks = b.get("tokens") or []
            at = r.get("_at") or (toks[0]["at"] if toks else "")
            rt = r.get("_rt") or (toks[0].get("rt") if toks else "")
            if not rt:
                for t in toks:
                    if t.get("rt"):
                        rt = t["rt"]
                        break
            uin = b.get("uin") or ""
            if not uin:
                for t in toks:
                    if t.get("uin"):
                        uin = t["uin"]
                        break
            if not at:
                continue
            out.append({
                "uid": uid, "at": at, "rt": rt, "nickname": r.get("nickname") or b.get("nickname") or "",
                "phone": r.get("phone") or b.get("phone") or "", "uin": uin,
                "domain": r.get("domain") or b.get("domain") or DEFAULT_DOMAIN,
                "enterprise_id": r.get("enterprise_id") or b.get("enterprise_id") or "",
                "enterprise_name": r.get("enterprise_name") or b.get("enterprise_name") or "",
            })
        if sel:
            got = {x["uid"] for x in out}
            for a in state.get("base_accts") or []:
                if a["uid"] in sel and a["uid"] not in got and a.get("tokens"):
                    t0 = a["tokens"][0]
                    out.append({"uid": a["uid"], "at": t0["at"], "rt": t0.get("rt") or "", "nickname": a.get("nickname") or "",
                                "phone": a.get("phone") or "", "uin": a.get("uin") or "", "domain": a.get("domain") or DEFAULT_DOMAIN})
        return out

    def merge_batch_results(results):
        # 批处理（比如只签选中行）只返回部分结果；其余账号保留旧检测结果
        for r in results:
            state["results"][r["uid"]] = r

    def poll_q():
        if state["closed"]:
            return
        try:
            while True:
                item = q.get_nowait()
                kind = item[0]
                payload = item[1] if len(item) > 1 else None
                if kind == "log":
                    log_box.configure(state="normal")
                    log_box.insert("end", payload + "\n")
                    log_box.see("end")
                    log_box.configure(state="disabled")
                elif kind == "progress":
                    done, total, r, phase = payload
                    pct = int(done * 100 / max(1, total))
                    pbar.configure(value=pct)
                    tag = "查询积分" if phase == "refresh" else "执行签到"
                    status_lbl.configure(text=f"正在{tag} ({done}/{total})：{r.get('nickname')} — {r.get('status_text')}，积分 {r.get('credits_text')}，{checkin_display(r)}")
                    # 合并当前账号结果并重绘
                    state["results"][r["uid"]] = r
                    render_table()
                elif kind == "new_accts":
                    for a in payload:
                        if a["uid"] not in state["results"]:
                            state["results"][a["uid"]] = {
                                "uid": a["uid"], "nickname": a.get("nickname"), "phone": a.get("phone"),
                                "sources_str": "/".join(a.get("sources") or []), "status_text": "待检测",
                                "usable": False, "credits": None, "credits_text": "—", "at_exp": "—",
                            }
                    render_table()
                elif kind == "batch_error":
                    phase, err_msg = payload
                    state["busy"] = False
                    set_busy(False, f"❌ 操作异常：{err_msg[:100]}")
                    ui_log(f"{phase} 异常详情：{err_msg}")
                elif kind == "batch_done":
                    phase, results, stats, rep = payload
                    merge_batch_results(results)
                    state["busy"] = False
                    set_busy(False)
                    pbar.configure(value=100)
                    render_table()
                    update_cards(compute_stats(state["results"].values()))
                    st_all = compute_stats(state["results"].values())
                    if phase == "refresh":
                        summary_txt = (f"积分刷新完成：共 {st_all['total']} 个账号，可用 {st_all['usable']} 个、失效 {st_all['unusable']} 个；"
                                       f"可用账号剩余总积分 {fmt_num(st_all['total_credits'])}；今日已签 {st_all['signed_today']}、未签 {st_all['unsigned_today']}。")
                    else:
                        summary_txt = (f"一键签到完成：可用 {st_all['usable']}/{st_all['total']} 个账号；今日已签到 {st_all['signed_today']} 个、"
                                       f"仍未签 {st_all['unsigned_today']} 个；本次新领积分合计 +{fmt_num(stats['gained_this_run'])}。"
                                       f"当前可用账号剩余总积分：{fmt_num(st_all['total_credits'])}。")
                    status_lbl.configure(text=summary_txt)
                    ui_log(summary_txt)
                    # 生态联动：实时积分/签到快照回写 wb-switch + 可选自动同步进插件 Vault
                    def _post_sync_batch(ph=phase, res_list=list(results)):
                        try:
                            br = _get_bridge()
                            if br is None:
                                return
                            if var_sync_snap.get():
                                ok_s, msg_s = br.sync_credits_to_wbswitch(res_list)
                                if ok_s and msg_s:
                                    ui_log("[wb-switch联动] " + msg_s)
                            if ph == "checkin" and var_auto_push_vault.get():
                                usable_res = [x for x in res_list if x.get("usable")]
                                if usable_res:
                                    add_pool = bool(var_auto_pool_add.get())
                                    r_v = br.write_vault_for_items(usable_res, add_to_pool=add_pool, log=None)
                                    ui_log(f"[插件Vault联动] 已自动同步 {r_v['written']} 个可用账号进插件 vault"
                                           + (f"并加入号池轮询（当前成员 {r_v.get('pool', {}).get('count')} 个）" if add_pool else "（未改轮询成员）"))
                        except Exception as ex:
                            ui_log(f"联动回写异常（不影响签到结果）: {ex}")
                    threading.Thread(target=_post_sync_batch, daemon=True).start()
                    refresh_bridge_status_async(force=False)
                elif kind == "link_busy":
                    set_busy(True, str(payload))
                elif kind == "link_log":
                    ui_log(str(payload))
                elif kind == "link_status_text":
                    var_bridge_status.set(str(payload))
                elif kind == "dsh_roles":
                    roles_d, rmeta_d = payload
                    state["dsh_roles"] = roles_d or {}
                    state["dsh_meta"] = rmeta_d or {}
                    render_table()
                elif kind == "link_done":
                    set_busy(False, str(payload))
                    refresh_bridge_status_async(force=True)
                elif kind == "delete_done":
                    summary_d, removed_uids, is_err = payload
                    removed_set = set(removed_uids or [])
                    for u in removed_set:
                        state["results"].pop(u, None)
                    state["base_accts"] = [a for a in (state.get("base_accts") or []) if a.get("uid") not in removed_set]
                    # 立即从磁盘重新汇总校验账号是否不再被识别
                    try:
                        fresh = collect_pool_accounts()
                        state["base_accts"] = fresh
                        still_local = {a["uid"] for a in fresh} & removed_set
                        if still_local:
                            summary_d += f"\n\n本地汇总复检仍识别到 {len(still_local)} 个 uid（可能是桌面端正在运行回写或导出文件）：" + ",".join(sorted(still_local)[:4])
                    except Exception as ex_local:
                        summary_d += f"\n（本地汇总复检异常：{ex_local}）"
                    for r in state["results"].values():
                        pass
                    for a in state["base_accts"]:
                        if a["uid"] not in state["results"]:
                            state["results"][a["uid"]] = {
                                "uid": a["uid"], "nickname": a.get("nickname") or "", "phone": a.get("phone") or "",
                                "sources_str": "/".join(a.get("sources") or []), "sources": a.get("sources") or [],
                                "status_text": "待检测", "usable": False, "credits": None, "credits_text": "—",
                                "ck_active": None, "today_checked_in": None, "at_exp": "—",
                            }
                    set_busy(False, summary_d.split("\n")[0])
                    render_table()
                    update_cards()
                    ui_log("删除结果：" + summary_d.replace("\n\n", " | ").replace("\n", " "))
                    refresh_bridge_status_async(force=True)
                    if summary_d:
                        if is_err:
                            messagebox.showwarning("删除结果", summary_d, parent=win)
                        else:
                            messagebox.showinfo("删除完成", summary_d, parent=win)
                elif kind == "link_msgbox":
                    title_m, body_m, is_err = payload
                    set_busy(False)
                    refresh_bridge_status_async(force=True)
                    if is_err:
                        messagebox.showerror(title_m, body_m, parent=win)
                    else:
                        messagebox.showinfo(title_m, body_m, parent=win)
                    if not is_err and state.get("pending_refresh_after_link"):
                        state["pending_refresh_after_link"] = False
                        start_refresh()
        except queue.Empty:
            pass
        # 自动刷新定时检查（每 5 分钟）
        if var_auto.get() and not state["busy"] and not state["closed"]:
            now_t = time.time()
            if now_t - state["last_auto_ts"] >= 300:
                state["last_auto_ts"] = now_t
                start_refresh()

        win.after(100, poll_q)

    def worker_refresh(uids_filter=None, allow_refresh=True):
        try:
            accts = collect_pool_accounts()
            if uids_filter:
                us = set(uids_filter)
                accts = [a for a in accts if a["uid"] in us]
            q.put(("new_accts", accts))
            ui_log(f"开始刷新 {len(accts)} 个账号的可用性、积分与签到状态…")
            results, stats, rep = run_batch(
                accts, mode="refresh", allow_refresh=allow_refresh,
                progress_cb=lambda d, t, r, ph: q.put(("progress", (d, t, r, ph))),
            )
            q.put(("batch_done", ("refresh", results, stats, rep)))
        except Exception as e:
            import traceback
            q.put(("batch_error", ("刷新积分", traceback.format_exc(limit=4))))

    def worker_checkin(target_uids=None, allow_refresh=True, claim_benefits=True):
        try:
            accts = collect_pool_accounts()
            if target_uids is not None:
                us = set(target_uids)
                accts = [a for a in accts if a["uid"] in us]
            q.put(("new_accts", accts))
            ui_log(f"开始一键签到：共 {len(accts)} 个目标账号（已签到自动跳过，失效账号自动跳过）…")

            def _log(m):
                q.put(("log", m))

            results, stats, rep = run_batch(
                accts, mode="checkin", allow_refresh=allow_refresh, claim_benefits=claim_benefits,
                progress_cb=lambda d, t, r, ph: q.put(("progress", (d, t, r, ph))),
                log_cb=_log,
            )
            # 把没在本次 targets 里的旧结果保留（比如只签了选中行）
            q.put(("batch_done", ("checkin", results, stats, rep)))
        except Exception as e:
            import traceback
            q.put(("batch_error", ("一键签到", traceback.format_exc(limit=4))))

    def start_refresh(uids_filter=None):
        if state["busy"]:
            return
        ar = bool(var_rt.get())
        set_busy(True, "正在后台并发查询账号积分与签到状态…")
        threading.Thread(target=worker_refresh, args=(uids_filter, ar), daemon=True).start()

    def start_checkin(target_uids=None):
        if state["busy"]:
            return
        ar = bool(var_rt.get())
        cb = bool(var_benefit.get())
        set_busy(True, "正在批量查询并签到（先查状态、已签跳过）…")
        threading.Thread(target=worker_checkin, args=(target_uids, ar, cb), daemon=True).start()

    btn_refresh.configure(command=lambda: start_refresh())
    btn_checkin_all.configure(command=lambda: start_checkin(None))

    def on_link_pull():
        if state["busy"]:
            return

        def _job():
            try:
                br = _get_bridge()
                q.put(("link_log", "开始从 DSH 插件、WorkBuddy 桌面端(解密)、wb-switch、历史备份拉取账号…"))
                r = br.pull_all_into_tool_and_wbswitch(log=lambda m: q.put(("link_log", m)), include_desktop_history=True)
                state["pending_refresh_after_link"] = True
                q.put(("link_done", f"拉取完成：共 {r['count']} 个账号（桌面解密 {r['desktop_total']} 个）"))
                q.put(("link_msgbox", ("拉取完成",
                                       f"已从各生态拉取并合并 {r['count']} 个账号。\n\n"
                                       f"· 桌面端解密识别：{r['desktop_total']} 个（当前生效 {r['desktop_live']} 个）\n"
                                       f"· wb-switch 账号库：新增 {r['wbswitch_added']}、更新 {r['wbswitch_updated']}\n"
                                       f"· 后台导入库：新增 {r['extra_added']} 条 token\n\n"
                                       "关闭提示后将自动刷新所有账号的实时积分与签到状态。", False)))
            except Exception as e:
                import traceback
                q.put(("link_msgbox", ("拉取失败", f"{e}\n{traceback.format_exc(limit=3)}", True)))
        q.put(("link_busy", "正在从插件/桌面/wb-switch 拉取账号…"))
        threading.Thread(target=_job, daemon=True).start()

    def on_link_sync_all():
        if state["busy"]:
            return
        state["pending_refresh_after_link"] = False
        add_pool = bool(var_auto_pool_add.get())

        def _job():
            try:
                br = _get_bridge()
                q.put(("link_log", "开始三方互相同步：拉取 → 合并 wb-switch → 推送插件 Vault…"))
                rp = br.pull_all_into_tool_and_wbswitch(log=lambda m: q.put(("link_log", m)), include_desktop_history=True)
                recs = br.collect_unified_records(include_desktop_history=True)
                rv = br.write_vault_for_items(recs, add_to_pool=add_pool, enable_pool=True if add_pool else None,
                                              log=lambda m: q.put(("link_log", m)))
                q.put(("link_done", f"三方同步完成：{rv['written']} 个账号已进插件 Vault"))
                msg = (f"三方账号同步完成：\n\n"
                       f"· 汇总账号数：{rp['count']} 个（桌面解密 {rp['desktop_total']} 个）\n"
                       f"· 已写入 wb-switch accounts.json：新增 {rp['wbswitch_added']}、更新 {rp['wbswitch_updated']}\n"
                       f"· 已写入插件 Vault（owner=plugin，可自动续期）：{rv['written']} 个\n"
                       f"· 插件当前识别到本批账号：{rv['plugin_matched_count']} / {len(rv['account_ids'])} 个\n"
                       + (f"· 已加入插件号池轮询成员：当前共 {rv.get('pool', {}).get('count')} 个成员" if add_pool and rv.get('pool') else "· 未改动插件号池轮询名单（如需加入轮询请点紫色「推送插件号池并加入轮询」）"))
                q.put(("link_msgbox", ("三方同步完成", msg, False)))
            except Exception as e:
                import traceback
                q.put(("link_msgbox", ("同步失败", f"{e}\n{traceback.format_exc(limit=3)}", True)))
        q.put(("link_busy", "正在执行三方账号互相同步…"))
        threading.Thread(target=_job, daemon=True).start()

    def _push_common(add_to_pool):
        if state["busy"]:
            return
        tgts = _selected_targets(require_selection=False, usable_only=True)
        has_sel = bool(tree.selection())
        if not tgts:
            messagebox.showinfo("暂无可推送账号", "请先选中包含 Token 的账号行，或点击「刷新积分与状态」确保存在可用账号。", parent=win)
            return
        add_pool_final = add_to_pool or bool(var_auto_pool_add.get())
        scope_txt = f"当前选中的 {len(tgts)} 个账号" if has_sel else f"全部可用账号（{len(tgts)} 个，未选中行时默认推送全部可用）"
        pool_txt = ("并把它们加入插件「号池轮询成员」，同时确保号池开关开启。" if add_pool_final
                    else "只写入插件 Vault（owner=plugin，可在插件内自动续期/签到），不改变号池轮询成员名单。")
        if not messagebox.askokcancel("确认推送到 DSH 插件号池",
                                      f"即将推送：{scope_txt}\n\n操作内容：{pool_txt}\n\n确认继续？", parent=win):
            return

        def _job():
            try:
                br = _get_bridge()
                rv = br.write_vault_for_items(tgts, add_to_pool=add_pool_final, enable_pool=True if add_pool_final else None,
                                              log=lambda m: q.put(("link_log", m)))
                q.put(("link_done", f"已推送 {rv['written']} 个账号到插件 Vault"))
                msg = (f"已推送 {rv['written']} 个账号到插件 Vault（owner=plugin，可自动续期）。\n"
                       f"插件内已识别本批：{rv['plugin_matched_count']} / {len(rv['account_ids'])} 个"
                       + (f"，插件账号总数：{rv['plugin_accounts_total']}" if rv.get("plugin_accounts_total") is not None else "（插件当前离线，重启/刷新 DSH 插件后生效）"))
                if rv.get("missing_in_plugin") and rv.get("plugin_online"):
                    msg += f"\n注意：有 {len(rv['missing_in_plugin'])} 个未在插件列表立即出现，可点击「刷新联动状态」查看。"
                if add_pool_final and rv.get("pool"):
                    ps = rv["pool"]
                    msg += f"\n号池轮询成员已更新为 {ps.get('count')} 个，号池开关 enabled={ps.get('enabled')}。"
                q.put(("link_msgbox", ("推送完成", msg, False)))
            except Exception as e:
                import traceback
                q.put(("link_msgbox", ("推送失败", f"{e}\n{traceback.format_exc(limit=3)}", True)))
        q.put(("link_busy", "正在推送到插件号池…"))
        threading.Thread(target=_job, daemon=True).start()

    def on_plugin_cur():
        if state["busy"]:
            return
        tgts = _selected_targets(require_selection=True)
        if not tgts:
            return
        t = tgts[0]
        if not messagebox.askokcancel("设为插件当前账号", f"确定把 DSH 插件当前使用账号切换为：\n\n{t.get('nickname')}（{t.get('phone') or t['uid'][:8]}）\n吗？", parent=win):
            return

        def _job():
            try:
                br = _get_bridge()
                ok, msg = br.plugin_switch_current(t, log=lambda m: q.put(("link_log", m)))
                q.put(("link_msgbox", ("切换成功" if ok else "切换失败", msg, not ok)))
            except Exception as e:
                q.put(("link_msgbox", ("切换异常", str(e), True)))
        q.put(("link_busy", f"正在切换插件当前账号为 {t.get('nickname')}…"))
        threading.Thread(target=_job, daemon=True).start()

    def on_desktop_login():
        if state["busy"]:
            return
        tgts = _selected_targets(require_selection=True)
        if not tgts:
            return
        t = tgts[0]
        choice = messagebox.askyesnocancel(
            "登录到 WorkBuddy 桌面端",
            f"将把账号【{t.get('nickname')}（{t.get('phone') or t['uid'][:8]}）】写入 WorkBuddy 桌面端加密登录文件：\n"
            f"{os.path.join(HOME, '.workbuddy', 'auth', 'workbuddy-desktop.info')}\n\n（原文件会自动备份 .bak-linktool-*）\n\n"
            "选择「是」：写入并立即重启 WorkBuddy 桌面端使登录生效\n"
            "选择「否」：仅写入登录文件，稍后手动重启桌面端\n"
            "选择「取消」：不执行",
            parent=win,
        )
        if choice is None:
            return
        restart_flag = bool(choice)

        def _job():
            try:
                br = _get_bridge()
                ok, msg, _ = br.write_desktop_login(t, restart=restart_flag, log=lambda m: q.put(("link_log", m)))
                if not restart_flag and ok:
                    msg += "\n\n注意：若 WorkBuddy 桌面端正在运行且未退出，它退出时可能回写旧会话；重启桌面端后即可使用该账号。"
                q.put(("link_msgbox", ("桌面端登录写入完成" if ok else "写入失败", msg, not ok)))
            except Exception as e:
                import traceback
                q.put(("link_msgbox", ("桌面端写入异常", f"{e}\n{traceback.format_exc(limit=3)}", True)))
        q.put(("link_busy", f"正在写入桌面端登录：{t.get('nickname')}…"))
        threading.Thread(target=_job, daemon=True).start()

    btn_link_pull.configure(command=on_link_pull)
    btn_link_sync_all.configure(command=on_link_sync_all)
    btn_push_pool.configure(command=lambda: _push_common(True))
    btn_push_vault.configure(command=lambda: _push_common(False))
    btn_plugin_cur.configure(command=on_plugin_cur)
    btn_desktop_login.configure(command=on_desktop_login)
    btn_bridge_status.configure(command=lambda: refresh_bridge_status_async(force=True))
    refresh_bridge_status_async(force=True)

    def on_checkin_selected():
        sel = list(tree.selection())
        if not sel:
            messagebox.showinfo("未选中账号", "请先在表格里点击选中一行或多行（支持 Ctrl/Shift 多选），再点「签到选中行」。\n\n如需给所有账号签到，请直接点左边的绿色「一键签到」按钮。", parent=win)
            return
        start_checkin(sel)

    btn_checkin_sel.configure(command=on_checkin_selected)

    def on_import():
        paths = filedialog.askopenfilenames(
            parent=win, title="选择账号 JSON 文件（可多选：wb-switch导出 / 单号wb_*.json / 原生auth导出）",
            filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")],
        )
        if not paths:
            return
        try:
            r = import_accounts_from_files(list(paths), also_sync_wbswitch=True, log=lambda m: ui_log(m))
            ui_log(f"导入完成：涉及 {len(r['uids'])} 个账号；已同时尝试合并到 wb-switch 库。" +
                   (" 部分提示：" + "；".join(r["errors"]) if r["errors"] else ""))
            messagebox.showinfo("导入完成", f"已导入 {len(r['uids'])} 个账号到后台（同时已合并进 wb-switch 账号库）。\n\n" +
                                (("\n".join(r["errors"][:5])) if r["errors"] else "接下来自动刷新它们的积分与签到状态。"), parent=win)
        except Exception as e:
            messagebox.showerror("导入失败", str(e), parent=win)
            return
        start_refresh()

    btn_import.configure(command=on_import)

    def on_qr_login_open(auto_wake=False):
        try:
            import wb_qr_login as qrmod
            host_toplevel = win.winfo_toplevel()

            def _on_saved(saved, sp):
                try:
                    ui_log(f"扫码登录成功并已入库：{saved.get('nickname')}，正在刷新实时积分…")
                except Exception:
                    pass
                start_refresh()

            def _lift_pool():
                try:
                    host_toplevel.deiconify()
                    host_toplevel.lift()
                except Exception:
                    pass

            qw = qrmod.open_qr_login_dialog(win, product="codebuddy", on_saved=_on_saved,
                                            log_to_main=lambda m: ui_log(m), auto_wake=auto_wake)
            if qw is not None:
                qw._on_go_pool_cb = _lift_pool
        except Exception as e:
            messagebox.showerror("打开扫码窗口失败", str(e), parent=win)

    btn_qr_login.configure(command=lambda: on_qr_login_open(False))
    btn_cb_wake.configure(command=lambda: on_qr_login_open(True))

    def on_phone_login_open():
        try:
            import wb_phone_login as plmod

            def _on_phone_saved(saved, sp):
                try:
                    ui_log(f"手机号登录成功并已入库：{saved.get('nickname')}（{saved.get('phone')}），正在刷新实时积分…")
                except Exception:
                    pass
                start_refresh()

            plw = plmod.open_phone_login_dialog(win, product="workbuddy", on_saved=_on_phone_saved,
                                                log_to_main=lambda m: ui_log(m))
            if plw is not None:
                plw.lift()
        except Exception as e:
            messagebox.showerror("打开手机号登录窗口失败", str(e), parent=win)

    btn_phone_login.configure(command=on_phone_login_open)

    def on_sync_wbswitch():
        usable = [r for r in state["results"].values() if r.get("usable") and r.get("_at")]
        if not usable:
            messagebox.showinfo("暂无可用账号", "请先刷新确认至少有一个可用账号。", parent=win)
            return
        try:
            items = [build_wbswitch_item_local(r["_at"], r.get("_rt") or "", phone=r.get("phone") or "",
                                              nickname=r.get("nickname") or "", domain=r.get("domain") or DEFAULT_DOMAIN,
                                              enterprise_id=r.get("enterprise_id") or "", enterprise_name=r.get("enterprise_name") or "",
                                              user_id_fallback=r["uid"]) for r in usable]
            n = merge_tokens_into_wbswitch(items)
            messagebox.showinfo("写入成功", f"已把 {n} 个当前可用账号写入 ~/.wb-switch/accounts.json（原文件已自动备份）。", parent=win)
            ui_log(f"已将 {n} 个可用账号同步到 wb-switch 本地账号库")
        except Exception as e:
            messagebox.showerror("写入失败", str(e), parent=win)

    btn_sync_wbs.configure(command=on_sync_wbswitch)

    def on_export():
        usable = [r for r in state["results"].values() if r.get("usable") and r.get("_at")]
        if not usable:
            messagebox.showinfo("暂无可导出账号", "请先点击「刷新积分与状态」，确认可用账号后再导出。", parent=win)
            return
        default_path = os.path.join(os.path.expanduser("~"), "Desktop", f"wb-switch可用账号_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        fp = filedialog.asksaveasfilename(parent=win, title="导出可用账号为 wb-switch 导入 JSON", initialfile=os.path.basename(default_path),
                                          initialdir=os.path.dirname(default_path), defaultextension=".json",
                                          filetypes=[("JSON 文件", "*.json")])
        if not fp:
            return
        items = [build_wbswitch_item_local(r["_at"], r.get("_rt") or "", phone=r.get("phone") or "",
                                          nickname=r.get("nickname") or "", domain=r.get("domain") or DEFAULT_DOMAIN,
                                          enterprise_id=r.get("enterprise_id") or "", enterprise_name=r.get("enterprise_name") or "",
                                          user_id_fallback=r["uid"]) for r in usable]
        try:
            save_json_atomic(fp, items)
            messagebox.showinfo("导出成功", f"已导出 {len(items)} 个可用账号到：\n{fp}\n\n可直接在 wb-switch → 导入账号 中选择此文件。", parent=win)
        except Exception as e:
            messagebox.showerror("导出失败", str(e), parent=win)

    btn_export.configure(command=on_export)

    # ------------------------- 彻底删除账号 -------------------------
    def _selected_delete_uids():
        sel = list(tree.selection())
        if sel:
            return [u for u in sel if u in state["results"] or u in {a["uid"] for a in (state.get("base_accts") or [])}]
        return []

    def _meta_for_uids(target_uids):
        meta = {}
        for a in state.get("base_accts") or []:
            if a.get("uid") in target_uids:
                uin = a.get("uin") or ""
                if not uin:
                    for t in (a.get("tokens") or []):
                        if t.get("uin"):
                            uin = t["uin"]
                            break
                meta[a["uid"]] = {"uin": uin, "nickname": a.get("nickname") or ""}
        for u, r in state["results"].items():
            if u in target_uids:
                m = meta.setdefault(u, {})
                m.setdefault("nickname", r.get("nickname") or "")
                if not m.get("uin") and r.get("uin"):
                    m["uin"] = r.get("uin")
        return meta

    def _start_purge_thread(target_uids, options):
        meta = _meta_for_uids(target_uids)
        uids_list = list(target_uids)

        def _job():
            try:
                r = purge_accounts_admin(uids_list, meta=meta, options=options, log=lambda m: q.put(("link_log", m)))
                q.put(("delete_done", (r.get("summary") or "", uids_list, not r.get("verified_clean", False))))
            except Exception as e:
                import traceback
                tb = traceback.format_exc(limit=4)
                q.put(("link_log", f"彻底删除异常详情：{tb}"))
                q.put(("delete_done", (f"删除过程出现异常：{e}", [], True)))

        set_busy(True, f"正在从所有来源彻底删除 {len(uids_list)} 个账号并复检…")
        threading.Thread(target=_job, daemon=True).start()

    def open_delete_confirm(target_uids, auto_confirm=False):
        target_uids = [u for u in dict.fromkeys(str(x) for x in (target_uids or []) if x)]
        if not target_uids:
            messagebox.showinfo("请先选中账号",
                                "请先在表格里选中要删除的账号（支持 Ctrl/Shift 多选，或右键点某一行），\n再点红色「删除选中账号」或按键盘 Delete 键。",
                                parent=win)
            return
        if state["busy"]:
            messagebox.showinfo("请稍候", "当前有任务正在运行，等它完成后再删除账号。", parent=win)
            return

        lines_preview = []
        for u in target_uids[:15]:
            r = state["results"].get(u) or {}
            nick = r.get("nickname") or u[:8]
            ph = r.get("phone") or ""
            src = r.get("sources_str") or ""
            lines_preview.append(f"· {nick}  {ph}  ({u[:8]}…)  来源: {src}")
        if len(target_uids) > 15:
            lines_preview.append(f"… 以及其余 {len(target_uids) - 15} 个账号")
        preview_txt = "\n".join(lines_preview)

        if auto_confirm:
            _start_purge_thread(target_uids, {})
            return

        dlg = tk.Toplevel(win)
        dlg.title("彻底删除账号确认")
        dlg.geometry("660x620")
        dlg.minsize(600, 560)
        dlg.transient(win)
        try:
            dlg.grab_set()
        except Exception:
            pass
        dlg.configure(bg="#f8fafc")

        head = tk.Frame(dlg, bg="#dc2626", padx=14, pady=10)
        head.pack(fill="x")
        tk.Label(head, text=f"🗑 即将彻底删除 {len(target_uids)} 个账号（不是仅隐藏显示）",
                 bg="#dc2626", fg="white", font=("Microsoft YaHei UI", 12, "bold")).pack(anchor="w")

        body = tk.Frame(dlg, bg="#f8fafc", padx=16, pady=10)
        body.pack(fill="both", expand=True)
        tk.Label(body, text=preview_txt, bg="#f8fafc", fg="#0f172a", font=("Consolas", 10), justify="left").pack(anchor="w")

        v_plugin = tk.BooleanVar(value=True)
        v_wbs = tk.BooleanVar(value=True)
        v_desktop = tk.BooleanVar(value=True)
        v_exports = tk.BooleanVar(value=True)
        v_remember = tk.BooleanVar(value=True)
        v_restart_desk = tk.BooleanVar(value=False)

        opts_frame = tk.LabelFrame(body, text=" 物理清除范围（勾选的项目会直接从磁盘和插件里删掉凭证与记录） ", bg="#f8fafc", padx=10, pady=8)
        opts_frame.pack(fill="x", pady=(12, 8))
        ttk.Checkbutton(opts_frame, text="DSH 插件：删除 Vault 凭证、移出号池轮询、清插件内存与账号列表、加入 dismiss 防插件再扫回", variable=v_plugin).pack(anchor="w", pady=2)
        ttk.Checkbutton(opts_frame, text="wb-switch：从 accounts.json 以及所有 .bak / backups 历史备份中删除该账号记录", variable=v_wbs).pack(anchor="w", pady=2)
        ttk.Checkbutton(opts_frame, text="WorkBuddy 桌面/扩展：若当前登录的是被删号则退出登录；并删除历史 .info / 备份里所有该号记录", variable=v_desktop).pack(anchor="w", pady=2)
        ttk.Checkbutton(opts_frame, text="导出 JSON 与后台导入库：清理输出目录、桌面 wb_*.json、pool_extra_accounts.json 里的该号记录", variable=v_exports).pack(anchor="w", pady=2)
        ttk.Checkbutton(opts_frame, text="防复活：加入本机删除屏蔽名单，三方拉取/桌面重扫不再自动识别它（以后主动导入 JSON 可恢复）", variable=v_remember).pack(anchor="w", pady=2)

        restart_cb = ttk.Checkbutton(opts_frame, text="若 WorkBuddy 桌面端正在运行：删完后自动重启桌面端（防止它退出时回写旧登录态）", variable=v_restart_desk)
        restart_cb.pack(anchor="w", pady=(6, 2))
        if v_desktop.get() is False:
            restart_cb.configure(state="disabled")
        v_desktop.trace_add("write", lambda *_: restart_cb.configure(state=("normal" if v_desktop.get() else "disabled")))

        note = ("说明：删除后账号会写入本后台防复活名单，以后打开统计页或点「从三方拉取」都不会再识别出来。\n"
                "被修改/删除的原始文件会先备份到隔离目录 ~/.wb-link-tool/quarantine/（该目录不会被扫描识别）。\n"
                "如果以后想重新用回某个被删的号，直接点「导入账号JSON」导入它的 token 即可自动解除屏蔽并重新加入。")
        tk.Label(body, text=note, bg="#f8fafc", fg="#475569", font=("Microsoft YaHei UI", 9), justify="left", wraplength=620).pack(anchor="w", pady=(6, 8))

        bf = tk.Frame(body, bg="#f8fafc")
        bf.pack(fill="x", side="bottom", pady=(8, 0))

        def _do_ok():
            options = {
                "plugin": bool(v_plugin.get()), "wbswitch": bool(v_wbs.get()), "desktop": bool(v_desktop.get()),
                "exports": bool(v_exports.get()), "pool_extra": True, "remember": bool(v_remember.get()),
                "restart_desktop": bool(v_restart_desk.get()),
            }
            try:
                dlg.grab_release()
            except Exception:
                pass
            dlg.destroy()
            _start_purge_thread(target_uids, options)

        tk.Button(bf, text=f"确认彻底删除 ({len(target_uids)} 个账号)", bg="#dc2626", fg="white",
                  activebackground="#b91c1c", font=("Microsoft YaHei UI", 11, "bold"), padx=16, pady=6,
                  relief="flat", cursor="hand2", command=_do_ok).pack(side="left", padx=(0, 10))
        tk.Button(bf, text="取消", font=("Microsoft YaHei UI", 10), padx=14, pady=6,
                  command=lambda: (dlg.grab_release(), dlg.destroy())).pack(side="left")

    def on_delete_selected():
        open_delete_confirm(_selected_delete_uids(), auto_confirm=False)

    btn_del_acct.configure(command=on_delete_selected)

    def on_clear_deleted_blacklist():
        br = _get_bridge()
        if br is None:
            return
        cur_blk = []
        try:
            d = read_json_safe(DELETED_UIDS_FILE)
            cur_blk = d if isinstance(d, list) else []
        except Exception:
            pass
        if not messagebox.askokcancel("解除全部防复活屏蔽",
                                      f"当前防复活屏蔽名单共 {len(cur_blk)} 个 uid。\n\n"
                                      "解除后，之前已从 wb-switch / Vault / 导出 JSON 删除的账号不会自动回来（它们已物理删除），"
                                      "但桌面端其他未清理的登录记录或三方拉取若仍包含这些 uid，刷新后可能会再次识别进本表。\n\n确定解除吗？",
                                      parent=win):
            return
        n, _rem = br.restore_deleted_uids(None)
        ui_log(f"已解除 {n} 个 uid 的防复活屏蔽，正在刷新账号…")
        start_refresh()

    # 右键菜单 + Delete 快捷键
    ctx_menu = tk.Menu(win, tearoff=0)
    ctx_menu.add_command(label="✅ 签到选中账号", command=lambda: start_checkin(list(tree.selection())) if tree.selection() else None)
    ctx_menu.add_command(label="🔍 查看选中账号详情", command=lambda: show_detail(state["results"][tree.selection()[0]]) if tree.selection() and tree.selection()[0] in state["results"] else None)
    ctx_menu.add_separator()
    ctx_menu.add_command(label="🗑 彻底删除选中账号", command=on_delete_selected)
    ctx_menu.add_command(label="♻️ 解除全部删除屏蔽（防复活名单清零）", command=on_clear_deleted_blacklist)

    def on_tree_right_click(evt):
        iid = tree.identify_row(evt.y)
        if iid:
            if iid not in tree.selection():
                tree.selection_set(iid)
            tree.focus(iid)
        n = len(tree.selection())
        ctx_menu.entryconfigure(0, label=f"✅ 签到选中账号 ({n})")
        ctx_menu.entryconfigure(3, label=f"🗑 彻底删除选中账号 ({n})")
        ctx_menu.tk_popup(evt.x_root, evt.y_root)

    tree.bind("<Button-3>", on_tree_right_click)
    win.bind("<Delete>", lambda e: on_delete_selected() if win.focus_get() is tree else None)

    # 双击查看详情 + 行内单号签到
    def show_detail(res):
        dwin = tk.Toplevel(win)
        dwin.title(f"账号详情 — {res.get('nickname')} ({res['uid'][:8]})")
        dwin.geometry("680x520")
        txt = tk.Text(dwin, font=("Microsoft YaHei UI", 10), wrap="word", padx=14, pady=12)
        txt.pack(fill="both", expand=True)

        def refresh_detail_text():
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            pb_txt = "、".join(f"{p['name']}+{p['credit_num']}" for p in (res.get("pending_benefits") or [])) or "无"
            lines = [
                f"昵称：{res.get('nickname')}",
                f"手机号：{res.get('phone') or '（未知）'}",
                f"UID：{res.get('uid')}",
                f"来源：{res.get('sources_str')}",
                f"可用状态：{res.get('status_text')}",
                f"当前剩余积分：{res.get('credits_text')}（套餐/积分包数量：{res.get('pkg_count')}）",
                "",
                f"签到活动开启：{'是' if res.get('ck_active') else ('否/企业版不适用' if res.get('ck_active') is False else '未读取')}",
                f"今日签到状态：{checkin_display(res)}",
                f"连签天数：{res.get('streak_days')} 天 | 累计签到天数：{res.get('cumulative_days')} 天",
                f"历史累计签到已领积分：{res.get('total_ck_credits')}",
                f"待领取赠送/补偿福利：{pb_txt}",
                f"本次运行新领积分：+{res.get('gained_this_run') or 0}",
                "",
                f"AT 到期（北京）：{res.get('at_exp')}",
                f"RT 到期（北京）：{res.get('rt_exp')}",
                f"备注：{res.get('note') or '—'}",
            ]
            txt.insert("1.0", "\n".join(lines))
            txt.configure(state="disabled")

        refresh_detail_text()
        bf = ttk.Frame(dwin, padding=8)
        bf.pack(fill="x")

        def do_single_checkin():
            if state["busy"]:
                messagebox.showinfo("请稍候", "当前已有批量任务在运行，请等它完成后再操作。", parent=dwin)
                return

            def _one():
                r_live_list, st_l, _rep = run_batch([res], mode="checkin", allow_refresh=var_rt.get(),
                                                    claim_benefits=var_benefit.get(),
                                                    log_cb=lambda m: ui_log(m))
                r_live = r_live_list[0] if r_live_list else res
                state["results"][r_live["uid"]] = r_live

                def _ui():
                    if state["closed"] or not dwin.winfo_exists():
                        return
                    res.clear()
                    res.update(r_live)
                    refresh_detail_text()
                    render_table()
                    update_cards()
                    b_single.configure(state="normal")
                dwin.after(0, _ui)

            b_single.configure(state="disabled")
            threading.Thread(target=_one, daemon=True).start()

        def copy_uid():
            win.clipboard_clear()
            win.clipboard_append(res["uid"])

        b_single = ttk.Button(bf, text="✅ 立即给该账号签到", command=do_single_checkin)
        b_single.pack(side="left", padx=4)
        ttk.Button(bf, text="🗑 彻底删除此账号", command=lambda: (dwin.destroy(), open_delete_confirm([res["uid"]], auto_confirm=False))).pack(side="left", padx=4)
        ttk.Button(bf, text="复制 UID", command=copy_uid).pack(side="left", padx=4)
        ttk.Button(bf, text="关闭", command=dwin.destroy).pack(side="right", padx=4)

    def on_double_click(_evt):
        sel = tree.selection()
        if sel and sel[0] in state["results"]:
            show_detail(state["results"][sel[0]])

    tree.bind("<Double-1>", on_double_click)

    def on_close():
        state["closed"] = True
        if not embedded:
            global _POOL_WIN
            _POOL_WIN = None
        try:
            win.destroy()
        except Exception:
            pass

    win._pool_refresh_uids = lambda uids=None: start_refresh(uids)
    win._pool_on_delete = lambda uids=None, auto_confirm=True: open_delete_confirm(uids if uids is not None else _selected_delete_uids(), auto_confirm=auto_confirm)
    win._pool_tree = tree
    if embedded:
        def _on_emb_destroy(e):
            if e.widget is win:
                state["closed"] = True
                try:
                    parent._embedded_pool_win = None
                except Exception:
                    pass
        win.bind("<Destroy>", _on_emb_destroy, add="+")
    else:
        win.protocol("WM_DELETE_WINDOW", on_close)
    win.after(100, poll_q)
    ui_log(f"已加载本机账号 {len(state['base_accts'])} 个，自动开始查询实时积分与签到状态…")
    start_refresh()
    try:
        import wb_tooltip
        wb_tooltip.install_tooltips(win)
    except Exception:
        pass
    return win


if __name__ == "__main__":
    # CLI: --delete <uid1> [uid2 ...] 彻底删除指定 uid 的全部本机存储并复检；--clear-block 清空防复活名单
    if "--delete" in sys.argv:
        i = sys.argv.index("--delete")
        duids = [a for a in sys.argv[i + 1:] if not a.startswith("--")]
        rr = purge_accounts_admin(duids, log=safe_print)
        safe_print(rr.get("summary", ""))
        sys.exit(0 if rr.get("verified_clean") else 2)
    if "--clear-block" in sys.argv:
        br = _get_bridge()
        n, rem = br.restore_deleted_uids(None)
        safe_print(f"已解除 {n} 个 uid 的防复活屏蔽，剩余 {rem} 个。")
        sys.exit(0)
    # 允许 python wb_pool_admin.py [--checkin] 直接跑无界面统计/签到
    cli_pool(do_checkin=("--checkin" in sys.argv))

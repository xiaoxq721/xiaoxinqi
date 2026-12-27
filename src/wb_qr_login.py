# -*- coding: utf-8 -*-
"""
扫码登录 / 导入账号 / 一键唤醒 CodeBuddy 扫码 独立模块
- 走官方 WeChat Keycloak broker (`kc_idp_hint=weixinwebchat`) 生成微信官方扫码二维码
- 弹出自绘二维码窗口（扫码、手机确认、二维码过期自动刷新），同时可一键打开官方网页扫码
- 扫码确认后自动完成 Keycloak broker -> 短会话 -> 绑定 plugin_state -> 换取 AT/RT -> 拉取账号资料
- 结果保存单号 JSON + 批量导入 JSON + pool_extra_accounts.json + wb-switch accounts.json + DSH 插件 Vault
- 支持把任意账号 JSON（文件或文本）一键导入后台积分统计
- 一键唤醒 CodeBuddy 扫码：弹窗二维码 + 自动打开浏览器官方扫码页 + 唤醒本机 CodeBuddy IDE / CLI / WorkBuddy 桌面端
"""
import base64
import datetime
import http.cookiejar
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import tempfile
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
POOL_EXTRA_FILE = os.path.join(DATA_DIR, "pool_extra_accounts.json")
DELETED_UIDS_FILE = os.path.join(DATA_DIR, "deleted_uids.json")
WB_SWITCH_BACKUP_DIR = os.path.join(HOME, ".wb-switch", "backups")
CODEBUDDY_SETTINGS_JSON = os.path.join(HOME, ".codebuddy", "settings.json")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
KEYCLOAK_REALM_BASE = "https://www.codebuddy.cn/auth/realms/copilot"
KEYCLOAK_ISS = KEYCLOAK_REALM_BASE

PRODUCTS = {
    "codebuddy": {"api_base": "https://www.codebuddy.cn", "host": "www.codebuddy.cn", "platform": "codebuddy", "label": "CodeBuddy"},
    "workbuddy": {"api_base": "https://www.workbuddy.cn", "host": "www.workbuddy.cn", "platform": "workbuddy", "label": "WorkBuddy"},
}


# ---------------------------------------------------------------------------
# 通用 JSON / JWT 工具
# ---------------------------------------------------------------------------
def _decode_jwt(token):
    try:
        parts = str(token or "").split(".")
        if len(parts) < 2:
            return {}
        s = parts[1]
        s += "=" * (-len(s) % 4)
        raw = base64.urlsafe_b64decode(s.encode("ascii"))
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {}


def _read_json(path, default=None):
    try:
        if not os.path.exists(path):
            return default
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json_atomic(obj, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + f".tmp.{os.getpid()}.{int(time.time() * 1000)}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _ts_str(ms=None):
    if ms is None:
        ms = int(time.time() * 1000)
    return datetime.datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M:%S")


def _clean_domain(domain, default="www.codebuddy.cn"):
    d = str(domain or "").strip()
    if d.startswith("http://") or d.startswith("https://"):
        d = urllib.parse.urlsplit(d).hostname or d
    return d or default


# ---------------------------------------------------------------------------
# 解除防复活名单（扫码/重新导入一个之前被删掉的账号时应允许重新加入）
# ---------------------------------------------------------------------------
def unblock_uids(uids, log=None):
    uids = {str(u) for u in (uids or []) if u}
    if not uids:
        return
    try:
        blk = _read_json(DELETED_UIDS_FILE, [])
        if isinstance(blk, list) and blk:
            new_blk = [x for x in blk if str(x) not in uids]
            if len(new_blk) != len(blk):
                _save_json_atomic(new_blk, DELETED_UIDS_FILE)
                if log:
                    log(f"已从本工具删除名单解除 {len(blk) - len(new_blk)} 个账号（允许重新导入/登录）")
    except Exception as e:
        if log:
            log(f"更新本地删除名单失败（忽略）: {e}")


# ---------------------------------------------------------------------------
# HTTP 会话（共享同一个 CookieJar，支持手动读 3xx Location）
# ---------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _HttpSession:
    def __init__(self, log=None):
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.no_redir = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj), _NoRedirect())
        self.log = log or (lambda m: None)

    def request(self, url, method="GET", data=None, headers=None, follow=True, timeout=25):
        hdrs = {"User-Agent": UA, "Accept": "*/*"}
        if headers:
            hdrs.update(headers)
        body = None
        if data is not None:
            if isinstance(data, (dict, list)):
                body = json.dumps(data, ensure_ascii=False).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            elif isinstance(data, str):
                body = data.encode("utf-8")
            else:
                body = data
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        op = self.opener if follow else self.no_redir
        try:
            with op.open(req, timeout=timeout) as r:
                raw = r.read()
                return r.status, dict(r.headers), raw, r.geturl()
        except urllib.error.HTTPError as e:
            raw = b""
            try:
                raw = e.read()
            except Exception:
                pass
            return e.code, dict(e.headers or {}), raw, getattr(e, "url", url)

    def request_json(self, url, method="GET", data=None, headers=None, follow=True, timeout=25):
        st, hd, raw, furl = self.request(url, method=method, data=data, headers=headers, follow=follow, timeout=timeout)
        txt = raw.decode("utf-8", "replace")
        try:
            j = json.loads(txt)
        except Exception:
            j = {"_raw": txt[:400]}
        return st, j, txt, furl


# ---------------------------------------------------------------------------
# 二维码图片生成（cv2 优先 -> 微信官方码图回退，返回 PNG 字节）
# ---------------------------------------------------------------------------
def make_qr_png_bytes(qr_text, uuid_str="", box_px=320):
    # 首选：微信官方二维码 PNG 接口（官方样式带微信图标、清晰、无第三方依赖，exe 体积不膨胀）
    if uuid_str:
        try:
            url = f"https://open.weixin.qq.com/connect/qrcode/{urllib.parse.quote(str(uuid_str))}"
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Referer": "https://open.weixin.qq.com/"})
            with urllib.request.urlopen(req, timeout=10) as r:
                raw_png = r.read()
            if raw_png and raw_png[:4] == b"\x89PNG":
                return raw_png
        except Exception:
            pass
    try:
        import cv2
        import numpy as np  # cv2 自带依赖
        mat = cv2.QRCodeEncoder_create().encode(str(qr_text))
        raw = np.array(mat)
        dark = raw < (raw.max() / 2.0) if raw.max() > 0 else np.ones_like(raw, dtype=bool)
        n = dark.shape[0]
        quiet = 4
        total = n + quiet * 2
        canvas = np.full((total, total), 255, dtype=np.uint8)
        for r in range(n):
            for c in range(n):
                if dark[r, c]:
                    canvas[r + quiet, c + quiet] = 0
        scale = max(1, int(box_px / total))
        big = np.repeat(np.repeat(canvas, scale, axis=0), scale, axis=1)
        ok, buf = cv2.imencode(".png", big)
        if ok:
            return bytes(buf.tobytes())
    except Exception:
        pass

    # 回退：微信官方二维码图片地址
    if uuid_str:
        url = f"https://open.weixin.qq.com/connect/qrcode/{urllib.parse.quote(str(uuid_str))}"
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Referer": "https://open.weixin.qq.com/"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read()
    raise RuntimeError("二维码图片生成失败")


# ---------------------------------------------------------------------------
# 扫码登录会话核心
# ---------------------------------------------------------------------------
class QRLoginSession:
    def __init__(self, product="codebuddy", log=None):
        if product not in PRODUCTS:
            product = "codebuddy"
        self.product = product
        self.cfg = PRODUCTS[product]
        self.api_base = self.cfg["api_base"]
        self.host = self.cfg["host"]
        self.platform = self.cfg["platform"]
        self.log = log or (lambda m: None)
        self.http = _HttpSession(log=self.log)

        self.plugin_state = ""
        self.auth_url = ""
        self.uuid = ""
        self.qr_text = ""
        self.kc_broker_state = ""
        self.kc_broker_url = ""
        self.png_bytes = b""
        self.created_at = 0.0

    def info(self):
        return {
            "uuid": self.uuid,
            "qr_text": self.qr_text,
            "auth_url": self.auth_url,
            "plugin_state": self.plugin_state,
            "product": self.product,
            "png_bytes": self.png_bytes,
        }

    def create_qr(self):
        """初始化官方登录 state -> Keycloak broker 跳转 -> 微信 qrconnect uuid，并生成二维码 PNG。"""
        self.log("正在创建官方登录会话…")
        st, j, txt, _ = self.http.request_json(
            f"{self.api_base}/v2/plugin/auth/state?platform={urllib.parse.quote(self.platform)}",
            method="POST", data={}, headers={"Accept": "application/json",
                                             "Origin": self.api_base,
                                             "Referer": f"{self.api_base}/login?platform={self.platform}"},
            timeout=20,
        )
        data = (j or {}).get("data") if isinstance(j, dict) else None
        state_val = ""
        auth_url = ""
        if isinstance(data, dict):
            state_val = data.get("state") or data.get("loginState") or ""
            auth_url = data.get("authUrl") or data.get("auth_url") or ""
        if not state_val:
            raise RuntimeError(f"获取登录 state 失败 (HTTP {st}): {txt[:220]}")
        self.plugin_state = state_val
        if not auth_url:
            auth_url = f"{self.api_base}/login?platform={urllib.parse.quote(self.platform)}&state={urllib.parse.quote(state_val)}"
        self.auth_url = auth_url
        self.log(f"已获取官方登录 state（{self.cfg['label']}）")

        # 1) Keycloak auth endpoint -> 302 到 broker/weixinwebchat/login
        auth_ep = (KEYCLOAK_REALM_BASE + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": "login",
            "response_type": "code",
            "redirect_uri": auth_url,
            "kc_idp_hint": "weixinwebchat",
            "prompt": "login",
        }))
        st1, hd1, raw1, _ = self.http.request(auth_ep, headers={"Accept": "text/html"}, follow=False, timeout=20)
        loc1 = hd1.get("Location") or hd1.get("location") or ""
        if st1 not in (301, 302, 303, 307) or "broker/weixinwebchat" not in loc1:
            raise RuntimeError(f"微信登录入口跳转异常 (HTTP {st1}): {raw1.decode('utf-8', 'replace')[:200]}")
        if loc1.startswith("/"):
            loc1 = "https://www.codebuddy.cn" + loc1

        # 2) broker login -> 302 到 open.weixin.qq.com/connect/qrconnect?...
        st2, hd2, raw2, _ = self.http.request(loc1, headers={"Accept": "text/html", "Referer": f"{self.api_base}/"}, follow=False, timeout=20)
        loc2 = hd2.get("Location") or hd2.get("location") or ""
        if st2 not in (301, 302, 303, 307) or "qrconnect" not in loc2:
            # 若已直接跳转（某些会话态），跟随再试一次或报错
            raise RuntimeError(f"获取微信扫码地址异常 (HTTP {st2}): {loc2[:160]} {raw2.decode('utf-8', 'replace')[:120]}")
        self.kc_broker_url = loc1
        self.kc_broker_state = urllib.parse.parse_qs(urllib.parse.urlsplit(loc2).query).get("state", [""])[0]

        # 3) 请求微信 qrconnect 页面拿 uuid
        st3, hd3, raw3, _ = self.http.request(loc2, headers={"Accept": "text/html", "Referer": f"{self.api_base}/"}, follow=True, timeout=25)
        page = raw3.decode("utf-8", "replace")
        m_uuid = re.search(r"uuid=([A-Za-z0-9_\-]{8,40})", loc2 + "\n" + page)
        if not m_uuid:
            raise RuntimeError(f"未从微信扫码页提取到 uuid (HTTP {st3})")
        self.uuid = m_uuid.group(1)
        self.qr_text = f"https://open.weixin.qq.com/connect/confirm?uuid={self.uuid}"
        self.png_bytes = make_qr_png_bytes(self.qr_text, self.uuid, box_px=320)
        self.created_at = time.time()
        self.log(f"已生成微信官方二维码（uuid={self.uuid[:8]}…），请用微信扫码")
        return self.info()

    def _finish_broker_and_get_token(self, wx_code, on_event=None):
        """拿到微信 wx_code 后完成 Keycloak broker 回调、短会话、plugin_state 绑定与 Token 拉取。"""
        emit = on_event or (lambda k, v: None)

        # 4) broker endpoint（跟随跳转，收集 Set-Cookie 与最终 URL）
        ep_url = (KEYCLOAK_REALM_BASE + "/broker/weixinwebchat/endpoint?" + urllib.parse.urlencode({
            "code": wx_code, "state": self.kc_broker_state,
        }))
        emit("stage", "微信已确认，正在回传登录凭证…")
        st, hd, raw, final_url = self.http.request(ep_url, headers={"Accept": "text/html,application/xhtml+xml", "Referer": "https://open.weixin.qq.com/"}, follow=True, timeout=30)
        final_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(final_url).query)
        oidc_code = (final_qs.get("code") or [""])[0]
        iss = (final_qs.get("iss") or [KEYCLOAK_ISS])[0]

        # 如果未跟随到最终页（例如 redirect 到外部 origin 需要再跳一次），手动跟一轮
        if not oidc_code:
            loc = hd.get("Location") or hd.get("location") or ""
            if st in (301, 302, 303, 307) and loc:
                loc_abs = urllib.parse.urljoin(ep_url, loc)
                st_b, hd_b, raw_b, furl_b = self.http.request(loc_abs, follow=True, timeout=30)
                final_url = furl_b or loc_abs
                final_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(final_url).query)
                oidc_code = (final_qs.get("code") or [""])[0]
                iss = (final_qs.get("iss") or [iss])[0]

        emit("log", f"Keycloak 回调完成（HTTP {st}），拿到 OIDC code={'是' if oidc_code else '否'}，会话 Cookie 数={len(self.http.cj)}")

        # 5) 建立 Web 短会话 Cookie（/auth-v2/realms/copilot/signin/session）
        # 官方 sw()：只从最终 redirect_uri 删除 code/iss/session_state，保留 platform/state 参数
        clean_parts = urllib.parse.urlsplit(final_url or self.auth_url)
        q_pairs = urllib.parse.parse_qsl(clean_parts.query, keep_blank_values=True)
        clean_q = [(k, v) for k, v in q_pairs if k not in ("code", "iss", "session_state")]
        clean_redirect_uri = urllib.parse.urlunsplit((
            clean_parts.scheme, clean_parts.netloc, clean_parts.path,
            urllib.parse.urlencode(clean_q), "",
        ))
        session_ok = False
        if oidc_code:
            st_s, j_s, txt_s, _ = self.http.request_json(
                "https://www.codebuddy.cn/auth-v2/realms/copilot/signin/session",
                method="POST",
                data={"code": oidc_code, "issuer": iss, "redirect_uri": clean_redirect_uri},
                headers={"Accept": "application/json", "Content-Type": "application/json",
                         "Origin": "https://www.codebuddy.cn", "Referer": self.auth_url},
                follow=True, timeout=25,
            )
            session_ok = st_s in (200, 204)
            emit("log", f"建立登录会话 Cookie：HTTP {st_s}" + ("" if session_ok else f" -> {txt_s[:180]}"))

        # 6) 通知插件登录回调把 token 写入 plugin_state（官方 /console/auth/login?platform=&state= 路径）
        st_c, j_c, txt_c, _ = self.http.request_json(
            f"{self.api_base}/console/auth/login?" + urllib.parse.urlencode({
                "platform": self.platform, "state": self.plugin_state, "domain": self.host,
            }),
            method="GET",
            headers={"Accept": "application/json", "X-Domain": self.host,
                     "Origin": self.api_base, "Referer": self.auth_url},
            follow=True, timeout=25,
        )
        emit("log", f"绑定登录状态（/console/auth/login）：HTTP {st_c} -> {txt_c[:200]}")

        # 若 /console/auth/login 未直接写入 plugin_state，再尝试 codebuddy.cn 域名 variant / workbuddy.cn variant
        code_c = (j_c or {}).get("code") if isinstance(j_c, dict) else None
        if st_c != 200 or (code_c not in (0, 200, None)):
            for alt_base in ("https://www.codebuddy.cn", "https://www.workbuddy.cn"):
                if alt_base == self.api_base:
                    continue
                st_alt, j_alt, txt_alt, _ = self.http.request_json(
                    f"{alt_base}/console/auth/login?" + urllib.parse.urlencode({
                        "platform": self.platform, "state": self.plugin_state, "domain": urllib.parse.urlsplit(alt_base).hostname,
                    }),
                    method="GET",
                    headers={"Accept": "application/json", "X-Domain": urllib.parse.urlsplit(alt_base).hostname},
                    follow=True, timeout=15,
                )
                emit("log", f"备用绑定域名 {urllib.parse.urlsplit(alt_base).hostname}：HTTP {st_alt} -> {txt_alt[:140]}")
                if st_alt == 200 and isinstance(j_alt, dict) and j_alt.get("code") in (0, 200):
                    break

        # 7) 轮询 /v2/plugin/auth/token?state=... 拿 AT/RT（若尚未就绪，继续尝试用 broker 会话补一次绑定）
        emit("stage", "正在换取账号 Token…")
        tokens = None
        t0 = time.time()
        last_txt = ""
        last_retry_bind = 0.0
        while time.time() - t0 < 55:
            st_t, j_t, txt_t, _ = self.http.request_json(
                f"{self.api_base}/v2/plugin/auth/token?state={urllib.parse.quote(self.plugin_state)}",
                method="GET", headers={"X-No-Authorization": "true", "Accept": "application/json"},
                follow=True, timeout=20,
            )
            last_txt = txt_t
            td = (j_t or {}).get("data") if isinstance(j_t, dict) else None
            if isinstance(td, dict) and (td.get("accessToken") or td.get("access_token")):
                at = td.get("accessToken") or td.get("access_token")
                rt = td.get("refreshToken") or td.get("refresh_token") or ""
                tokens = {
                    "access_token": at,
                    "refresh_token": rt,
                    "token_type": td.get("tokenType") or td.get("token_type") or "Bearer",
                    "expires_in": int(td.get("expiresIn") or td.get("expires_in") or 2419200),
                    "refresh_expires_in": int(td.get("refreshExpiresIn") or td.get("refresh_expires_in") or 2591999),
                    "domain": td.get("domain") or self.host,
                }
                break
            # 每 12 秒补绑一次（有些场景 plugin_state 消费过一次或被短会话延后写入）
            now_t = time.time()
            if oidc_code and now_t - last_retry_bind >= 12 and now_t - t0 >= 10:
                last_retry_bind = now_t
                self.http.request(
                    f"{self.api_base}/console/auth/login?" + urllib.parse.urlencode({
                        "platform": self.platform, "state": self.plugin_state, "domain": self.host,
                    }),
                    headers={"Accept": "application/json", "X-Domain": self.host}, follow=True, timeout=15,
                )
            time.sleep(1.5)

        if not tokens:
            # 兜底：如果短会话已建立但 plugin_state 未绑定成功，直接用当前 Web Cookie 走 auth state 生成/绑定流程再试
            raise RuntimeError(f"扫码已确认但未在限时内换取到 Token（请重试，或改点「同时打开浏览器扫码」）：{last_txt[:200]}")

        # 8) 拉取账号资料 /v2/plugin/login/account
        emit("stage", "Token 已获取，正在拉取账号信息…")
        domain = _clean_domain(tokens.get("domain") or self.host, self.host)
        acct_info = self._fetch_account_profile(tokens["access_token"], domain)
        if not domain or domain in ("",):
            domain = self.host
        tokens["domain"] = domain

        uid = str(acct_info.get("uid") or _decode_jwt(tokens["access_token"]).get("sub") or "")
        nick = str(acct_info.get("nickname") or _decode_jwt(tokens["access_token"]).get("preferred_username") or uid[:8] or "扫码账号")
        phone = str(acct_info.get("phoneNumber") or acct_info.get("phone") or "")
        uin = str(acct_info.get("uin") or "")
        emit("stage", f"🎉 登录成功：{nick}（{phone or uid[:10]}）")
        return {
            "tokens": tokens,
            "account": acct_info,
            "product": self.product,
            "plugin_state": self.plugin_state,
            "domain": domain,
            "uid": uid,
            "nickname": nick,
            "phone": phone,
            "uin": uin,
        }

    def _fetch_account_profile(self, at, domain):
        for attempt in range(20):
            st, j, txt, _ = self.http.request_json(
                f"{self.api_base}/v2/plugin/login/account?state={urllib.parse.quote(self.plugin_state)}",
                method="GET",
                headers={"Authorization": f"Bearer {at}", "X-Domain": domain or self.host,
                         "X-No-User-Id": "true", "X-No-Enterprise-Id": "true", "Accept": "application/json"},
                follow=True, timeout=20,
            )
            d = (j or {}).get("data") if isinstance(j, dict) else None
            if isinstance(d, dict) and (d.get("uid") or d.get("nickname") or d.get("phoneNumber")):
                return d
            if isinstance(d, dict) and isinstance(d.get("account"), dict) and d["account"].get("uid"):
                return d["account"]
            code = (j or {}).get("code") if isinstance(j, dict) else None
            if code == 12151 or st in (401, 403, 404):
                time.sleep(1.5)
                continue
            time.sleep(1.0)
        return {}


# ---------------------------------------------------------------------------
# 完整轮询登录（后台线程调用）
# ---------------------------------------------------------------------------
def run_qr_login_flow(product="codebuddy", session=None, on_event=None, abort_event=None, timeout_s=240, max_qr_refresh=4):
    """
    on_event(kind, payload):
      - ("log", str)
      - ("stage", str)
      - ("qr", info_dict)             首次或自动刷新后给出新的二维码
      - ("status", ("pending"|"scanned"|"confirmed", str))
      - ("done", result_dict)         result_dict 含 tokens / account / uid / nickname / phone
      - ("error", err_str)
    """
    emit = on_event or (lambda k, v: None)

    def check_abort():
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("用户取消了扫码登录")

    sess = session or QRLoginSession(product=product, log=lambda m: emit("log", m))
    refreshes = 0
    while True:
        check_abort()
        qr = sess.create_qr()
        emit("qr", qr)
        emit("status", ("pending", "请使用微信扫码登录（也可扫浏览器中打开的官方二维码）"))

        t0 = time.time()
        wx_code = None
        need_refresh = False
        while time.time() - t0 < timeout_s:
            check_abort()
            poll_url = f"https://long.open.weixin.qq.com/connect/l/qrconnect?uuid={urllib.parse.quote(sess.uuid)}"
            try:
                st, hd, raw, _ = sess.http.request(poll_url, headers={"Referer": "https://open.weixin.qq.com/"}, follow=True, timeout=32)
                txt = raw.decode("utf-8", "replace")
            except (socket.timeout, TimeoutError, urllib.error.URLError) as e:
                # 微信长轮询超时属于正常（代表未扫码）
                if isinstance(e, urllib.error.URLError) and "timed out" not in str(e).lower() and "timeout" not in str(e).lower():
                    emit("log", f"长轮询网络提示：{e}，继续等待…")
                continue
            m_err = re.search(r"wx_errcode\s*=\s*(\d+)", txt)
            m_code = re.search(r"wx_code\s*=\s*'([^']*)'", txt)
            errcode = int(m_err.group(1)) if m_err else -1

            if errcode == 408:
                emit("status", ("pending", f"等待扫码中…（已等待 {int(time.time() - t0)}s）"))
                time.sleep(1.0)
            elif errcode == 404:
                emit("status", ("scanned", "✅ 已扫码！请在手机微信上点击「确认登录」"))
            elif errcode == 405:
                wx_code = m_code.group(1) if m_code else ""
                emit("status", ("confirmed", "已确认登录，正在获取 Token…"))
                break
            elif errcode in (402, 403):
                need_refresh = True
                emit("log", f"二维码已过期（wx_errcode={errcode}）")
                break
            else:
                time.sleep(1.5)

        if abort_event is not None and abort_event.is_set():
            return None

        if need_refresh or (not wx_code and time.time() - t0 >= timeout_s):
            refreshes += 1
            if refreshes > max_qr_refresh:
                emit("error", "二维码多次过期未完成扫码，已停止自动刷新。请点击「刷新二维码」重试。")
                return None
            emit("log", f"自动刷新二维码（第 {refreshes} 次）…")
            continue

        if wx_code:
            res = sess._finish_broker_and_get_token(wx_code, on_event=emit)
            return res
    return None


# ---------------------------------------------------------------------------
# 构建 wb-switch 原生导入项 & 保存登录结果
# ---------------------------------------------------------------------------
def build_wbswitch_item(tokens, phone, nickname, domain="www.codebuddy.cn", user_id_fallback="", account_raw=None):
    at = tokens["access_token"]
    rt = tokens.get("refresh_token", "") or ""
    atp = _decode_jwt(at)
    rtp = _decode_jwt(rt)
    now_ms = int(time.time() * 1000)
    now_s = now_ms // 1000
    at_exp_s = int(atp.get("exp") or (now_s + int(tokens.get("expires_in") or 2419200)))
    rt_exp_s = int(rtp.get("exp") or (now_s + int(tokens.get("refresh_expires_in") or 2591999)))
    uid = str(atp.get("sub") or user_id_fallback or "")
    nick = nickname or atp.get("preferred_username") or phone or uid[:8]
    scope = atp.get("scope") or "acr offline_access openid email profile roles web-origins"
    sid = atp.get("sid") or ""
    dm = _clean_domain(domain, "www.codebuddy.cn")

    auth_raw = {
        "accessToken": at, "refreshToken": rt, "tokenType": tokens.get("token_type") or "Bearer",
        "domain": dm, "expiresIn": max(1, at_exp_s - now_s), "refreshExpiresIn": max(1, rt_exp_s - now_s),
        "scope": scope, "sessionState": sid,
    }
    acct_raw = dict(account_raw or {})
    uin = str(acct_raw.get("uin") or "")
    ent_id = acct_raw.get("enterpriseId") or None
    ent_name = acct_raw.get("enterpriseName") or None
    profile_raw = {
        "uid": uid, "nickname": nick, "uin": uin, "type": "personal", "lastLogin": True,
        "isCreator": False, "isAdmin": False, "pluginEnabled": True,
        "deployStatus": {"statusCode": 0, "statusMsg": "", "detailMsg": ""},
        "accountType": "", "sso": {"domain": "", "domainModifiedTimes": 0},
        "idp": "", "areaInfoComplete": False, "oneidAccountId": "",
        "isCurrentOneIdEnterprise": False, "isCurrentOneIdPersonal": True, "isFirstLogin": False,
        "phoneNumber": phone or acct_raw.get("phoneNumber") or "", "enterpriseId": ent_id, "enterpriseName": ent_name,
    }
    item = {
        "id": str(uuid.uuid4()), "uid": uid, "nickname": nick, "email": acct_raw.get("email") or None,
        "enterpriseName": ent_name, "enterpriseId": ent_id,
        "access_token": at, "refresh_token": rt, "token_type": tokens.get("token_type") or "Bearer",
        "domain": dm, "expiresAt": at_exp_s * 1000, "refreshExpiresAt": rt_exp_s * 1000,
        "auth_raw": auth_raw, "profile_raw": profile_raw,
        "createdAt": now_ms, "lastUsedAt": now_ms,
    }
    return item


def _write_wbswitch_db_item(item, log=None):
    try:
        os.makedirs(os.path.dirname(WB_DB_FILE), exist_ok=True)
        if os.path.exists(WB_DB_FILE):
            os.makedirs(WB_SWITCH_BACKUP_DIR, exist_ok=True)
            shutil.copy2(WB_DB_FILE, os.path.join(WB_SWITCH_BACKUP_DIR, f"accounts.qr-backup.{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"))
        old = _read_json(WB_DB_FILE, [])
        items = [x for x in old if isinstance(x, dict)] if isinstance(old, list) else []
        uid = item.get("uid")
        replaced = False
        new_list = []
        for x in items:
            if x.get("uid") == uid:
                it = dict(item)
                if x.get("id"):
                    it["id"] = x["id"]
                new_list.append(it)
                replaced = True
            else:
                new_list.append(x)
        if not replaced:
            new_list.insert(0, item)
        _save_json_atomic(new_list, WB_DB_FILE)
        if log:
            log(f"已{'更新' if replaced else '新增'}写入 wb-switch 账号库 ({item.get('nickname')})")
        return True
    except Exception as e:
        if log:
            log(f"写入 wb-switch 账号库失败: {e}")
        return False


def save_login_result(login_res, write_wbswitch=True, sync_vault=True, update_cli_token=False, log=None, source_label="扫码登录"):
    """把扫码登录结果落盘到各账号库，返回包含 single_path/batch_path/uid 等信息的 dict。"""
    emit = log or (lambda m: None)
    tokens = login_res["tokens"]
    acct = login_res.get("account") or {}
    uid = login_res.get("uid") or str(acct.get("uid") or _decode_jwt(tokens["access_token"]).get("sub") or "")
    nick = login_res.get("nickname") or acct.get("nickname") or uid[:8]
    phone = login_res.get("phone") or acct.get("phoneNumber") or ""
    domain = _clean_domain(login_res.get("domain") or tokens.get("domain") or PRODUCTS.get(login_res.get("product", "codebuddy"), {}).get("host", "www.codebuddy.cn"))

    unblock_uids([uid], log=emit)

    item = build_wbswitch_item(tokens, phone, nick, domain=domain, user_id_fallback=uid, account_raw=acct)
    item["uid"] = uid
    item["profile_raw"]["uid"] = uid

    # 1) 保存单号文件 + 更新批量导入文件（和工具现有格式完全一致）
    phone_digits = re.sub(r"\D", "", phone) or "unknown"
    safe_nick = re.sub(r'[\\/:*?"<>|\s]+', "", nick or "账号")[:20]
    single_path = os.path.join(OUT_DIR, f"wb_{phone_digits}_{safe_nick}.json")
    single_with_src = json.loads(json.dumps(item))
    single_with_src["_source"] = {
        "phone": phone, "source": ("手机号登录" if source_label == "手机号登录" else "微信扫码登录"), "product": login_res.get("product", "codebuddy"),
        "generated_at": _ts_str(),
    }
    _save_json_atomic([single_with_src], single_path)

    batch_path = os.path.join(OUT_DIR, "wb-switch批量导入.json")
    existing = _read_json(batch_path, [])
    if not isinstance(existing, list):
        existing = []
    merged = [x for x in existing if isinstance(x, dict) and x.get("uid") != uid]
    merged.insert(0, item)
    _save_json_atomic(merged, batch_path)
    emit(f"已生成单号 JSON：{single_path}")

    # 2) 写入后台导入库 pool_extra_accounts.json（积分统计后台立即可见）
    extra = _read_json(POOL_EXTRA_FILE, [])
    if not isinstance(extra, list):
        extra = []
    now_ms = int(time.time() * 1000)
    extra_rec = {
        "uid": uid, "nickname": nick, "phone": phone, "uin": login_res.get("uin") or str(acct.get("uin") or ""),
        "access_token": tokens["access_token"], "refresh_token": tokens.get("refresh_token", ""),
        "domain": domain, "enterpriseId": acct.get("enterpriseId") or "", "enterpriseName": acct.get("enterpriseName") or "",
        "ts": now_ms, "imported_at": now_ms, "source": source_label,
    }
    extra = [e for e in extra if not (isinstance(e, dict) and e.get("uid") == uid)]
    extra.insert(0, extra_rec)
    _save_json_atomic(extra, POOL_EXTRA_FILE)

    # 3) 合并进 wb-switch
    if write_wbswitch:
        _write_wbswitch_db_item(item, log=emit)

    # 4) 同步进 DSH 插件 Vault（owner=plugin 可自动续期，不入扣费轮询）
    if sync_vault:
        try:
            import wb_link_bridge as br
            rec = {
                "uid": uid, "nickname": nick, "phone": phone, "uin": extra_rec["uin"],
                "at": tokens["access_token"], "rt": tokens.get("refresh_token", ""),
                "access_token": tokens["access_token"], "refresh_token": tokens.get("refresh_token", ""),
                "domain": domain, "enterprise_id": acct.get("enterpriseId") or "",
                "enterprise_name": acct.get("enterpriseName") or "",
                "at_exp_ms": item.get("expiresAt"), "rt_exp_ms": item.get("refreshExpiresAt"),
            }
            aid, ok, note = br.upsert_vault_account(rec, owner="plugin", log=None)
            emit(f"同步 DSH 插件 Vault：{'成功' if ok else '失败'} {note or ''}".strip())
        except Exception as e:
            emit(f"同步插件 Vault 异常（不影响本地使用）: {e}")

    # 5) 可选同步到 CodeBuddy CLI (~/.codebuddy/settings.json env.CODEBUDDY_AUTH_TOKEN)
    if update_cli_token or (os.path.exists(CODEBUDDY_SETTINGS_JSON) and login_res.get("product") == "codebuddy" and update_cli_token is None):
        try:
            st_obj = _read_json(CODEBUDDY_SETTINGS_JSON, {}) or {}
            env_obj = st_obj.setdefault("env", {})
            env_obj["CODEBUDDY_AUTH_TOKEN"] = tokens["access_token"]
            _save_json_atomic(st_obj, CODEBUDDY_SETTINGS_JSON)
            emit("已同步更新 ~/.codebuddy/settings.json 中的 CODEBUDDY_AUTH_TOKEN")
        except Exception as e:
            emit(f"更新 CodeBuddy CLI Token 失败: {e}")

    return {
        "uid": uid, "nickname": nick, "phone": phone,
        "single_path": single_path, "batch_path": batch_path,
        "at_exp": _ts_str(item["expiresAt"]),
        "domain": domain,
    }


# ---------------------------------------------------------------------------
# JSON 导入后台统计（供扫码窗口 & 主界面共用）
# ---------------------------------------------------------------------------
def import_json_to_pool(file_paths=None, json_texts=None, also_sync_wbswitch=True, also_sync_vault=True, log=None):
    """把给定 JSON 文件或文本导入后台积分统计库（解除防复活屏蔽 + 可选同步 wb-switch 与插件 Vault）。"""
    import wb_pool_admin as adm

    emit = log or (lambda m: None)
    paths = list(file_paths or [])
    temp_files = []
    try:
        for txt in (json_texts or []):
            txt = (txt or "").strip()
            if not txt:
                continue
            parsed = json.loads(txt)  # 先验证是合法 JSON，格式错误直接抛清晰异常
            fd, tmp_fp = tempfile.mkstemp(prefix="wb_qr_import_", suffix=".json")
            os.close(fd)
            with open(tmp_fp, "w", encoding="utf-8") as f:
                json.dump(parsed, f, ensure_ascii=False, indent=2)
            temp_files.append(tmp_fp)
            paths.append(tmp_fp)
    except json.JSONDecodeError as e:
        # 兼容多行单行 JSON 拼接粘贴：逐行解析合并为数组
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
        if len(lines) > 1:
            try:
                parsed = [json.loads(ln) for ln in lines]
                fd, tmp_fp = tempfile.mkstemp(prefix="wb_qr_import_", suffix=".json")
                os.close(fd)
                with open(tmp_fp, "w", encoding="utf-8") as f:
                    json.dump(parsed, f, ensure_ascii=False, indent=2)
                temp_files.append(tmp_fp)
                paths.append(tmp_fp)
            except Exception:
                raise ValueError(f"粘贴的 JSON 格式不正确：{e}")
        else:
            raise ValueError(f"粘贴的 JSON 格式不正确：{e}")

    if not paths:
        raise ValueError("没有可导入的 JSON 文件或 JSON 文本")

    # 先扫描所有出现的 uid，解除防复活屏蔽
    uids_found = set()
    for fp in paths:
        d = _read_json(fp)
        recs = d if isinstance(d, list) else ([d] if isinstance(d, dict) else [])
        if isinstance(d, dict) and isinstance(d.get("accounts"), list):
            recs = d["accounts"]
        for r in recs:
            if isinstance(r, dict):
                a = r.get("auth") if isinstance(r.get("auth"), dict) else {}
                at = r.get("access_token") or r.get("accessToken") or a.get("accessToken") or ""
                u = r.get("uid") or (r.get("account") or {}).get("uid") or _decode_jwt(at).get("sub")
                if u:
                    uids_found.add(str(u))
    unblock_uids(uids_found, log=emit)

    try:
        res = adm.import_accounts_from_files(paths, also_sync_wbswitch=also_sync_wbswitch, log=emit)
    finally:
        for tf in temp_files:
            try:
                os.remove(tf)
            except Exception:
                pass

    # 同步进插件 Vault（仅同步，不入扣费轮询）
    if also_sync_vault and uids_found:
        try:
            import wb_link_bridge as br
            extra = _read_json(POOL_EXTRA_FILE, []) or []
            synced = 0
            seen = set()
            for e in extra:
                if not isinstance(e, dict) or e.get("uid") not in uids_found:
                    continue
                u = e.get("uid")
                if u in seen:
                    continue
                seen.add(u)
                rec = {
                    "uid": u, "nickname": e.get("nickname") or "", "phone": e.get("phone") or "",
                    "uin": e.get("uin") or "", "at": e.get("access_token") or "", "rt": e.get("refresh_token") or "",
                    "domain": e.get("domain") or "www.codebuddy.cn",
                    "enterprise_id": e.get("enterpriseId") or "", "enterprise_name": e.get("enterpriseName") or "",
                }
                if rec["at"].startswith("ey"):
                    _aid, ok, _n = br.upsert_vault_account(rec, owner="plugin", log=None)
                    if ok:
                        synced += 1
            emit(f"已同步 {synced} 个导入账号到 DSH 插件 Vault（owner=plugin）")
        except Exception as e:
            emit(f"同步插件 Vault 跳过: {e}")

    return res


# ---------------------------------------------------------------------------
# 一键唤醒 CodeBuddy 扫码：浏览器官方扫码页 + 本地 CodeBuddy / WorkBuddy 唤醒
# ---------------------------------------------------------------------------
def find_local_codebuddy_apps():
    """查找本机 CodeBuddy IDE / CLI 与 WorkBuddy 桌面端，返回字典描述。"""
    info = {"ide_exes": [], "ide_protocol": None, "cli": None, "workbuddy_exe": None}

    # 1) 协议处理器 codebuddy:// 与 workbuddy://
    try:
        import winreg
        for scheme, key in (("codebuddy", "ide_protocol"), ("workbuddy", "wb_protocol")):
            for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(root, rf"Software\Classes\{scheme}\shell\open\command") as k:
                        val = winreg.QueryValueEx(k, "")[0]
                        if val:
                            info[key] = val
                            break
                except OSError:
                    pass
            if info.get(key):
                break
    except Exception:
        pass

    # 2) 常见 IDE 安装目录
    candidates = []
    for env_k in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_k)
        if base:
            candidates.extend([
                os.path.join(base, "Programs", "CodeBuddy", "CodeBuddy.exe"),
                os.path.join(base, "Programs", "CodeBuddy CN", "CodeBuddy CN.exe"),
                os.path.join(base, "CodeBuddy", "CodeBuddy.exe"),
            ])
    for drive in ("C:\\", "D:\\", "E:\\"):
        candidates.extend([
            os.path.join(drive, "CodeBuddy", "CodeBuddy.exe"),
            os.path.join(drive, "Program Files", "CodeBuddy", "CodeBuddy.exe"),
            os.path.join(drive, "workbuddy", "WorkBuddy.exe"),
        ])
    info["workbuddy_exe"] = r"D:\workbuddy\WorkBuddy.exe" if os.path.isfile(r"D:\workbuddy\WorkBuddy.exe") else None
    for p in candidates:
        if os.path.isfile(p) and "workbuddy.exe" not in p.lower():
            if p not in info["ide_exes"]:
                info["ide_exes"].append(p)

    # 3) PATH 中的 CodeBuddy CLI
    for name in ("codebuddy", "cbc", "codebuddy.exe", "codebuddy.cmd"):
        p = shutil.which(name)
        if p:
            info["cli"] = p
            break
    return info


def open_official_login_in_browser(product="codebuddy", login_url=None):
    """用系统默认浏览器打开官方扫码登录页（官方页面默认展示微信扫码二维码，扫它同样可让后台拿到 Token）。"""
    import webbrowser
    p = PRODUCTS.get(product, PRODUCTS["codebuddy"])
    if not login_url:
        # 直接用官方网页登录链接（不带过期 state，官方页自己生成最新二维码）
        login_url = f"{p['api_base']}/login?platform={urllib.parse.quote(p['platform'])}"
    webbrowser.open(login_url, new=2)
    return login_url


def wake_codebuddy_scan(on_log=None, open_browser=True, wake_local=True):
    """
    一键唤醒 CodeBuddy 扫码：
    1) 弹窗内二维码由 GUI 层同步创建（本函数返回提示语）
    2) 打开浏览器直达 CodeBuddy 官方扫码登录页（扫码同样能完成登录，双通道互不冲突）
    3) 若本机安装了 CodeBuddy IDE（codebuddy:// 协议或 exe）也一并唤醒
    返回 (提示文本, 详情字典)
    """
    log = on_log or (lambda m: None)
    notes = []
    details = {}

    if open_browser:
        try:
            url = open_official_login_in_browser("codebuddy")
            notes.append("已用默认浏览器打开 CodeBuddy 官方扫码页（扫浏览器里的二维码也可自动导入）")
            details["browser_url"] = url
            log(notes[-1])
        except Exception as e:
            log(f"打开浏览器失败: {e}")

    if wake_local:
        local = find_local_codebuddy_apps()
        details["local"] = local
        woken = False
        # 优先 codebuddy:// 协议
        if local.get("ide_protocol"):
            try:
                subprocess.Popen(["cmd", "/c", "start", "", "codebuddy://"], shell=False)
                notes.append("已通过 codebuddy:// 协议唤醒本机 CodeBuddy IDE")
                woken = True
            except Exception as e:
                log(f"协议唤醒 CodeBuddy 失败: {e}")
        if not woken and local.get("ide_exes"):
            try:
                subprocess.Popen([local["ide_exes"][0]], cwd=os.path.dirname(local["ide_exes"][0]))
                notes.append(f"已启动本机 CodeBuddy IDE：{local['ide_exes'][0]}")
                woken = True
            except Exception as e:
                log(f"启动 CodeBuddy IDE 失败: {e}")
        if not woken:
            notes.append("本机未安装 CodeBuddy IDE 客户端（已为你弹出微信官方二维码 + 浏览器官方扫码页，直接微信扫码即可登录 CodeBuddy 账号）")
            log(notes[-1])
    return "\n".join(notes), details


# ---------------------------------------------------------------------------
# 扫码登录 / 导入账号 GUI 弹窗（纯 Tk，线程安全通过 queue 回主线程刷新）
# ---------------------------------------------------------------------------
_QR_DIALOGS = []


def open_qr_login_dialog(parent, product="codebuddy", on_saved=None, log_to_main=None, auto_wake=False, auto_browser=False):
    """
    打开扫码登录 / 导入账号窗口。
    product: 'codebuddy' 或 'workbuddy'
    on_saved(saved_dict, saved_path_info): 登录保存成功后的回调（在主线程执行）
    auto_wake: 为 True 时窗口弹出后立即开始扫码登录，并同时打开浏览器官方扫码页（用于「一键唤醒 CodeBuddy 扫码」）
    """
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    # 若已有同产品的扫码窗口开着，直接置顶复用（避免重复窗口）
    for w in list(_QR_DIALOGS):
        try:
            if w.winfo_exists() and getattr(w, "_qr_product", "") == product:
                w.deiconify()
                w.lift()
                if auto_wake:
                    w._trigger_wake()
                return w
        except Exception:
            pass

    win = tk.Toplevel(parent)
    win._qr_product = product
    win.title("微信扫码登录 · 导入账号" + ("（CodeBuddy）" if product == "codebuddy" else "（WorkBuddy）"))
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    gh = min(840, max(740, sh - 110))
    gx = max(0, (sw - 880) // 2)
    gy = max(10, (sh - gh) // 2 - 15)
    win.geometry(f"880x{gh}+{gx}+{gy}")
    win.minsize(820, 740)
    win.configure(bg="#f1f5f9")
    _QR_DIALOGS.append(win)

    f_bold = ("Microsoft YaHei UI", 10, "bold")
    f_norm = ("Microsoft YaHei UI", 9)
    uq = queue.Queue()
    abort_event = threading.Event()
    state = {
        "product": product,
        "running": False,
        "closed": False,
        "last_saved": None,
        "qr_photo": None,
    }

    # 顶部横幅
    top = tk.Frame(win, bg="#065f46", padx=14, pady=10)
    top.pack(fill="x")
    title_var = tk.StringVar(value="📱 微信扫码登录 · 导入账号（免接码 / 免短信）")
    tk.Label(top, textvariable=title_var, bg="#065f46", fg="white", font=("Microsoft YaHei UI", 13, "bold")).pack(side="left")
    prod_lbl = tk.Label(top, text="目标平台：" + PRODUCTS[product]["label"], bg="#10b981", fg="white", font=f_bold, padx=10, pady=3)
    prod_lbl.pack(side="right")

    # 产品切换 + 一键唤醒栏
    bar1 = tk.Frame(win, bg="#f1f5f9")
    bar1.pack(fill="x", padx=14, pady=(10, 4))
    btn_cb = tk.Button(bar1, text="CodeBuddy 扫码", font=f_bold, padx=10, pady=5, relief="flat", cursor="hand2")
    btn_cb.pack(side="left", padx=(0, 6))
    btn_wb = tk.Button(bar1, text="WorkBuddy 扫码", font=f_bold, padx=10, pady=5, relief="flat", cursor="hand2")
    btn_wb.pack(side="left", padx=4)
    btn_wake = tk.Button(bar1, text="⚡ 一键唤醒 CodeBuddy 扫码", bg="#ea580c", fg="white", activebackground="#c2410c",
                         font=("Microsoft YaHei UI", 10, "bold"), padx=12, pady=5, relief="flat", cursor="hand2")
    btn_wake.pack(side="left", padx=12)

    bar2 = tk.Frame(win, bg="#f1f5f9", padx=14, pady=2)
    bar2.pack(fill="x")
    btn_start = tk.Button(bar2, text="🚀 开始扫码登录", bg="#059669", fg="white", disabledforeground="white", activebackground="#047857",
                          font=f_bold, padx=12, pady=4, relief="flat", cursor="hand2")
    btn_start.pack(side="left", padx=(0, 6))
    btn_refresh_qr = tk.Button(bar2, text="🔄 刷新二维码", font=f_bold, padx=10, pady=4)
    btn_refresh_qr.pack(side="left", padx=4)
    btn_browser = tk.Button(bar2, text="🌐 网页扫码", font=f_norm, padx=10, pady=4)
    btn_browser.pack(side="left", padx=4)
    btn_cancel = tk.Button(bar2, text="⏹ 停止本次", font=f_norm, padx=10, pady=4, state="disabled")
    btn_cancel.pack(side="left", padx=4)
    btn_phone_in_qr = tk.Button(bar2, text="📲 手机号登录", bg="#2563eb", fg="white", activebackground="#1d4ed8",
                                font=("Microsoft YaHei UI", 9, "bold"), padx=10, pady=4, relief="flat", cursor="hand2")
    btn_phone_in_qr.pack(side="left", padx=(8, 0))

    # 二维码 + 状态展示区
    body = tk.Frame(win, bg="#f1f5f9", padx=14)
    body.pack(fill="x", pady=(4, 0))
    qr_card = tk.Frame(body, bg="white", highlightbackground="#cbd5e1", highlightthickness=1, padx=14, pady=12)
    qr_card.pack(side="left", padx=(0, 12))
    qr_lbl = tk.Label(qr_card, text="点击「开始扫码登录」\n或「一键唤醒 CodeBuddy 扫码」\n生成微信官方二维码",
                      bg="white", fg="#64748b", font=("Microsoft YaHei UI", 11), width=32, height=14, justify="center")
    qr_lbl.pack()

    side_info = tk.Frame(body, bg="#f1f5f9")
    side_info.pack(side="left", fill="both", expand=True)
    status_var = tk.StringVar(value="就绪：选择 CodeBuddy 或 WorkBuddy，点击开始扫码")
    tk.Label(side_info, textvariable=status_var, bg="#f1f5f9", fg="#0f172a", font=("Microsoft YaHei UI", 11, "bold"),
             anchor="w", justify="left", wraplength=430).pack(fill="x", pady=(4, 8))

    var_wbswitch = tk.BooleanVar(value=True)
    var_vault = tk.BooleanVar(value=True)
    var_cli_tok = tk.BooleanVar(value=False)
    ttk.Checkbutton(side_info, text="登录成功自动合并进 wb-switch 账号库", variable=var_wbswitch).pack(anchor="w", pady=2)
    ttk.Checkbutton(side_info, text="自动同步进 DSH 插件 Vault（可自动续期）", variable=var_vault).pack(anchor="w", pady=2)
    ttk.Checkbutton(side_info, text="同时更新 CodeBuddy CLI Token", variable=var_cli_tok).pack(anchor="w", pady=2)
    ttk.Label(side_info, text="说明：登录或导入成功的账号会自动写入积分统计后台、生成 wb-switch 可导入 JSON，无需手动二次导入。",
              foreground="#475569", background="#f1f5f9", font=("Microsoft YaHei UI", 9), wraplength=300, justify="left").pack(anchor="w", pady=(6, 2))

    btn_to_pool = tk.Button(side_info, text="📊 去积分统计后台查看刚登录的账号 →", bg="#1d4ed8", fg="white",
                            font=f_bold, padx=12, pady=5, relief="flat", cursor="hand2")
    btn_to_pool.pack(anchor="w", pady=(8, 0))

    # 日志区
    log_frame = tk.LabelFrame(win, text=" 扫码与导入日志 ", padx=8, pady=6, bg="#f1f5f9")
    log_frame.pack(fill="both", expand=True, padx=14, pady=(6, 4))
    log_txt = tk.Text(log_frame, height=5, font=("Consolas", 9), bg="#0f172a", fg="#e2e8f0", state="disabled", wrap="word")
    lsb = ttk.Scrollbar(log_frame, orient="vertical", command=log_txt.yview)
    log_txt.configure(yscrollcommand=lsb.set)
    log_txt.pack(side="left", fill="both", expand=True)
    lsb.pack(side="right", fill="y")

    def gui_log(msg):
        try:
            log_txt.configure(state="normal")
            log_txt.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            log_txt.see("end")
            log_txt.configure(state="disabled")
        except Exception:
            pass
        if log_to_main:
            try:
                log_to_main(f"[扫码] {msg}")
            except Exception:
                pass

    # 底部 JSON 导入区
    imp_frame = tk.LabelFrame(win, text=" 📥 直接导入账号 JSON 到积分统计后台（支持 wb-switch 导出 / 单号 JSON / 原生 auth JSON） ", padx=10, pady=6, bg="#f1f5f9")
    imp_frame.pack(fill="x", padx=14, pady=(2, 10))
    imp_bar = tk.Frame(imp_frame, bg="#f1f5f9")
    imp_bar.pack(fill="x")
    btn_pick_json = tk.Button(imp_bar, text="📂 选择 JSON 文件导入（可多选）", bg="#7c3aed", fg="white", activebackground="#6d28d9",
                              font=f_bold, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_pick_json.pack(side="left")
    btn_paste_json = tk.Button(imp_bar, text="📋 导入下方粘贴的 JSON 文本", font=f_bold, padx=10, pady=4)
    btn_paste_json.pack(side="left", padx=8)
    json_paste_txt = tk.Text(imp_frame, height=2, font=("Consolas", 9), wrap="none")
    json_paste_txt.pack(fill="x", pady=(6, 0))

    # ------------------- 动作与线程协调 -------------------
    def set_running(r):
        state["running"] = r
        st_btn = "disabled" if r else "normal"
        for b in (btn_start, btn_refresh_qr, btn_cb, btn_wb):
            b.configure(state=st_btn)
        btn_cancel.configure(state="normal" if r else "disabled")

    def _render_qr(info):
        try:
            b64 = base64.b64encode(info["png_bytes"]).decode("ascii")
            photo = tk.PhotoImage(data=b64)
            # 若图太大，缩到合适尺寸（320px 左右通常无需缩放）
            state["qr_photo"] = photo  # 防止被 GC 回收
            qr_lbl.configure(image=photo, text="", width=304, height=304)
            qr_lbl.image = photo
        except Exception as e:
            gui_log(f"显示二维码失败（可点「浏览器同时打开官方扫码页」扫码）：{e}")
            qr_lbl.configure(text="二维码图片渲染失败\n请点击右侧「浏览器同时打开官方扫码页」", image="")

    def _show_browser_opened_note(url):
        status_var.set("浏览器已打开官方扫码页，请用微信扫码（弹窗二维码也可扫）")

    def _run_login_thread(prod, wake_browser=False):
        if state["running"]:
            return
        abort_event.clear()
        set_running(True)
        status_var.set(f"正在生成 {PRODUCTS[prod]['label']} 微信官方二维码…")
        qr_state_box = {"sess": None}

        def _on_event(kind, payload):
            uq.put(("ev", kind, payload))

        def _worker():
            try:
                sess = QRLoginSession(product=prod, log=lambda m: uq.put(("ev", "log", m)))
                qr_state_box["sess"] = sess
                # 存到 state 供手动刷新使用
                state["session"] = sess
                if wake_browser:
                    try:
                        open_official_login_in_browser(prod)
                        uq.put(("ev", "log", "已同步在浏览器打开官方扫码登录页（微信扫浏览器二维码同样有效）"))
                    except Exception as e:
                        uq.put(("ev", "log", f"打开浏览器异常: {e}"))
                res = run_qr_login_flow(product=prod, session=sess, on_event=_on_event, abort_event=abort_event, timeout_s=180)
                if res is not None and not abort_event.is_set():
                    uq.put(("ev", "saving", res))
            except InterruptedError:
                uq.put(("ev", "log", "本次扫码已停止"))
                uq.put(("ev", "stopped", None))
            except Exception as e:
                uq.put(("ev", "error", str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def switch_product(p):
        btn_start.configure(bg="#059669", fg="white", disabledforeground="white")
        state["product"] = p
        win._qr_product = p
        win.title("微信扫码登录 · 导入账号（" + PRODUCTS[p]["label"] + "）")
        prod_lbl.configure(text="目标平台：" + PRODUCTS[p]["label"])
        if p == "codebuddy":
            btn_cb.configure(bg="#2563eb", fg="white", disabledforeground="white")
            btn_wb.configure(bg="#e2e8f0", fg="#0f172a")
        else:
            btn_cb.configure(bg="#e2e8f0", fg="#0f172a", disabledforeground="#64748b")
            btn_wb.configure(bg="#2563eb", fg="white", disabledforeground="white")

    def _trigger_wake():
        # 一键唤醒 CodeBuddy 扫码：切到 codebuddy、弹码、开浏览器、唤醒本地 IDE（如有）
        if state["running"]:
            messagebox.showinfo("正在扫码中", "当前已有扫码任务在进行，二维码就在窗口中，请直接用微信扫码即可。", parent=win)
            return
        switch_product("codebuddy")
        wake_txt, _details = wake_codebuddy_scan(on_log=gui_log, open_browser=False, wake_local=True)
        status_var.set("正在唤醒 CodeBuddy 扫码…")
        _run_login_thread("codebuddy", wake_browser=True)
        gui_log(wake_txt.replace("\n", " | "))

    win._trigger_wake = _trigger_wake

    def on_manual_refresh():
        if state["running"]:
            # 请求当前会话重新生成二维码由轮询循环自动处理（这里直接重启新会话更干净）
            abort_event.set()
            status_var.set("正在重新生成新二维码…")
            prod = state["product"]
            win.after(300, lambda: _run_login_thread(prod, wake_browser=False))
        else:
            _run_login_thread(state["product"], wake_browser=False)

    def on_stop():
        abort_event.set()
        set_running(False)
        status_var.set("已手动停止扫码")

    def on_close():
        state["closed"] = True
        abort_event.set()
        try:
            win.destroy()
        except Exception:
            pass
        if win in _QR_DIALOGS:
            _QR_DIALOGS.remove(win)

    def _save_and_notify(res):
        try:
            saved = save_login_result(
                res, write_wbswitch=bool(var_wbswitch.get()), sync_vault=bool(var_vault.get()),
                update_cli_token=bool(var_cli_tok.get()), log=gui_log,
            )
            state["last_saved"] = saved
            status_var.set(f"🎉 登录成功：{saved['nickname']}（{saved['phone'] or saved['uid'][:10]}）\n已自动导入积分统计后台！")
            gui_log(f"✅ 扫码登录成功并已入库：{saved['nickname']}，单号文件 {saved['single_path']}")
            btn_to_pool.configure(bg="#16a34a", text="✅ 已入后台，点此去积分统计查看 →")
            if on_saved:
                try:
                    on_saved(saved, saved["single_path"])
                except Exception as e:
                    gui_log(f"主界面回调提示: {e}")
            messagebox.showinfo("扫码登录成功",
                                f"账号：{saved['nickname']}\n手机号：{saved['phone'] or '（未返回）'}\nUID：{saved['uid']}\n\n"
                                f"已自动完成：\n· 导入积分统计后台\n· 生成 wb-switch 导入 JSON\n"
                                + ("· 合并进 wb-switch 账号库\n" if var_wbswitch.get() else "")
                                + ("· 同步进 DSH 插件 Vault\n" if var_vault.get() else "")
                                + "\n窗口保持打开，可继续扫下一个号，或点「去积分统计后台查看」。",
                                parent=win)
        except Exception as e:
            import traceback
            gui_log(f"保存登录结果失败: {e}\n{traceback.format_exc(limit=3)}")
            messagebox.showerror("保存结果失败", f"Token 已获取但保存文件异常：\n{e}", parent=win)
        finally:
            set_running(False)

    def _do_import(paths=None, texts=None):
        try:
            r = import_json_to_pool(file_paths=paths, json_texts=texts, also_sync_wbswitch=bool(var_wbswitch.get()),
                                    also_sync_vault=bool(var_vault.get()), log=gui_log)
            uids = r.get("uids") or []
            gui_log(f"✅ 已导入 {len(uids)} 个账号到积分统计后台")
            messagebox.showinfo("导入成功", f"成功导入 {len(uids)} 个账号到积分统计后台（同时已合并进 wb-switch 库）！\n\n点击「去积分统计后台查看」即可看到并刷新积分/签到。",
                                parent=win)
        except Exception as e:
            messagebox.showerror("导入失败", str(e), parent=win)

    def on_pick_json():
        fps = filedialog.askopenfilenames(parent=win, title="选择要导入的账号 JSON（可多选）",
                                         filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")])
        if fps:
            _do_import(paths=list(fps))

    def on_paste_json():
        txt = json_paste_txt.get("1.0", "end").strip()
        if not txt:
            messagebox.showinfo("未输入 JSON", "请先把账号 JSON 文本粘贴到下方输入框。", parent=win)
            return
        try:
            _do_import(texts=[txt])
            json_paste_txt.delete("1.0", "end")
        except Exception as e:
            messagebox.showerror("导入失败", str(e), parent=win)

    def on_go_pool():
        # 通知外层跳转积分统计页（通过临时属性暴露给外部调用方）
        try:
            if hasattr(win, "_on_go_pool_cb") and callable(win._on_go_pool_cb):
                win._on_go_pool_cb()
            win.deiconify()
        except Exception as e:
            gui_log(f"跳转积分统计页异常: {e}")

    btn_cb.configure(command=lambda: switch_product("codebuddy"))
    btn_wb.configure(command=lambda: switch_product("workbuddy"))
    btn_start.configure(command=lambda: _run_login_thread(state["product"], wake_browser=False))
    btn_refresh_qr.configure(command=on_manual_refresh)
    btn_browser.configure(command=lambda: (open_official_login_in_browser(state["product"]),
                                           _show_browser_opened_note(None),
                                           gui_log("已打开浏览器官方扫码登录页")))
    btn_wake.configure(command=_trigger_wake)
    btn_cancel.configure(command=on_stop)
    btn_to_pool.configure(command=on_go_pool)
    btn_pick_json.configure(command=on_pick_json)
    btn_paste_json.configure(command=on_paste_json)
    win.protocol("WM_DELETE_WINDOW", on_close)

    switch_product(product)

    def poll_ui():
        if state["closed"]:
            return
        try:
            while True:
                item = uq.get_nowait()
                tag, kind, payload = item[0], item[1], item[2]
                if kind == "log":
                    gui_log(payload)
                elif kind == "stage":
                    status_var.set(str(payload))
                    gui_log(str(payload))
                elif kind == "qr":
                    _render_qr(payload)
                elif kind == "status":
                    st_code, st_text = payload
                    status_var.set(st_text)
                    color_map = {"pending": "#1d4ed8", "scanned": "#b45309", "confirmed": "#047857"}
                    # 状态颜色提示通过横幅色变化直观展示
                    if st_code in color_map:
                        prod_lbl.configure(bg=color_map[st_code])
                        win.after(400, lambda: prod_lbl.configure(bg="#10b981"))
                elif kind == "saving":
                    _save_and_notify(payload)
                elif kind == "stopped":
                    set_running(False)
                elif kind == "error":
                    set_running(False)
                    status_var.set(f"❌ 扫码登录异常：{payload[:120]}")
                    gui_log(f"❌ 异常：{payload}")
                    messagebox.showerror("扫码登录异常", payload, parent=win)
        except queue.Empty:
            pass
        win.after(120, poll_ui)

    win.after(120, poll_ui)
    win.lift()
    win.focus_force()

    if auto_wake or auto_browser:
        win.after(250, _trigger_wake if auto_wake else (lambda: _run_login_thread(product, wake_browser=True)))
    else:
        # 默认打开即自动生成二维码，减少一步点击
        win.after(200, lambda: _run_login_thread(product, wake_browser=False))

    def open_phone_from_qr():
        try:
            import wb_phone_login as plmod
            cur_prod = state.get("product") if state.get("product") in ("workbuddy", "codebuddy") else product

            def _after_phone_saved(saved, sp):
                try:
                    gui_log(f"手机号登录成功并已入库：{saved.get('nickname')}（{saved.get('phone')}）")
                    status_var.set(f"✅ 手机号登录成功：{saved.get('nickname')}（{saved.get('phone')}）已加入积分后台")
                except Exception:
                    pass
                if on_saved:
                    try:
                        on_saved(saved, sp)
                    except Exception:
                        pass

            plw = plmod.open_phone_login_dialog(win, product=cur_prod, on_saved=_after_phone_saved,
                                                log_to_main=log_to_main)
            plw.lift()
        except Exception as e:
            messagebox.showerror("打开手机号登录失败", str(e), parent=win)

    btn_phone_in_qr.configure(command=open_phone_from_qr)

    try:
        import wb_tooltip
        wb_tooltip.install_tooltips(win)
    except Exception:
        pass
    return win


if __name__ == "__main__":
    import sys
    logging_msgs = []
    if len(sys.argv) > 1 and sys.argv[1] == "--test-session":
        # 只测试会话与二维码生成（不等待真实用户扫码）
        s = QRLoginSession(product=sys.argv[2] if len(sys.argv) > 2 else "codebuddy", log=print)
        info = s.create_qr()
        print(json.dumps({k: v for k, v in info.items() if k != "png_bytes"}, ensure_ascii=False, indent=2))
        print("PNG bytes:", len(info["png_bytes"]))

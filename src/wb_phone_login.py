# -*- coding: utf-8 -*-
"""手机号验证码登录模块：
- 支持 WorkBuddy（www.workbuddy.cn）与 CodeBuddy（www.codebuddy.cn）官方手机号验证码登录
- 自动处理滑块拼图（wb_slider_captcha）与发码冷却倒计时
- 登录成功后自动生成单号/批量 JSON、合并进 wb-switch、同步进 DSH 插件 Vault，并写入积分统计后台
"""
import datetime
import http.cookiejar
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

PHONE_PRODUCTS = {
    "workbuddy": {"api_base": "https://www.workbuddy.cn", "host": "www.workbuddy.cn", "platform": "workbuddy", "label": "WorkBuddy"},
    "codebuddy": {"api_base": "https://www.codebuddy.cn", "host": "www.codebuddy.cn", "platform": "codebuddy", "label": "CodeBuddy"},
}


def _decode_jwt(token):
    import base64
    try:
        parts = str(token or "").split(".")
        if len(parts) < 2:
            return {}
        s = parts[1]
        s += "=" * (-len(s) % 4)
        return json.loads(base64.urlsafe_b64decode(s.encode("ascii")).decode("utf-8", "replace"))
    except Exception:
        return {}


def _get_slider_solver():
    """加载自动滑块模块（兼容源码运行与 PyInstaller 单文件打包）。"""
    try:
        from wb_slider_captcha import solve_tencent_captcha
        return solve_tencent_captcha
    except ImportError:
        pass
    import importlib.util
    bases = []
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        bases.append(meipass)
    try:
        bases.append(os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        pass
    if sys.argv and sys.argv[0]:
        bases.append(os.path.dirname(os.path.abspath(sys.argv[0])))
    for b in bases:
        fp = os.path.join(b, "wb_slider_captcha.py")
        if os.path.isfile(fp):
            spec = importlib.util.spec_from_file_location("wb_slider_captcha", fp)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["wb_slider_captcha"] = mod
            spec.loader.exec_module(mod)
            return mod.solve_tencent_captcha
    raise RuntimeError("未找到自动滑块模块 wb_slider_captcha")


def normalize_phone_input(raw):
    """把用户输入的号码规范成平台接受的格式（大陆 11 位数字，香港 +852xxxxxxxx）。"""
    if raw is None:
        return ""
    s = str(raw).strip().replace(" ", "").replace("-", "")
    digits = re.sub(r"\D", "", s)
    if s.startswith("+"):
        if digits.startswith("86") and len(digits) == 13 and digits[2] == "1":
            return digits[2:]  # +86 1xxxxxxxxxx -> 11位大陆号
        return "+" + digits
    if len(digits) == 13 and digits.startswith("86") and digits[2] == "1":
        return digits[2:]
    if len(digits) == 8 and digits[0] in "569":
        return "+852" + digits
    if len(digits) == 11 and digits.startswith("852"):
        return "+" + digits
    if len(digits) == 12 and digits.startswith("852"):
        return "+" + digits
    return digits


def validate_phone_input(raw):
    """返回 (ok, norm_phone, error_msg)。"""
    s = str(raw or "").strip()
    if not s:
        return False, "", "请先输入手机号（大陆填 11 位号码，香港填 +852 开头或 8 位港号）。"
    if re.search(r"[^\d+\-\s]", s) or s.count("+") > 1 or ("+" in s and not s.lstrip().startswith("+")):
        return False, "", "手机号格式不正确：只能输入数字（国际号可在开头加一个 + 号）。"
    norm = normalize_phone_input(s)
    d = norm.lstrip("+")
    if re.fullmatch(r"1[3-9]\d{9}", d):
        return True, d, ""
    if re.fullmatch(r"\+852[569]\d{7}", norm):
        return True, norm, ""
    if norm.startswith("+") and 8 <= len(d) <= 15 and d.isdigit():
        return True, norm, ""  # 其他海外号码（带 + 号）也允许提交给官方接口判断
    return False, norm, (f"手机号位数不正确（当前 {norm or s}）：\n"
                         "· 中国大陆号码应为 11 位且以 1 开头（如 13800138000）；\n"
                         "· 中国香港号码应为 8 位（5/6/9 开头）或 +852 开头（如 +85265134215）。\n"
                         "请核对后重新输入。")


def extract_code_from_input(raw):
    """从用户输入中提取验证码（支持纯数字或直接粘贴短信正文）。"""
    s = str(raw or "").strip()
    if not s:
        return ""
    digits_only = re.sub(r"\D", "", s)
    if s == digits_only:
        return s if 4 <= len(s) <= 8 else s
    m6 = re.search(r"(?<!\d)(\d{6})(?!\d)", s)
    if m6:
        return m6.group(1)
    m = re.search(r"(?<!\d)(\d{4,8})(?!\d)", s)
    return m.group(1) if m else digits_only


class PhoneSmsClient:
    """WorkBuddy / CodeBuddy 官方短信验证码登录客户端（支持 workbuddy / codebuddy 双域名）。"""

    def __init__(self, product="workbuddy", log=None, abort_event=None):
        if product not in PHONE_PRODUCTS:
            product = "workbuddy"
        self.product = product
        self.api_base = PHONE_PRODUCTS[product]["api_base"]
        self.host = PHONE_PRODUCTS[product]["host"]
        self.platform = PHONE_PRODUCTS[product]["platform"]
        self.auth_base = f"{self.api_base}/auth-v2/realms/copilot/signin"
        self.log = log or (lambda m: None)
        self.abort_event = abort_event or threading.Event()
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.session_state = ""

    def api(self, method, path, params=None, body=None, timeout=20):
        url = path if path.startswith("http") else self.auth_base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        data = None
        h = {
            "User-Agent": UA,
            "Accept": "application/json, text/plain, */*",
            "Origin": self.api_base,
            "Referer": f"{self.api_base}/login/?platform={self.platform}&state=2&product={self.platform}",
        }
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            h["Content-Type"] = "application/json; charset=utf-8"
        last_err = None
        for attempt in range(2):
            req = urllib.request.Request(url, data=data, headers=h, method=method)
            try:
                with self.opener.open(req, timeout=timeout) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode("utf-8", "replace")
            except Exception as e:
                last_err = e
                if self.abort_event.is_set():
                    raise InterruptedError("用户取消了操作")
                time.sleep(1.0 * (attempt + 1))
        raise RuntimeError(f"网络请求失败（请检查网络连接）：{last_err}")

    def start_session(self):
        for plat in [self.platform, "web"]:
            if self.abort_event.is_set():
                return False
            st, txt = self.api("GET", "/phone/login", params={"platform": plat})
            try:
                j = json.loads(txt)
            except Exception:
                j = {}
            ss = j.get("session_state")
            if st == 200 and ss:
                self.session_state = ss
                self.log(f"登录会话已建立（{PHONE_PRODUCTS[self.product]['label']} · platform={plat}）")
                return True
            self.log(f"建立登录会话返回 HTTP {st}: {txt[:100]}")
        return False

    def _sleep_interruptible(self, seconds, on_tick=None):
        end_t = time.time() + float(seconds)
        while time.time() < end_t:
            if self.abort_event.is_set():
                return False
            remain = max(0, end_t - time.time())
            if on_tick:
                try:
                    on_tick(int(remain + 0.99))
                except Exception:
                    pass
            time.sleep(min(0.25, max(0.05, remain)))
        return not self.abort_event.is_set()

    def send_sms(self, phone_norm, auto_captcha=True, max_cooldown_retries=2, max_captcha_retries=3, on_progress=None):
        """返回 (ok, err_msg)。支持自动滑块与冷却自动重试。"""
        cap_ticket, cap_randstr = "", ""
        captcha_used = 0
        cooldown_used = 0
        while True:
            if self.abort_event.is_set():
                return False, "已取消发码操作"
            if not self.session_state and not self.start_session():
                return False, "无法建立官方登录会话，请检查网络后重试"
            body = {"session_state": self.session_state, "phone": phone_norm}
            if cap_ticket and cap_randstr:
                body["captcha_ticket"] = cap_ticket
                body["captcha_randstr"] = cap_randstr
            st, txt = self.api("POST", "/phone/sms", body=body)
            try:
                j = json.loads(txt)
            except Exception:
                j = {}
            status = j.get("status")
            err_code = str(j.get("error") or j.get("errno") or "")
            low_txt = txt.lower()

            is_captcha = (
                status == "captcha_required"
                or err_code == "captcha_required"
                or "captcha verify failed" in low_txt
                or ("captcha" in err_code.lower() and "appid" in low_txt)
            )
            if is_captcha:
                if not auto_captcha:
                    return False, "本次发码触发了官方滑块验证（你未勾选「自动处理滑块验证」），请勾选后重试。"
                if captcha_used >= max_captcha_retries:
                    return False, f"滑块验证已尝试 {captcha_used} 次仍未通过，请稍后重新点击「获取验证码」。"
                captcha_used += 1
                appid = str(j.get("captcha_appid") or "199405892")
                self.log(f"触发官方滑块验证（第 {captcha_used}/{max_captcha_retries} 次），正在自动完成拼图…")
                try:
                    solver = _get_slider_solver()
                    cap = solver(appid, log=self.log, abort_event=self.abort_event)
                except Exception as e:
                    self.log(f"自动滑块模块异常: {e}")
                    cap = None
                if self.abort_event.is_set():
                    return False, "已取消滑块验证"
                if cap and cap.get("ticket") and cap.get("randstr"):
                    cap_ticket, cap_randstr = str(cap["ticket"]), str(cap["randstr"])
                    continue
                return False, "自动滑块验证未通过，请稍后重新点击「获取验证码」重试。"

            cap_ticket, cap_randstr = "", ""
            self.log(f"发码响应 -> HTTP {st} status={status} {txt[:140]}")

            if st == 200 and status == "ok":
                return True, ""

            if "sms_rate_limited" in low_txt or "daily sms limit" in low_txt or "daily" in low_txt and "limit" in low_txt:
                return False, f"手机号 {phone_norm} 今日短信验证码已达官方上限，请明天再试，或改用「微信扫码登录」。"

            if status == "cooldown" or "thirtysecondlimit" in low_txt or "thirty_second" in low_txt or "too many" in low_txt:
                if cooldown_used < max_cooldown_retries:
                    cooldown_used += 1
                    wait_s = int(j.get("retry_after") or 62)
                    wait_s = max(5, min(wait_s + 2, 65))
                    self.log(f"触发发码频率限制，{wait_s} 秒后自动重发（也可点击「取消」停止）…")
                    if not self._sleep_interruptible(wait_s, on_tick=on_progress):
                        return False, "已取消等待重发"
                    continue
                wait_s = int(j.get("retry_after") or 60)
                return False, f"发码过于频繁（触发官方冷却限制），请约 {wait_s} 秒后重新点击「获取验证码」。"

            if st in (400, 404, 422) and ("phone" in low_txt or "invalid" in low_txt or "not_found" in low_txt):
                desc = j.get("error_description") or j.get("message") or txt[:120]
                return False, f"手机号不被平台接受或格式有误：{desc}\n请核对手机号是否正确（或切换上方 WorkBuddy / CodeBuddy 平台试试）。"

            desc = j.get("error_description") or j.get("message") or j.get("msg") or txt[:140]
            return False, f"发送验证码失败（HTTP {st}）：{desc}"

    def verify_code(self, phone_norm, code):
        """返回 (ok, info_dict, err_msg)。info_dict 含 ticket/user_id/nickname 等。"""
        if not self.session_state:
            return False, {}, "当前登录会话已失效，请重新点击「获取验证码」发送新验证码。"
        st, txt = self.api("POST", "/phone/verify", body={
            "session_state": self.session_state,
            "phone": phone_norm,
            "sms_code": code,
            "skip_enterprise": True,
        })
        try:
            j = json.loads(txt)
        except Exception:
            j = {}
        ok = st == 200 and bool(j.get("ticket")) and j.get("status") in ("ready_to_login", "ok")
        self.log(f"校验验证码 -> HTTP {st} status={j.get('status')} msg={txt[:120]}")
        if ok:
            return True, j, ""
        desc = str(j.get("error_description") or j.get("message") or j.get("msg") or j.get("error") or txt or "").strip()
        low = (desc + " " + txt).lower()
        if "expired" in low or "过期" in desc:
            return False, {}, "验证码已过期，请点击「获取验证码」重新发送一条新短信。"
        if st in (400, 401, 403, 422) or "code" in low or "ticket" in low or "invalid" in low:
            return False, {}, f"验证码错误或已被使用，请核对短信里的最新验证码后重试（如多次失败请重新获取验证码）。\n详情：{desc[:120]}"
        return False, {}, f"校验验证码失败（HTTP {st}）：{desc[:140]}"

    def finalize_token(self, ticket):
        st, txt = self.api("GET", "/finalize", params={
            "ticket": ticket,
            "response_type": "token",
            "session_state": self.session_state,
        })
        try:
            j = json.loads(txt)
        except Exception:
            j = {}
        if st == 200 and j.get("access_token"):
            return True, j, ""
        return False, {}, f"换取登录 Token 失败（HTTP {st}）：{txt[:160]}"


# ---------------------------------------------------------------------------
# 可独立测试的非 GUI 流程函数
# ---------------------------------------------------------------------------
def request_phone_code(phone_raw, product="workbuddy", client=None, auto_captcha=True,
                       on_event=None, abort_event=None):
    """
    第一步：校验手机号 + 建会话 + 发验证码。
    on_event(kind, payload):
      - ("log", str)
      - ("status", str)
      - ("sms_sent", {"phone": str, "product": str})
      - ("error", str)
    返回 dict：{"ok": bool, "client": PhoneSmsClient, "phone": norm, "error": str}
    """
    emit = on_event or (lambda k, p: None)
    ok_p, norm, err = validate_phone_input(phone_raw)
    if not ok_p:
        emit("error", err)
        return {"ok": False, "client": client, "phone": norm, "error": err}
    prod = product if product in PHONE_PRODUCTS else "workbuddy"
    cli = client or PhoneSmsClient(product=prod, abort_event=abort_event, log=lambda m: emit("log", m))
    if abort_event is not None:
        cli.abort_event = abort_event
    try:
        emit("status", f"正在向 {norm} 发送验证码（如遇滑块将自动处理）…")
        if not cli.session_state and not cli.start_session():
            msg = "建立登录会话失败，请检查网络连接后重试。"
            emit("error", msg)
            return {"ok": False, "client": cli, "phone": norm, "error": msg}
        ok_s, msg_s = cli.send_sms(norm, auto_captcha=auto_captcha)
        if ok_s:
            msg = f"验证码已发送至 {norm}，请留意手机短信，收到后在下方填入验证码并点击「登录并导入后台」。"
            emit("log", msg)
            emit("sms_sent", {"phone": norm, "product": prod})
            emit("status", f"✅ 验证码已发送到 {norm}，请输入收到的短信验证码")
            return {"ok": True, "client": cli, "phone": norm, "message": msg}
        msg = msg_s or "发送验证码失败"
        emit("error", msg)
        return {"ok": False, "client": cli, "phone": norm, "error": msg}
    except InterruptedError as e:
        emit("error", str(e) or "操作已取消")
        return {"ok": False, "client": cli, "phone": norm, "error": str(e) or "操作已取消"}
    except Exception as e:
        msg = f"发送验证码异常：{e}"
        emit("error", msg)
        return {"ok": False, "client": cli, "phone": norm, "error": msg}


def finish_phone_login(phone_raw, code_raw, product="workbuddy", client=None,
                       write_wbswitch=True, sync_vault=True, update_cli_token=False,
                       on_event=None, abort_event=None):
    """
    第二步：校验验证码 + 换取 Token + 自动保存并导入各账号库（积分后台、wb-switch、Vault、JSON）。
    返回 {"ok": bool, "saved": dict|None, "error": str, "phone": str}
    """
    emit = on_event or (lambda k, p: None)
    ok_p, norm, err = validate_phone_input(phone_raw)
    if not ok_p:
        emit("error", err)
        return {"ok": False, "saved": None, "error": err, "phone": norm}
    code = extract_code_from_input(code_raw)
    if not code:
        msg = "请输入短信验证码（4–8 位数字）后再点击「登录并导入后台」。"
        emit("error", msg)
        return {"ok": False, "saved": None, "error": msg, "phone": norm}
    if not code.isdigit() or not (4 <= len(code) <= 8):
        msg = f"验证码格式不正确（当前为「{code[:20]}」）：请输入短信里的 4–8 位数字验证码。"
        emit("error", msg)
        return {"ok": False, "saved": None, "error": msg, "phone": norm}
    if len(code_raw.strip()) > len(code):
        emit("log", f"已从粘贴文本中自动提取验证码：{code}")

    prod = product if product in PHONE_PRODUCTS else "workbuddy"
    cli = client
    try:
        if cli is None:
            # 没有已发码会话时直接报错提示，避免乱会话导致验证码不匹配
            msg = "尚未在当前窗口发送验证码：请先输入手机号点击「获取验证码」，收到短信后再登录。"
            emit("error", msg)
            return {"ok": False, "saved": None, "error": msg, "phone": norm}
        if abort_event is not None:
            cli.abort_event = abort_event
        emit("status", "正在校验验证码并换取登录凭证…")
        ok_v, vj, err_v = cli.verify_code(norm, code)
        if not ok_v:
            emit("error", err_v)
            return {"ok": False, "saved": None, "error": err_v, "phone": norm}

        ticket = vj.get("ticket")
        emit("status", "验证码校验通过，正在换取 Token…")
        ok_t, tokens, err_t = cli.finalize_token(ticket)
        if not ok_t:
            emit("error", err_t)
            return {"ok": False, "saved": None, "error": err_t, "phone": norm}

        atp = _decode_jwt(tokens["access_token"])
        nick = vj.get("nickname") or atp.get("preferred_username") or norm
        uid = str(vj.get("user_id") or atp.get("sub") or "")
        emit("log", f"手机号登录成功！昵称={nick} uid={uid[:12]}... 正在自动写入积分后台与各账号库…")

        import wb_qr_login as qrmod
        login_res = {
            "tokens": tokens,
            "uid": uid,
            "nickname": nick,
            "phone": norm,
            "domain": cli.host,
            "product": prod,
            "uin": str(vj.get("uin") or (vj.get("account") or {}).get("uin") or ""),
        }
        acct = vj.get("account") if isinstance(vj.get("account"), dict) else None
        if acct:
            login_res["account"] = acct

        saved = qrmod.save_login_result(
            login_res, write_wbswitch=bool(write_wbswitch), sync_vault=bool(sync_vault),
            update_cli_token=bool(update_cli_token), log=lambda m: emit("log", m), source_label="手机号登录",
        )
        emit("saved", saved)
        emit("status", f"✅ 登录成功并已入库：{saved.get('nickname')}（{saved.get('phone')}）")
        return {"ok": True, "saved": saved, "error": "", "phone": norm}
    except InterruptedError as e:
        msg = str(e) or "操作已取消"
        emit("error", msg)
        return {"ok": False, "saved": None, "error": msg, "phone": norm}
    except Exception as e:
        import traceback
        msg = f"登录入库异常：{e}\n{traceback.format_exc(limit=3)}"
        emit("log", msg)
        emit("error", f"登录入库异常：{e}")
        return {"ok": False, "saved": None, "error": str(e), "phone": norm}


# ---------------------------------------------------------------------------
# GUI 窗口：手机号验证码登录
# ---------------------------------------------------------------------------
_PHONE_DIALOGS = []


def open_phone_login_dialog(parent, product="workbuddy", phone="", on_saved=None,
                            log_to_main=None, auto_send=False):
    """打开手机号验证码登录弹窗（纯 Tk，线程安全 queue 回主线程更新 UI）。"""
    import tkinter as tk
    from tkinter import ttk, messagebox

    for w in list(_PHONE_DIALOGS):
        try:
            if w.winfo_exists():
                w.deiconify()
                w.lift()
                if phone:
                    w._entry_phone.delete(0, "end")
                    w._entry_phone.insert(0, str(phone))
                if auto_send:
                    w.after(150, w._send_phone_handler)
                return w
        except Exception:
            pass

    prod0 = product if product in PHONE_PRODUCTS else "workbuddy"
    pwin = tk.Toplevel(parent)
    pwin.title("手机号验证码登录 · 自动导入积分后台")
    sw = pwin.winfo_screenwidth()
    sh = pwin.winfo_screenheight()
    gw, gh = 780, 700
    gx = max(0, (sw - gw) // 2)
    gy = max(0, (sh - gh) // 2 - 20)
    pwin.geometry(f"{gw}x{gh}+{gx}+{gy}")
    pwin.minsize(740, 660)
    pwin.configure(bg="#f1f5f9")
    _PHONE_DIALOGS.append(pwin)

    f_bold = ("Microsoft YaHei UI", 10, "bold")
    f_norm = ("Microsoft YaHei UI", 9)

    uq = queue.Queue()
    abort_event = threading.Event()
    state = {
        "product": prod0,
        "client": None,
        "sending": False,
        "logging_in": False,
        "closed": False,
        "cooldown_left": 0,
        "last_saved": None,
    }

    # 顶部横幅
    top = tk.Frame(pwin, bg="#1d4ed8", padx=14, pady=10)
    top.pack(fill="x")
    tk.Label(top, text="📲 手机号验证码登录 · 自动入库并刷新积分",
             bg="#1d4ed8", fg="white", font=("Microsoft YaHei UI", 13, "bold")).pack(side="left")

    # 平台选择栏
    bar_prod = tk.Frame(pwin, bg="#f1f5f9")
    bar_prod.pack(fill="x", padx=16, pady=(10, 4))
    tk.Label(bar_prod, text="登录平台：", bg="#f1f5f9", fg="#1e293b", font=f_bold).pack(side="left")
    btn_p_wb = tk.Button(bar_prod, text="WorkBuddy（workbuddy.cn）", font=f_norm, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_p_wb.pack(side="left", padx=(0, 6))
    btn_p_cb = tk.Button(bar_prod, text="CodeBuddy（codebuddy.cn）", font=f_norm, padx=10, pady=4, relief="flat", cursor="hand2")
    btn_p_cb.pack(side="left", padx=4)

    # 输入卡片
    card = tk.Frame(pwin, bg="white", highlightbackground="#cbd5e1", highlightthickness=1, padx=16, pady=12)
    card.pack(fill="x", padx=16, pady=(6, 6))

    r1 = tk.Frame(card, bg="white")
    r1.pack(fill="x", pady=(0, 8))
    tk.Label(r1, text="手机号码：", bg="white", fg="#0f172a", font=f_bold, width=10, anchor="w").pack(side="left")
    entry_phone = ttk.Entry(r1, font=("Consolas", 12), width=22)
    entry_phone.pack(side="left", padx=(4, 10))
    if phone:
        entry_phone.insert(0, str(phone))
    btn_send = tk.Button(r1, text="📤 获取验证码", bg="#2563eb", fg="white", activebackground="#1d4ed8", disabledforeground="white",
                         font=f_bold, padx=14, pady=5, relief="flat", cursor="hand2")
    btn_send.pack(side="left", padx=(0, 8))

    r2 = tk.Frame(card, bg="white")
    r2.pack(fill="x", pady=(0, 8))
    tk.Label(r2, text="短信验证码：", bg="white", fg="#0f172a", font=f_bold, width=10, anchor="w").pack(side="left")
    entry_code = ttk.Entry(r2, font=("Consolas", 12), width=12)
    entry_code.pack(side="left", padx=(4, 8))
    btn_login = tk.Button(r2, text="🔑 登录并导入后台", bg="#16a34a", fg="white", activebackground="#15803d", disabledforeground="white",
                          font=f_bold, padx=10, pady=5, relief="flat", cursor="hand2")
    btn_login.pack(side="left", padx=(0, 8))
    btn_cancel = tk.Button(r2, text="⏹ 取消当前操作", font=f_norm, padx=6, pady=4, state="disabled")
    btn_cancel.pack(side="left")

    r3 = tk.Frame(card, bg="white")
    r3.pack(fill="x")
    var_wbswitch = tk.BooleanVar(value=True)
    var_vault = tk.BooleanVar(value=True)
    var_captcha = tk.BooleanVar(value=True)
    ttk.Checkbutton(r3, text="登录成功自动合并进 wb-switch", variable=var_wbswitch).pack(side="left", padx=(0, 14))
    ttk.Checkbutton(r3, text="同步进 DSH 插件 Vault", variable=var_vault).pack(side="left", padx=(0, 14))
    ttk.Checkbutton(r3, text="自动处理滑块验证", variable=var_captcha).pack(side="left")

    # 状态 + 引导说明
    var_status = tk.StringVar(value="请输入手机号并点击「获取验证码」，短信将直接发到该手机号上。")
    status_lbl = tk.Label(pwin, textvariable=var_status, bg="#f1f5f9", fg="#1d4ed8", font=f_bold,
                          anchor="w", justify="left", wraplength=740)
    status_lbl.pack(fill="x", padx=16, pady=(2, 4))

    guide = tk.Label(
        pwin,
        text=("操作步骤：\n"
              "① 输入手机号点「获取验证码」（若触发滑块会自动拼图；冷却倒计时结束自动重发）。\n"
              "② 查看手机短信，把收到的 6 位验证码填入「短信验证码」（也可直接粘贴整条短信，自动提取数字）。\n"
              "③ 点「登录并导入后台」（或按回车）：自动生成账号 JSON、写入 wb-switch、同步插件 Vault，\n"
              "    并立即加入积分统计后台刷新剩余积分与签到状态。全程使用你自己的手机收码，不走接码链接。"),
        bg="#eff6ff", fg="#1e3a8a", justify="left", anchor="w", padx=12, pady=8,
        font=("Microsoft YaHei UI", 9), wraplength=744,
    )
    guide.pack(fill="x", padx=16, pady=(0, 6))

    # 日志区
    logf = tk.LabelFrame(pwin, text=" 手机号登录日志 ", bg="#f1f5f9", padx=8, pady=6)
    logf.pack(fill="both", expand=True, padx=16, pady=(0, 6))
    log_txt = tk.Text(logf, height=6, font=("Consolas", 9), bg="#0f172a", fg="#e2e8f0", state="disabled", wrap="word")
    lsb = ttk.Scrollbar(logf, orient="vertical", command=log_txt.yview)
    log_txt.configure(yscrollcommand=lsb.set)
    log_txt.pack(side="left", fill="both", expand=True)
    lsb.pack(side="right", fill="y")

    bot = tk.Frame(pwin, bg="#f1f5f9")
    bot.pack(fill="x", padx=16, pady=(0, 10))
    btn_to_pool = tk.Button(bot, text="📊 去积分统计后台查看刚登录的账号 →", bg="#1d4ed8", fg="white",
                            font=f_bold, padx=12, pady=5, relief="flat", cursor="hand2")
    btn_to_pool.pack(side="left")
    btn_close = tk.Button(bot, text="关闭", font=f_norm, padx=14, pady=5)
    btn_close.pack(side="right")

    # 暴露内部控件引用，方便自动化测试（以 _ 开头，不影响用户）
    pwin._entry_phone = entry_phone
    pwin._entry_code = entry_code
    pwin._btn_send = btn_send
    pwin._btn_login = btn_login
    pwin._btn_cancel = btn_cancel
    pwin._btn_p_wb = btn_p_wb
    pwin._btn_p_cb = btn_p_cb
    pwin._status_var = var_status
    pwin._log_txt = log_txt
    pwin._phone_state = state

    def gui_log(msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}\n"
        try:
            log_txt.configure(state="normal")
            log_txt.insert("end", line)
            log_txt.see("end")
            log_txt.configure(state="disabled")
        except Exception:
            pass
        if log_to_main:
            try:
                log_to_main(f"[手机号登录] {msg}")
            except Exception:
                pass

    def refresh_prod_btns():
        cur = state["product"]
        btn_p_wb.configure(bg=("#1d4ed8" if cur == "workbuddy" else "#e2e8f0"),
                           fg=("white" if cur == "workbuddy" else "#334155"))
        btn_p_cb.configure(bg=("#1d4ed8" if cur == "codebuddy" else "#e2e8f0"),
                           fg=("white" if cur == "codebuddy" else "#334155"))

    def switch_prod(p):
        if state["sending"] or state["logging_in"]:
            return
        if p != state["product"]:
            state["product"] = p
            state["client"] = None  # 换平台后旧会话作废
            gui_log(f"已切换登录平台为：{PHONE_PRODUCTS[p]['label']}（{PHONE_PRODUCTS[p]['host']}）")
            refresh_prod_btns()

    btn_p_wb.configure(command=lambda: switch_prod("workbuddy"))
    btn_p_cb.configure(command=lambda: switch_prod("codebuddy"))
    refresh_prod_btns()

    def update_busy_ui():
        busy = state["sending"] or state["logging_in"]
        btn_send.configure(state="disabled" if (busy or state["cooldown_left"] > 0) else "normal",
                           text=(f"冷却中({state['cooldown_left']}s)" if (not busy and state["cooldown_left"] > 0) else "📤 获取验证码"))
        btn_login.configure(state="disabled" if busy else "normal")
        btn_p_wb.configure(state="disabled" if busy else "normal")
        btn_p_cb.configure(state="disabled" if busy else "normal")
        btn_cancel.configure(state="normal" if busy else "disabled")

    def tick_cooldown():
        if state["closed"]:
            return
        if state["cooldown_left"] > 0 and not state["sending"]:
            state["cooldown_left"] -= 1
            update_busy_ui()
        pwin.after(1000, tick_cooldown)

    pwin.after(1000, tick_cooldown)

    def ev_cb(kind, payload):
        uq.put((kind, payload))

    def on_send_click():
        if state["sending"] or state["logging_in"]:
            return
        ok_p, _, err_p = validate_phone_input(entry_phone.get())
        if not ok_p:
            status_lbl.configure(fg="#dc2626")
            var_status.set(err_p.split("\n")[0])
            messagebox.showwarning("手机号格式有误", err_p, parent=pwin)
            return
        state["sending"] = True
        abort_event.clear()
        gui_log(f"准备向 {normalize_phone_input(entry_phone.get())} 发送验证码…")
        status_lbl.configure(fg="#2563eb")
        update_busy_ui()
        prod = state["product"]
        cli = PhoneSmsClient(product=prod, abort_event=abort_event, log=lambda m: uq.put(("log", m)))
        state["client"] = cli
        entry_phone_value = entry_phone.get().strip()
        auto_cap = bool(var_captcha.get())

        def _work():
            r = request_phone_code(
                entry_phone_value,
                product=prod, client=cli, auto_captcha=auto_cap,
                on_event=ev_cb, abort_event=abort_event,
            )
            uq.put(("send_finished", r))

        threading.Thread(target=_work, daemon=True).start()

    def on_login_click():
        if state["sending"] or state["logging_in"]:
            return
        phone_v = entry_phone.get().strip()
        code_v = entry_code.get().strip()
        ok_p, _, err_p = validate_phone_input(phone_v)
        if not ok_p:
            messagebox.showwarning("手机号格式有误", err_p, parent=pwin)
            return
        if state["client"] is None or not getattr(state["client"], "session_state", ""):
            messagebox.showinfo("请先获取验证码", "请先点击「📤 获取验证码」给该手机号发送短信验证码，收到短信后再点「登录并导入后台」。", parent=pwin)
            return
        state["logging_in"] = True
        abort_event.clear()
        gui_log(f"开始校验 {normalize_phone_input(phone_v)} 的短信验证码…")
        status_lbl.configure(fg="#2563eb")
        update_busy_ui()
        cli = state["client"]
        prod = state["product"]
        w_ws = bool(var_wbswitch.get())
        v_ok = bool(var_vault.get())

        def _work():
            r = finish_phone_login(
                phone_v, code_v, product=prod, client=cli,
                write_wbswitch=w_ws, sync_vault=v_ok, update_cli_token=False,
                on_event=ev_cb, abort_event=abort_event,
            )
            uq.put(("login_finished", r))

        threading.Thread(target=_work, daemon=True).start()

    pwin._send_phone_handler = on_send_click
    pwin._login_phone_handler = on_login_click
    btn_send.configure(command=on_send_click)
    btn_login.configure(command=on_login_click)
    entry_code.bind("<Return>", lambda e: on_login_click())
    btn_cancel.configure(command=lambda: (abort_event.set(), gui_log("用户请求取消当前操作…")))
    btn_close.configure(command=lambda: on_close())

    def on_go_pool():
        try:
            # 优先触发保存回调（积分后台中 _on_saved 会刷新积分），并关闭弹窗回到后台
            top_w = pwin.winfo_toplevel()
            top_w.deiconify()
            top_w.lift()
            pwin.destroy()
        except Exception:
            pass

    btn_to_pool.configure(command=on_go_pool)

    def on_close():
        state["closed"] = True
        abort_event.set()
        try:
            pwin.destroy()
        except Exception:
            pass

    pwin.protocol("WM_DELETE_WINDOW", on_close)

    def poll_uq():
        if state["closed"]:
            return
        try:
            while True:
                kind, payload = uq.get_nowait()
                if kind == "log":
                    gui_log(str(payload))
                elif kind == "status":
                    var_status.set(str(payload))
                    status_lbl.configure(fg="#1d4ed8")
                elif kind == "sms_sent":
                    state["cooldown_left"] = 60
                    gui_log(f"✅ 验证码发送成功（手机号 {payload.get('phone')}），60 秒后可重新发送。")
                elif kind == "send_finished":
                    state["sending"] = False
                    update_busy_ui()
                    if not payload.get("ok") and not abort_event.is_set():
                        status_lbl.configure(fg="#dc2626")
                        var_status.set("❌ " + str(payload.get("error", "发送失败")).split("\n")[0])
                        messagebox.showwarning("验证码发送失败", str(payload.get("error", "发送验证码失败")), parent=pwin)
                    elif abort_event.is_set():
                        status_lbl.configure(fg="#64748b")
                        var_status.set("⏹ 操作已取消")
                elif kind == "login_finished":
                    state["logging_in"] = False
                    update_busy_ui()
                    if payload.get("ok"):
                        saved = payload["saved"]
                        state["last_saved"] = saved
                        status_lbl.configure(fg="#15803d")
                        var_status.set(f"✅ 登录成功并已入库：{saved.get('nickname')}（{saved.get('phone')}）")
                        gui_log(f"🎉 全部完成！单号文件：{saved.get('single_path')}")
                        if on_saved:
                            try:
                                on_saved(saved, saved.get("single_path"))
                            except Exception as e:
                                gui_log(f"触发后台刷新回调异常（不影响入库）: {e}")
                        messagebox.showinfo(
                            "手机号登录成功",
                            f"账号【{saved.get('nickname')}（{saved.get('phone')}）】手机号登录成功！\n\n"
                            "已自动完成：\n"
                            f"· 生成单号 JSON 并更新批量导入 JSON\n"
                            f"· {'已合并进 wb-switch 账号库' if var_wbswitch.get() else '未勾选合并 wb-switch'}\n"
                            f"· {'已同步进 DSH 插件 Vault' if var_vault.get() else '未勾选同步插件 Vault'}\n"
                            "· 已导入积分统计后台并触发积分与签到刷新\n\n"
                            "点「确定」后可在积分后台看到该账号。",
                            parent=pwin,
                        )
                    else:
                        if not abort_event.is_set():
                            err_m = str(payload.get("error") or "登录失败")
                            status_lbl.configure(fg="#dc2626")
                            var_status.set("❌ " + err_m.split("\n")[0])
                            messagebox.showerror("手机号登录失败", err_m, parent=pwin)
                        else:
                            status_lbl.configure(fg="#64748b")
                            var_status.set("⏹ 操作已取消")
                elif kind == "error":
                    # 非结束时错误已由 *_finished 分支统一弹窗，避免重复弹窗
                    pass
        except queue.Empty:
            pass
        pwin.after(100, poll_uq)

    pwin.after(100, poll_uq)
    entry_phone.focus_set()
    pwin.lift()

    try:
        import wb_tooltip
        wb_tooltip.install_tooltips(pwin)
    except Exception:
        pass

    if auto_send and phone:
        pwin.after(200, on_send_click)
    return pwin

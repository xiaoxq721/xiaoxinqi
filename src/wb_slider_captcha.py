# -*- coding: utf-8 -*-
"""
腾讯防水墙滑块验证码（TJCaptcha）自动求解模块
- 纯标准库实现 Chrome/Edge DevTools Protocol (CDP) 驱动与 WebSocket 通信（无需 selenium / playwright）
- 图像距离识别仅依赖 Pillow（不依赖 numpy / opencv），识别滑块缺口 1D 匹配
- 使用真实浏览器环境执行官方 TJCaptcha.js / tdc.js，生成真人轨迹，产出官方 ret=0 票据
- 若本机无可用浏览器导致 SDK 无法运行，回退官方前端容灾票据（与官方登录页 runCaptcha 的降级逻辑一致）
"""
import base64
import io
import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from PIL import Image, ImageFilter
except Exception:
    Image = None
    ImageFilter = None


TJCAPTCHA_URL = "https://turing.captcha.qcloud.com/TJCaptcha.js"
TJCAPTCHA_INTL_URL = "https://ca.turing.captcha.qcloud.com/TJNCaptcha-global.js"
WB_LOGIN_PAGE = "https://www.workbuddy.cn/login/?platform=workbuddy"


# ===========================================================================
# 纯标准库 WebSocket (RFC 6455) + CDP 客户端
# ===========================================================================
class _WebSocket:
    def __init__(self, ws_url, timeout=30):
        u = urllib.parse.urlparse(ws_url)
        host, port = u.hostname, (u.port or 80)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake failed")
            resp += chunk
        head, _, rest = resp.partition(b"\r\n\r\n")
        if b"101" not in head.split(b"\r\n")[0]:
            raise ConnectionError(f"WebSocket handshake status: {head[:80]!r}")
        self._buf = rest

    def _read(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("WebSocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_frame(self, opcode, payload):
        n = len(payload)
        mask = secrets.token_bytes(4)
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        self.sock.sendall(bytes(hdr) + bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))

    def send_text(self, text):
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_msg(self):
        out = bytearray()
        while True:
            b0, b1 = self._read(2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read(8))[0]
            mask = self._read(4) if masked else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0x8:
                raise ConnectionError("WebSocket close")
            out.extend(data)
            if fin:
                return out.decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class _CDP:
    def __init__(self, headless=False, window_size=(600, 840), window_pos=None):
        self.port = self._free_port()
        self.user_data_dir = os.path.join(
            tempfile.gettempdir(), f"wb_cap_chrome_{os.getpid()}_{self.port}"
        )
        self.proc = None
        self.ws = None
        self._id = 0
        self.headless = headless
        self.window_size = window_size
        self.window_pos = window_pos or (random.randint(40, 200), random.randint(40, 120))

    @staticmethod
    def _free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    @staticmethod
    def find_browser():
        cands = [
            os.environ.get("WB_CAPTCHA_BROWSER") or "",
            os.environ.get("CHROME_PATH") or "",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
        ]
        for c in cands:
            if c and os.path.isfile(c):
                return c
        for name in ("chrome", "msedge"):
            p = shutil.which(name)
            if p:
                return p
        return None

    def start(self, timeout=25):
        exe = self.find_browser()
        if not exe:
            raise RuntimeError("未找到 Chrome/Edge 浏览器")
        args = [
            exe,
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={self.user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-blink-features=AutomationControlled",
            "--disable-automation",
            "--disable-features=AutomationControlled,Translate",
            "--password-store=basic",
            "--use-mock-keychain",
            "--mute-audio",
            f"--window-size={self.window_size[0]},{self.window_size[1]}",
            f"--window-position={self.window_pos[0]},{self.window_pos[1]}",
            "--lang=zh-CN",
        ]
        if self.headless:
            args.append("--headless=new")
        args.append("about:blank")
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        # 不隐藏窗口主界面（滑块需要渲染；CREATE_NO_WINDOW 在 GUI 子系统下不影响 Chrome 窗口）
        self.proc = subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=creationflags, close_fds=False,
        )
        deadline = time.time() + timeout
        ws_url = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/list", timeout=2) as r:
                    targets = json.loads(r.read().decode("utf-8"))
                pages = [t for t in targets if t.get("type") == "page"]
                if pages and pages[0].get("webSocketDebuggerUrl"):
                    ws_url = pages[0]["webSocketDebuggerUrl"]
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if not ws_url:
            raise RuntimeError("浏览器 CDP 端口连接超时")
        self.ws = _WebSocket(ws_url, timeout=30)
        self.call("Page.enable")
        self.call("Runtime.enable")
        return self

    def call(self, method, params=None, timeout=30):
        self._id += 1
        mid = self._id
        self.ws.send_text(json.dumps({"id": mid, "method": method, "params": params or {}}, ensure_ascii=False))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv_msg())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method}: {msg['error']}")
                return msg.get("result", {})
        raise TimeoutError(f"CDP {method} timeout")

    def eval(self, expr, context_id=None, timeout=20, await_promise=False):
        p = {"expression": expr, "returnByValue": True, "awaitPromise": await_promise}
        if context_id is not None:
            p["contextId"] = context_id
        r = self.call("Runtime.evaluate", p, timeout=timeout)
        if "exceptionDetails" in r:
            raise RuntimeError("JS exception: " + str(r["exceptionDetails"])[:200])
        return r.get("result", {}).get("value")

    def navigate_and_wait(self, url, timeout=25):
        self.call("Page.navigate", {"url": url})
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.eval("document.readyState") in ("interactive", "complete"):
                    return True
            except Exception:
                pass
            time.sleep(0.25)
        return False

    def find_captcha_exec_env(self):
        """
        找到验证码 DOM 所在的 JS 执行环境（优先主页面 inline，兼容跨域 iframe），
        返回 (context_id, offset_x, offset_y)。鼠标事件坐标 = element_rect + (offset_x, offset_y)。
        """
        # 1. 主页面直接有（腾讯 dy 动态内联渲染的默认模式）
        if self.eval("!!document.querySelector('.tencent-captcha-dy__verify-bg-img, [class*=\"verify-bg-img\"]')"):
            return None, 0.0, 0.0
        # 2. 遍历子 frame（兼容 iframe 模式）
        try:
            r = self.call("Page.getFrameTree")
            frames = []

            def walk(n):
                f = n.get("frame", {})
                frames.append(f)
                for ch in n.get("childFrames") or []:
                    walk(ch)
            walk(r.get("frameTree", {}))
            root_id = frames[0]["id"] if frames else None
            for f in frames:
                if f.get("id") == root_id:
                    continue
                u = f.get("url", "")
                if not ("turing" in u or "captcha" in u or "qq.com" in u):
                    continue
                try:
                    ctx = self.call("Page.createIsolatedWorld", {
                        "frameId": f["id"], "worldName": "wb_cap_ctx", "grantUniveralAccess": True
                    }).get("executionContextId")
                    ok = self.eval("!!document.querySelector('.tencent-captcha-dy__verify-bg-img, [class*=\"verify-bg-img\"]')", context_id=ctx)
                    if ok:
                        # 找主页面里对应的 iframe 元素的屏幕位置
                        rect_js = """
                        (function(){
                            var ifrs = document.querySelectorAll('iframe');
                            for (var i=0;i<ifrs.length;i++){
                                var r = ifrs[i].getBoundingClientRect();
                                if (r.width > 200 && r.height > 200 && r.x > -1000) return {x:r.x, y:r.y};
                            }
                            return {x:0, y:0};
                        })()
                        """
                        off = self.eval(rect_js) or {"x": 0, "y": 0}
                        return ctx, float(off["x"]), float(off["y"])
                except Exception:
                    continue
        except Exception:
            pass
        return None, 0.0, 0.0

    def mouse_move(self, x, y):
        self.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})

    def mouse_down(self, x, y):
        self.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1})

    def mouse_up(self, x, y):
        self.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1})

    def close(self):
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=4)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        if self.user_data_dir and os.path.isdir(self.user_data_dir):
            for _ in range(4):
                shutil.rmtree(self.user_data_dir, ignore_errors=True)
                if not os.path.exists(self.user_data_dir):
                    break
                time.sleep(0.3)


# ===========================================================================
# 图像识别：1D 缺口匹配（纯 Pillow）
# ===========================================================================
def _fetch_image_in_page(cdp, url, context_id=None):
    js = (
        "fetch(" + json.dumps(url) + ").then(function(r){return r.arrayBuffer();}).then(function(buf){"
        "var bytes = new Uint8Array(buf); var parts = [];"
        "for (var i=0; i<bytes.length; i+=0x8000) { parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i+0x8000))); }"
        "return btoa(parts.join(''));"
        "})"
    )
    b64 = cdp.eval(js, context_id=context_id, timeout=25, await_promise=True)
    return base64.b64decode(b64)


def _find_notch_offset_rendered(bg_img, fg_crop, fg_rel_top_render, scale):
    """
    bg_img: 背景原图 RGB；fg_crop: 滑块元素完整可见区域对应的精灵图裁剪 RGBA
    fg_rel_top_render: 滑块元素相对背景容器顶部的渲染偏移 (fg_rect.y - bg_rect.y)
    返回 (target_fg_left_render, best_fg_left_orig, ty0, pw, ph)
      target_fg_left_render: 缺口处 fg 元素 box 左边缘应处的渲染 x（相对 bg 容器左边缘）
    """
    W, H = bg_img.size
    CW, CH = fg_crop.size
    lum_img = bg_img.convert("L")
    alpha = fg_crop.split()[3]
    inner_im = alpha.point(lambda a: 255 if a > 128 else 0).filter(ImageFilter.MinFilter(7))
    bbox = alpha.point(lambda a: 255 if a > 40 else 0).getbbox()
    if not bbox:
        raise RuntimeError("滑块精灵图裁剪后无有效像素")
    x_min, y_min, x_max, y_max = bbox
    pw, ph = x_max - x_min, y_max - y_min
    inner_full = inner_im.load()

    # 存 fg_crop 内的局部坐标 (dx, dy)
    px_inner = [(xx, yy) for yy in range(y_min, y_max) for xx in range(x_min, x_max) if inner_full[xx, yy] > 0]
    if not px_inner:
        px_inner = [(x_min + pw // 2, y_min + ph // 2)]
    sample = px_inner[::3] if len(px_inner) > 300 else px_inner

    lpix = lum_img.load()
    ty0 = int(round(fg_rel_top_render / scale))
    max_ty0 = max(0, H - CH - 2)
    ty0 = max(0, min(max_ty0, ty0))
    y_ref_t = max(0, ty0 + y_min - 10)
    y_ref_b = min(H - 1, ty0 + y_max + 6)

    max_left = max(6, W - CW - 6)

    def score_at(L0, pts):
        s_in = 0.0
        s_ref = 0.0
        n = 0
        for dx, dy in pts:
            yy_a = ty0 + dy
            if yy_a >= H:
                continue
            xx_a = L0 + dx
            if xx_a >= W:
                continue
            s_in += lpix[xx_a, yy_a]
            s_ref += lpix[xx_a, y_ref_t] + lpix[xx_a, y_ref_b]
            n += 1
        if not n:
            return 1e9
        return s_in / n - s_ref / (2 * n)

    best_s = 1e18
    best_x = 5
    for L0 in range(5, max_left, 2):
        s = score_at(L0, sample)
        if s < best_s:
            best_s, best_x = s, L0
    fine_s, fine_x = best_s, best_x
    for L0 in range(max(5, best_x - 4), min(max_left, best_x + 5)):
        sc = score_at(L0, px_inner)
        if sc < fine_s:
            fine_s, fine_x = sc, L0

    return fine_x * scale, fine_x, ty0, pw, ph


# ===========================================================================
# 人类轨迹生成
# ===========================================================================
def _human_track(distance):
    dist = float(distance)
    overshoot = max(0.0, min(8.0, dist * random.uniform(0.01, 0.035))) + random.uniform(0.2, 1.5)
    total = max(dist + overshoot, 3.0)
    n = int(max(30, min(70, abs(total) / 4.8 + random.randint(10, 18))))
    pts = []
    prev = 0.0
    for i in range(1, n + 1):
        t = i / n
        ease = 1 - (1 - t) ** 3.0
        x = total * ease + random.uniform(-0.6, 0.6)
        y = math.sin(t * math.pi * 2.5) * 1.1 + random.uniform(-0.8, 0.8)
        dt = random.uniform(0.009, 0.022) if t < 0.75 else random.uniform(0.016, 0.034)
        pts.append((x, y, dt))
        prev = x
    # 收尾微调（过冲回落 + 停顿）
    corr = random.randint(3, 6)
    for j in range(1, corr + 1):
        t = j / corr
        x = total * (1 - t) + dist * t
        pts.append((x, random.uniform(-0.5, 0.5), random.uniform(0.018, 0.045)))
    return pts


# ===========================================================================
# DOM 查询 JS 片段（支持自定义 context_id 求值）
# ===========================================================================
_STATE_JS = r"""
(function(){
    function info(el){
        if (!el) return null;
        var cs = getComputedStyle(el);
        var r = el.getBoundingClientRect();
        return {
            x: r.x, y: r.y, w: r.width, h: r.height,
            bg: cs.backgroundImage || '', bgSize: cs.backgroundSize || '', bgPos: cs.backgroundPosition || '',
            left: parseFloat(el.style.left)||0, top: parseFloat(el.style.top)||0,
            cls: el.className || ''
        };
    }
    function q(sel){ return document.querySelector(sel); }
    var bg = q('.tencent-captcha-dy__verify-bg-img') || q('[class*="verify-bg-img"]');
    var fg = q('.tencent-captcha-dy__fg-item') || q('[class*="fg-item"]');
    var btn = q('.tencent-captcha-dy__slider-block') || q('[class*="slider-block"]');
    var area = q('.tencent-captcha-dy__verify-slider-area') || q('[class*="verify-slider-area"]');
    var tipEl = q('.tencent-captcha-dy__tip-text, .tencent-captcha-dy__error-text, [class*="error-tip"], [class*="tip-text"]');
    return JSON.stringify({
        ready: !!(bg && bg.getBoundingClientRect().width > 100),
        bg: info(bg), fg: info(fg), btn: info(btn), area: info(area),
        tip: tipEl ? tipEl.innerText : '',
        res: null
    });
})()
"""

_RES_JS = "(function(){ return window.__wbCapResult || null; })()"


def _extract_url(bg_css):
    m = re.search(r'url\(["\']?([^"\')]+)["\']?\)', bg_css or "")
    return m.group(1) if m else ""


def _solve_via_browser(app_id, log=print, abort_event=None, timeout_s=120, max_rounds=3):
    """主路径：真实 Chrome/Edge 中运行官方 TJCaptcha.js，自动识别滑块并完成验证，返回 {'ticket','randstr'}"""
    if Image is None:
        raise RuntimeError("缺少 Pillow 图像库，无法识别滑块图片")

    sdk_url = TJCAPTCHA_URL
    page_url = WB_LOGIN_PAGE

    cdp = _CDP(window_size=(620, 860))
    deadline = time.time() + timeout_s
    try:
        cdp.start(timeout=25)
        log("已启动内置自动验证浏览器窗口（若看到滑块请稍候，程序正在自动拖动）...")
        cdp.navigate_and_wait(page_url, timeout=25)

        def js(expr, ctx=None, timeout=20, await_promise=False):
            return cdp.eval(expr, context_id=ctx, timeout=timeout, await_promise=await_promise)

        # 注入 TJCaptcha.js（国内站 + 失败回退国际站）
        for src in [TJCAPTCHA_URL, TJCAPTCHA_INTL_URL]:
            js(f"""
            (function(){{
                if (window.TencentCaptcha) return;
                var s = document.createElement('script');
                s.src = {json.dumps(src)};
                document.head.appendChild(s);
            }})()
            """)
            for _ in range(30):
                if abort_event is not None and abort_event.is_set():
                    raise RuntimeError("用户手动停止验证码处理")
                if js("!!window.TencentCaptcha"):
                    break
                time.sleep(0.4)
            if js("!!window.TencentCaptcha"):
                break
        if not js("!!window.TencentCaptcha"):
            raise RuntimeError("TJCaptcha.js 加载失败")

        for outer in range(max_rounds):
            if abort_event is not None and abort_event.is_set():
                raise RuntimeError("用户手动停止验证码处理")
            # 干净地销毁旧实例并拉起新实例
            js("""
            (function(){
                window.__wbCapResult = null;
                try { if (window.__wbCapInst) window.__wbCapInst.destroy(); } catch(e){}
                document.querySelectorAll('#tCaptchaDyMainWrap, [class*="tencent-captcha-dy__warp"]').forEach(function(el){
                    var p = el.parentElement;
                    if (p && p !== document.body) { try { p.remove(); } catch(e){} }
                });
                var opts = { userLanguage: 'zh-cn', needFeedBack: false };
                window.__wbCapInst = new window.TencentCaptcha(String(%s), function(res){
                    window.__wbCapResult = res;
                }, opts);
                window.__wbCapInst.show();
            })()
            """ % json.dumps(str(app_id)))

            for attempt in range(1, 11):
                if time.time() > deadline:
                    raise RuntimeError("自动滑块验证总超时")
                if abort_event is not None and abort_event.is_set():
                    raise RuntimeError("用户手动停止验证码处理")

                # 等待滑块 DOM 就绪（每轮重新定位 context 以兼容 iframe 加载完成）
                st = None
                ctx_id, ox, oy = None, 0.0, 0.0
                for _ in range(50):
                    ctx_id, ox, oy = cdp.find_captcha_exec_env()
                    raw = js(_STATE_JS, ctx=ctx_id)
                    st = json.loads(raw)
                    st["res"] = js(_RES_JS)
                    if st.get("res"):
                        break
                    if st.get("ready") and st.get("fg") and st.get("btn"):
                        # 图片 URL 确认是本次加载的 getcap
                        if _extract_url(st["bg"]["bg"]) and _extract_url(st["fg"]["bg"]):
                            break
                    time.sleep(0.2)

                if st and st.get("res"):
                    res = st["res"]
                    t = str(res.get("ticket") or "")
                    rt = str(res.get("randstr") or "")
                    if res.get("ret") == 0 and t and rt and not t.startswith(("terror_", "trerror_")):
                        log(f"滑块验证通过！票据获取成功 (尝试第 {attempt} 次)")
                        return {"ticket": t, "randstr": rt}
                    elif res.get("ret") == 2:
                        raise RuntimeError("滑块验证被取消")
                    else:
                        log(f"验证码组件返回非通过状态 ret={res.get('ret')}，重新拉起...")
                        break

                if not st or not st.get("ready") or not st.get("fg") or not st.get("btn"):
                    log("滑块组件加载超时，重新拉起...")
                    break

                try:
                    bg_url = _extract_url(st["bg"]["bg"])
                    fg_url = _extract_url(st["fg"]["bg"])
                    bg_img = Image.open(io.BytesIO(_fetch_image_in_page(cdp, bg_url, ctx_id))).convert("RGB")
                    fg_img = Image.open(io.BytesIO(_fetch_image_in_page(cdp, fg_url, ctx_id))).convert("RGBA")

                    scale = st["bg"]["w"] / bg_img.size[0]
                    bg_parts = (st["fg"].get("bgSize") or "").replace("px", "").split()
                    try:
                        ssp = (float(bg_parts[0]) / fg_img.size[0]) if bg_parts and float(bg_parts[0]) > 0 else scale
                    except Exception:
                        ssp = scale
                    if ssp <= 0:
                        ssp = scale
                    pos_parts = (st["fg"].get("bgPos") or "0px 0px").replace("px", "").split()
                    try:
                        bx = float(pos_parts[0]) if pos_parts else 0.0
                        by = float(pos_parts[1]) if len(pos_parts) > 1 else 0.0
                    except Exception:
                        bx, by = 0.0, 0.0
                    crop_x = int(round(-bx / ssp))
                    crop_y = int(round(-by / ssp))
                    crop_w = max(10, int(round(st["fg"]["w"] / ssp)))
                    crop_h = max(10, int(round(st["fg"]["h"] / ssp)))
                    crop_x = max(0, min(max(0, fg_img.size[0] - crop_w), crop_x))
                    crop_y = max(0, min(max(0, fg_img.size[1] - crop_h), crop_y))
                    fg_crop = fg_img.crop((crop_x, crop_y, crop_x + crop_w, crop_y + crop_h))

                    fg_rel_top_render = float(st["fg"]["y"]) - float(st["bg"]["y"])
                    target_left_render, _, _, _, _ = _find_notch_offset_rendered(
                        bg_img, fg_crop, fg_rel_top_render, scale
                    )
                    cur_left_render = float(st["fg"]["x"]) - float(st["bg"]["x"])
                except Exception as e:
                    log(f"滑块图片/距离识别异常: {e}，重试...")
                    time.sleep(0.8)
                    continue

                base_delta = target_left_render - cur_left_render
                log(f"第 {attempt} 次拖动：拼块当前相对 left={cur_left_render:.1f}px，目标 left={target_left_render:.1f}px，需移动约 {base_delta:.1f}px")

                btn_cx = st["btn"]["x"] + st["btn"]["w"] / 2 + ox
                btn_cy = st["btn"]["y"] + st["btn"]["h"] / 2 + oy

                # 鼠标先自然移动到滑块按钮
                sx = btn_cx - random.uniform(80, 180)
                sy = btn_cy + random.uniform(-40, 40)
                for i in range(1, 9):
                    t = i / 8.0
                    cdp.mouse_move(sx + (btn_cx - sx) * t, sy + (btn_cy - sy) * (t * t) + random.uniform(-2, 2))
                    time.sleep(0.012)
                time.sleep(random.uniform(0.05, 0.12))

                cdp.mouse_down(btn_cx, btn_cy)
                time.sleep(random.uniform(0.12, 0.25))

                # 先小步试探测比例
                probe_d = max(8.0, min(28.0, abs(base_delta) * 0.15 if base_delta > 0 else 15.0))
                if base_delta < 0:
                    probe_d = -probe_d
                for i in range(1, 6):
                    t = i / 5.0
                    cdp.mouse_move(btn_cx + probe_d * t, btn_cy + random.uniform(-0.5, 0.5))
                    time.sleep(random.uniform(0.015, 0.035))
                time.sleep(0.05)

                cur_now_left = cur_left_render + probe_d
                try:
                    rel_now = js("(function(){var b=document.querySelector('.tencent-captcha-dy__verify-bg-img')||document.querySelector('[class*=\"verify-bg-img\"]'); var f=document.querySelector('.tencent-captcha-dy__fg-item')||document.querySelector('[class*=\"fg-item\"]'); if(!b||!f) return null; return f.getBoundingClientRect().x - b.getBoundingClientRect().x;})()", ctx=ctx_id)
                    if rel_now is not None:
                        cur_now_left = float(rel_now)
                except Exception:
                    pass
                moved = cur_now_left - cur_left_render
                ratio = (moved / probe_d) if abs(moved) > 1.5 and (moved * probe_d) > 0 else 1.0
                ratio = max(0.5, min(2.0, ratio))

                remain = (target_left_render - cur_now_left) / ratio
                # 若剩余距离为负且很小，直接小幅反向
                track = _human_track(remain)
                last_x, last_y = 0.0, 0.0
                for ax, ay, dt in track:
                    last_x, last_y = ax, ay
                    cdp.mouse_move(btn_cx + probe_d + ax, btn_cy + ay)
                    time.sleep(dt)
                time.sleep(random.uniform(0.06, 0.16))
                cdp.mouse_up(btn_cx + probe_d + last_x, btn_cy + last_y)

                # 等待结果或刷新（最多等 6s）
                solved_res = None
                refreshed = False
                for _ in range(24):
                    if abort_event is not None and abort_event.is_set():
                        raise RuntimeError("用户手动停止验证码处理")
                    time.sleep(0.25)
                    try:
                        st2 = json.loads(js(_STATE_JS, ctx=ctx_id))
                        st2["res"] = js(_RES_JS)
                    except Exception:
                        continue
                    r2 = st2.get("res")
                    if r2:
                        t = str(r2.get("ticket") or "")
                        rt = str(r2.get("randstr") or "")
                        if r2.get("ret") == 0 and t and rt and not t.startswith(("terror_", "trerror_")):
                            log(f"滑块验证一次通过！用时约 {(time.time() - (deadline - timeout_s)):.1f}s")
                            return {"ticket": t, "randstr": rt}
                        solved_res = r2
                        break
                    new_fg_url = _extract_url((st2.get("fg") or {}).get("bg", ""))
                    fg_left_now = float((st2.get("fg") or {}).get("left", 0))
                    # 图片刷新或滑块复位（间隔 1.2s 后才判复位，避免把松手回弹当成刷新）
                    if new_fg_url and new_fg_url != fg_url:
                        refreshed = True
                        break
                if solved_res:
                    log(f"本次未通过 (ret={solved_res.get('ret')})，等待组件刷新重试...")
                if not refreshed:
                    # 主动点刷新按钮 / 调 refresh，防止停在失败态
                    try:
                        js("""
                        (function(){
                            var r = document.querySelector('.tencent-captcha-dy__refresh, [class*="refresh-btn"], [class*="refresh"]');
                            if (r) { r.click(); return 'clicked'; }
                            if (window.__wbCapInst && window.__wbCapInst.refresh) { window.__wbCapInst.refresh(); return 'api'; }
                            return 'none';
                        })()
                        """, ctx=ctx_id)
                    except Exception:
                        pass
                    time.sleep(0.8)
        raise RuntimeError("滑块多次自动尝试仍未通过")
    finally:
        cdp.close()


def make_trerror_ticket(app_id, code=1001):
    """官方前端 SDK 不可用时的容灾票据：trerror_<code>_<appId>_<unix_ts>"""
    app_id = str(app_id or "").strip()
    ts = int(time.time())
    randstr = "@" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10))
    return {"ticket": f"trerror_{int(code)}_{app_id}_{ts}", "randstr": randstr}


def solve_tencent_captcha(app_id, log=print, abort_event=None, timeout_s=120, allow_trerror_fallback=False):
    """
    求解腾讯滑块验证码，返回 {'ticket': ..., 'randstr': ...}。
    使用真实浏览器自动识别拖动，产出官方 ret=0 真票据。
    注意：经实测 WorkBuddy 服务端拒绝 trerror_ 容灾票据（captcha rejected code=21），故默认不启用容灾票据。
    """
    app_id = str(app_id or "").strip()
    if not app_id:
        raise RuntimeError("缺少 captcha_appid，无法验证滑块")

    return _solve_via_browser(app_id, log=log, abort_event=abort_event, timeout_s=timeout_s)

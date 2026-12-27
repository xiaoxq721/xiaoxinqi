# -*- coding: utf-8 -*-
"""鼠标悬停按钮提示（ToolTip）模块：
鼠标在按钮/复选框上停留约 0.42 秒时，在按钮下方弹出深色圆角风格小提示，说明该按钮作用。
移开鼠标、点击按钮、切换窗口或按钮销毁时立即消失；自动避开屏幕边缘且不与鼠标重叠（不闪烁）。
"""
import re
import tkinter as tk
from tkinter import ttk

TOOLTIP_BG = "#1e293b"
TOOLTIP_FG = "#f8fafc"
TOOLTIP_BORDER = "#475569"
DELAY_MS = 420


# 规则顺序：越具体的关键字越靠前；同时支持精确匹配优先
EXACT_TEXTS = {
    "📊  积分统计 · 一键签到 · 生态联动": "切换到「积分统计 · 一键签到 · 生态联动」页：查看所有账号剩余积分、一键签到、删除账号及三方联动。",
    "📊 去积分统计 & 一键签到后台": "跳转到积分统计与一键签到后台页面。",
    "📊 积分统计与签到": "跳转到积分统计与一键签到后台页面。",
    "📊 积分统计/一键签到/生态联动": "打开积分统计、一键签到与生态联动后台（也可点击顶部导航栏切换）。",
    "停止": "立即停止当前正在运行的批量登录任务（已完成的账号结果会保留）。",
    "打开输出目录": "用资源管理器打开账号 JSON 的输出目录。",
    "关闭": "关闭当前窗口或弹窗。",
    # 积分统计页工具栏
    "🔄 刷新积分与状态": "并发查询账号当前是否可用、真实剩余积分（官方接口实时汇总）、今日签到状态与可领福利。\n不发送短信；勾选下方「AT失效自动RT续期」时会先用 RefreshToken 自动续期。",
    "✅ 一键签到（全部可用账号）": "对所有当前可用的账号依次执行今日签到（已签到的自动跳过），并顺带领取可领福利/补偿积分。",
    "签到选中行": "只对表格里鼠标点选（可 Ctrl/Shift 多选）的账号执行签到。\n未选中任何行时点击会提示先选中。",
    "🗑 删除选中账号": "把表格中选中的账号从所有来源彻底删除（wb-switch、插件号池/Vault、桌面缓存、本地导入库等），并拉黑防止复活。\n执行前会弹窗二次确认。",
    "📱 扫码登录/导入": "打开微信扫码登录弹窗：支持 CodeBuddy / WorkBuddy 扫码登录生成账号 JSON、一键唤醒 CodeBuddy 扫码，以及直接选择/粘贴账号 JSON 导入后台。",
    "📲 手机号登录": "打开手机号验证码登录窗口：输入手机号直接收官方短信验证码登录（自动处理滑块），成功后自动生成 JSON 并导入积分后台、wb-switch 和插件 Vault。",
    "⚡ 一键唤醒 CodeBuddy 扫码": "直接生成 CodeBuddy 官方扫码二维码，并自动唤起本机 CodeBuddy / 浏览器扫码确认页，手机微信扫码确认后即可导入账号到号池。",
    "导出可用账号JSON": "把当前检测为「可用」的账号批量导出为 wb-switch 可导入的 JSON 文件。",
    "可用账号写入wb-switch": "把当前可用的账号直接合并写入本机 wb-switch 账号库（~/.wb-switch/accounts.json，自动备份），并尽量调用其在线接口热导入。",
    "导入账号JSON": "选择一个或多个账号 JSON 文件导入后台统计，并自动合并进 wb-switch 账号库。",
    # 生态联动面板
    "🔗 从三方拉取账号": "从 DSH 插件 Vault、WorkBuddy 桌面端（自动解密本地登录文件与历史记录）和 wb-switch 把账号合并拉取到后台。\n未选中行时拉取全量；选中行时会优先把对应账号补齐到本工具与 wb-switch。",
    "📤 推送插件号池(轮询)": "把选中的账号（未选中行时为全部可用账号）推送到 DSH 插件（dsh-connect-workbuddy）的 Vault，并加入号池轮询成员、开启号池。",
    "📥 同步进插件Vault": "只把账号写入 DSH 插件的 Vault（owner=plugin，可在插件内自动续期/签到），默认不改动号池轮询成员名单。\n若勾选下方「时也同时加入轮询」，会一并加入轮询。",
    "🎯 设为插件当前号": "把表格中当前选中的账号设为 DSH 插件正在使用的当前账号（需要先在表格里点选一行）。",
    "💻 登录到桌面端": "把选中账号的凭证写入 WorkBuddy 桌面端登录文件并使其切换为该账号登录（会自动备份原登录文件，可选择是否重启桌面端）。",
    "🔁 三方互相同步": "把 wb-switch、WorkBuddy 桌面端与 DSH 插件号池三方账号互相对齐合并（自动去重、补全缺失 token，不会重复建号）。",
    "刷新联动状态": "重新读取插件在线状态/端口、Vault 文件数、号池成员数、桌面端当前账号与 wb-switch 账号数并显示在上方状态栏。",
    # 删除确认框 & 账号详情弹窗
    "取消": "取消本次操作并关闭此确认弹窗，不做任何修改。",
    "✅ 立即给该账号签到": "立即单独为当前详情页这个账号执行签到并刷新其积分显示。",
    "🗑 彻底删除此账号": "关闭详情窗口并打开删除确认框，从所有来源彻底删除这一个账号。",
    "复制 UID": "复制当前账号的 UID（账号唯一标识）到剪贴板。",
    # 扫码登录弹窗按钮
    "CodeBuddy 扫码": "切换到 CodeBuddy 平台扫码登录（使用 CodeBuddy 官方扫码接口）。",
    "WorkBuddy 扫码": "切换到 WorkBuddy 平台扫码登录（使用 WorkBuddy 官方扫码接口）。",
    "🚀 开始扫码登录": "向所选平台请求生成新的微信扫码二维码并启动状态轮询；手机扫码并在微信里确认后自动登录并导入后台。",
    "🔄 刷新二维码": "作废旧二维码，重新向官方申请一张新的扫码二维码（二维码过期或扫不上时点此刷新）。",
    "🌐 浏览器同时打开官方扫码页": "用默认浏览器打开该二维码对应的官方扫码确认网页，可用另一台手机扫码或截图识别。",
    "⏹ 停止本次": "停止当前这次二维码的状态轮询（保留已生成的二维码图片供查看，可点「刷新二维码」重新生成）。",
    "📊 去积分统计后台查看刚登录的账号 →": "关闭扫码弹窗并跳转到积分统计页，查看刚刚扫码登录成功的账号积分与签到状态。",
    "📂 选择 JSON 文件导入（可多选）": "在文件选择框里挑选一个或多个已有账号 JSON 文件导入到积分统计后台。",
    "📋 导入下方粘贴的 JSON 文本": "把下方文本框里粘贴的 JSON 内容直接解析并导入到积分统计后台（支持 wb-switch 格式或原生 auth JSON）。",
    "WorkBuddy（workbuddy.cn）": "选择通过 WorkBuddy 平台（www.workbuddy.cn）发送短信验证码并登录。",
    "CodeBuddy（codebuddy.cn）": "选择通过 CodeBuddy 平台（www.codebuddy.cn）发送短信验证码并登录。",
    "📤 获取验证码": "向填写的手机号发送官方登录短信验证码；若触发滑块会自动完成拼图，若处于冷却期会显示倒计时并在结束后恢复。",
    "🔑 登录并导入后台": "使用收到的短信验证码完成官方登录并换取 Token，自动生成账号 JSON 并写入积分统计后台（按回车键也可提交）。",
    "⏹ 取消当前操作": "立即中止正在进行的滑块验证、冷却等待或验证码校验请求。",
}

# 子串匹配规则（覆盖按钮文字带 emoji/空格/动态计数或 Checkbutton 文案的情况）
KEYWORD_RULES = [
    ("确认彻底删除", "确认后，将从所有来源（wb-switch、插件号池/Vault、桌面缓存与本地库）物理删除这些账号，并加入防复活名单。\n此操作会写入备份，但不可直接在界面撤销。"),
    ("AT失效时自动用RT续期", "开启后：当账号 AccessToken 过期或失效时，自动用 RefreshToken 向官方换取新 Token 再查询/签到，不需要重新收验证码。"),
    ("顺带领取赠送", "开启后：执行一键签到时会一并领取成长中心/任务赠送的福利积分和补偿积分。"),
    ("每5分钟自动刷新积分", "开启后：每隔 5 分钟在后台自动查询一次所有账号的实时积分和签到状态。"),
    ("仅看未签到", "勾选后表格只显示今天还没签到的可用账号；取消勾选恢复显示全部账号。"),
    ("签到后自动把可用号同步进插件Vault", "开启后：每次一键签到结束后，自动把签到可用的账号写入 DSH 插件 Vault，方便插件直接使用。"),
    ("实时积分/签到结果回写 wb-switch 快照", "开启后：把本工具实时查到的积分与签到状态同步回写到 wb-switch 本地快照，让 wb-switch 里也显示最新数值。"),
    ("时也同时加入轮询", "开启后：点「同步进插件Vault」或自动同步 Vault 时，同时把账号加入插件的号池轮询成员列表。"),
    ("自动处理滑块验证", "开启后：发送短信验证码若触发腾讯滑块拼图，自动识别并尝试通过（最多重试3次）。"),
    ("积分统计 · 一键签到 · 生态联动", EXACT_TEXTS["📊  积分统计 · 一键签到 · 生态联动"]),
]


def _normalize(s):
    return re.sub(r"\s+", "", str(s or ""))


def lookup_tooltip(raw_text):
    if not raw_text:
        return ""
    s = str(raw_text).strip()
    if s in EXACT_TEXTS:
        return EXACT_TEXTS[s]
    ns = _normalize(s)
    for k, v in EXACT_TEXTS.items():
        if _normalize(k) == ns:
            return v
    # 子串匹配：优先最长关键字，避免「签到选中行」被「签到」泛化
    best = ("", "")
    for k, v in KEYWORD_RULES + [(k, v) for k, v in EXACT_TEXTS.items() if len(k) >= 5]:
        if k in s and len(k) > len(best[0]):
            best = (k, v)
    return best[1]


class ToolTip:
    """单个控件的悬停提示绑定。"""

    def __init__(self, widget, text):
        self.widget = widget
        self._text = text
        self._after_id = None
        self._tip = None
        self._attach(widget)
        # 复合控件（带内嵌 Label 等）也一并绑定子组件
        try:
            for ch in widget.winfo_children():
                self._attach(ch)
        except Exception:
            pass

    def _attach(self, w):
        w.bind("<Enter>", self._on_enter, add="+")
        w.bind("<Leave>", self._on_leave, add="+")
        w.bind("<ButtonPress>", self._on_leave, add="+")
        w.bind("<FocusOut>", self._on_leave, add="+")
        w.bind("<Destroy>", self._on_destroy, add="+")

    def _resolve_text(self):
        try:
            # 优先用按钮实时文本匹配（按钮文字动态变化时提示也跟着准确）
            cur = self.widget.cget("text")
            found = lookup_tooltip(cur)
            if found:
                return found
        except Exception:
            pass
        return self._text() if callable(self._text) else str(self._text or "")

    def _on_enter(self, _evt=None):
        self._cancel_timer()
        self._after_id = self.widget.after(DELAY_MS, self._show)

    def _on_leave(self, _evt=None):
        self._cancel_timer()
        self._hide()

    def _on_destroy(self, evt=None):
        if evt is not None and getattr(evt, "widget", None) is not self.widget:
            # 子组件销毁时不清理整个 tooltip
            return
        self._cancel_timer()
        self._hide()

    def _cancel_timer(self):
        if self._after_id is not None:
            try:
                self.widget.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def _show(self):
        self._after_id = None
        self._hide()
        w = self.widget
        try:
            if not w.winfo_exists() or not w.winfo_ismapped():
                return
        except Exception:
            return
        text = self._resolve_text()
        if not text:
            return
        try:
            tip = tk.Toplevel(w)
            self._tip = tip
            tip.withdraw()
            tip.overrideredirect(True)
            try:
                tip.attributes("-topmost", True)
            except Exception:
                pass
            outer = tk.Frame(tip, bg=TOOLTIP_BG, highlightbackground=TOOLTIP_BORDER, highlightthickness=1)
            outer.pack()
            lbl = tk.Label(
                outer, text=text, bg=TOOLTIP_BG, fg=TOOLTIP_FG,
                font=("Microsoft YaHei UI", 9), justify="left", anchor="nw",
                wraplength=380, padx=10, pady=6,
            )
            lbl.pack()
            # 鼠标万一移到提示框上也不悬留
            tip.bind("<Leave>", self._on_leave, add="+")
            lbl.bind("<Leave>", self._on_leave, add="+")
            tip.update_idletasks()

            wx = w.winfo_rootx()
            wy = w.winfo_rooty()
            ww = max(w.winfo_width(), 20)
            wh = max(w.winfo_height(), 20)
            tw = tip.winfo_reqwidth()
            th = tip.winfo_reqheight()
            sw = tip.winfo_screenwidth()
            sh = tip.winfo_screenheight()

            # 默认放在按钮下方，离鼠标至少 8px，避免鼠标压在提示框上导致反复闪烁
            x = wx
            y = wy + wh + 8
            if y + th > sh - 30:
                y = wy - th - 8
            if y < 4:
                y = max(4, min(wy + wh + 8, sh - th - 4))
            if x + tw > sw - 6:
                x = max(6, sw - tw - 6)
            tip.geometry(f"+{int(x)}+{int(y)}")
            tip.deiconify()
        except Exception:
            self._hide()

    def _hide(self):
        t = self._tip
        self._tip = None
        if t is not None:
            try:
                t.destroy()
            except Exception:
                pass


def _is_tip_target(widget):
    try:
        cls = widget.winfo_class()
    except Exception:
        return False
    return cls in ("Button", "TButton", "Checkbutton", "TCheckbutton", "Radiobutton", "TRadiobutton")


def bind_widget(widget, text=None):
    if getattr(widget, "_wb_tt_attached", False):
        return
    txt = text or lookup_tooltip(_safe_ctext(widget))
    if not txt:
        return
    try:
        widget._wb_tt_attached = True
        widget._wb_tt_obj = ToolTip(widget, txt)
    except Exception:
        pass


def _safe_ctext(widget):
    try:
        return widget.cget("text") or ""
    except Exception:
        return ""


def scan_once(root):
    """递归扫描 root 下所有未绑定的按钮/复选框，按文字自动匹配提示。"""
    stack = [root]
    while stack:
        w = stack.pop()
        try:
            if _is_tip_target(w) and not getattr(w, "_wb_tt_attached", False):
                bind_widget(w)
            stack.extend(w.winfo_children())
        except Exception:
            continue


_WATCHED_ROOTS = []


def install_tooltips(root, watch=True):
    """为一个主窗口（或任意容器/Toplevel）安装自动悬停提示；重复调用安全。"""
    for r in list(_WATCHED_ROOTS):
        try:
            if r.winfo_exists():
                if str(r) == str(root):
                    scan_once(root)
                    return root
            else:
                _WATCHED_ROOTS.remove(r)
        except Exception:
            try:
                _WATCHED_ROOTS.remove(r)
            except ValueError:
                pass

    _WATCHED_ROOTS.append(root)
    scan_once(root)

    if watch:
        def _tick():
            try:
                if not root.winfo_exists():
                    return
            except Exception:
                return
            scan_once(root)
            try:
                root.after(2000, _tick)
            except Exception:
                pass
        try:
            root.after(2000, _tick)
        except Exception:
            pass
    return root

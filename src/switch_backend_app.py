# -*- coding: utf-8 -*-
"""
switch后台 — 独立后台程序入口
包含「积分统计 · 一键签到 · 生态联动后台」完整独立窗口。
"""
import os
import sys


def main():
    # 命令行兼容（双击无参数则打开后台窗口）
    argv = sys.argv[1:]
    if any(k in argv for k in ("--pool-stats", "--checkin", "--delete", "--clear-block")):
        import wb_pool_admin as adm
        if "--delete" in argv:
            i = argv.index("--delete")
            duids = [a for a in argv[i + 1:] if not a.startswith("--")]
            rr = adm.purge_accounts_admin(duids, log=adm.safe_print)
            adm.safe_print(rr.get("summary", ""))
            return 0 if rr.get("verified_clean") else 2
        if "--clear-block" in argv:
            br = adm._get_bridge()
            n, rem = br.restore_deleted_uids(None)
            adm.safe_print(f"已解除 {n} 个 uid 的防复活屏蔽，剩余 {rem} 个。")
            return 0
        if sys.stdout is None:
            try:
                adm.dump_cli_snapshot("--checkin" in argv)
            except Exception:
                pass
            return 0
        try:
            return adm.cli_pool(do_checkin=("--checkin" in argv), claim_benefits=True)
        except TypeError:
            return adm.cli_pool(do_checkin=("--checkin" in argv))

    import tkinter as tk
    import wb_pool_admin as adm

    root = tk.Tk()
    # 隐藏空白主根窗口，让后台窗口本身成为唯一窗口（任务栏只显示一个图标，关闭即退出进程）
    root.withdraw()

    win = adm.open_pool_admin(root, embedded=False)
    try:
        win.title("switch后台 — 积分统计 · 一键签到 · 生态联动")
    except Exception:
        pass

    try:
        win.update_idletasks()
        # 居中显示，默认 1400x930 过大时贴合屏幕可视区
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        w = min(max(win.winfo_width(), 1240), max(1240, sw - 40))
        h = min(max(win.winfo_height(), 860), max(860, sh - 60))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 15)
        win.geometry(f"{w}x{h}+{x}+{y}")
    except Exception:
        pass

    closed = {"done": False}

    def _quit_all():
        if closed["done"]:
            return
        closed["done"] = True
        try:
            win.destroy()
        except Exception:
            pass
        try:
            root.quit()
            root.destroy()
        except Exception:
            pass

    # 保留后台自身的 on_close 清理（它负责销毁 win），win 销毁时同时结束根窗口 mainloop
    def _on_win_destroy(evt):
        if evt.widget is win and not closed["done"]:
            closed["done"] = True
            try:
                root.quit()
            except Exception:
                pass

    win.bind("<Destroy>", _on_win_destroy, add="+")

    # 任务栏独立图标与点击还原支持
    try:
        win.deiconify()
        win.lift()
        win.focus_force()
    except Exception:
        pass

    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

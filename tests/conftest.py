"""测试默认关闭 UDP 监听口，避免无关用例占用真实端口。

UDP 监听口自身的用例会在 ``create_app`` 里显式传 ``udp_enabled=True``。
"""
import os

os.environ.setdefault("UDP_LISTEN_ENABLED", "0")

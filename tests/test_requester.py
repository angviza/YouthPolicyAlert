"""
测试 core/requester.py 的 TLS 兼容回退。

部分政务站的 ECDHE 临时公钥不符合 OpenSSL 3 的严格校验，Python 直接报
`[SSL: BAD_ECPOINT] bad ecpoint`，而浏览器 / Schannel 能正常访问。
这里验证遇到该错误时会改用 RSA 密钥交换的兼容客户端，而不是白白重试。
全部离线运行，不发真实网络请求。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ssl

import httpx
import pytest

from core.requester import BaseRequester, RequestNotFound


BAD_ECPOINT = "[SSL: BAD_ECPOINT] bad ecpoint (_ssl.c:1032)"


class FailingClient:
    """模拟 OpenSSL 在握手阶段抛出的 BAD_ECPOINT"""

    def __init__(self, error=None):
        self.error = error or httpx.ConnectError(BAD_ECPOINT)
        self.calls = 0
        self.headers = {}
        self.cookies = httpx.Cookies()

    def get(self, *args, **kwargs):
        self.calls += 1
        raise self.error


@pytest.fixture
def requester():
    req = BaseRequester(
        min_delay=0, max_delay=0, enable_warmup=False,
        max_retries=1, timeout=5,
    )
    yield req
    req.close()


class TestBadEcpointFallback:
    def test_detects_bad_ecpoint(self):
        assert BaseRequester._is_bad_ecpoint(httpx.ConnectError(BAD_ECPOINT)) is True
        assert BaseRequester._is_bad_ecpoint(httpx.ConnectError("connection refused")) is False

    def test_switches_to_rsa_kex(self, requester, monkeypatch):
        failing = FailingClient()
        requester.client = failing
        used = {}

        def fake_rsa(url, headers, forced_encoding):
            used["url"] = url
            return "<html>ok</html>"

        monkeypatch.setattr(requester, "_get_with_rsa_kex", fake_rsa)

        assert requester.get_text("https://hrss.sz.gov.cn/a.html") == "<html>ok</html>"
        assert failing.calls == 1
        assert used["url"] == "https://hrss.sz.gov.cn/a.html"
        assert "hrss.sz.gov.cn" in requester._rsa_kex_domains

    def test_other_network_errors_still_retry_normally(self, requester, monkeypatch):
        requester.client = FailingClient(httpx.ConnectError("connection refused"))
        monkeypatch.setattr(
            requester, "_get_with_rsa_kex",
            lambda *a, **k: pytest.fail("普通网络错误不应触发 RSA 回退"),
        )

        with pytest.raises(httpx.ConnectError):
            requester.get_text("https://example.gov.cn/a.html")

    def test_not_found_from_fallback_is_not_masked(self, requester, monkeypatch):
        requester.client = FailingClient()
        monkeypatch.setattr(
            requester, "_get_with_rsa_kex",
            lambda *a, **k: (_ for _ in ()).throw(RequestNotFound("页面不存在")),
        )

        with pytest.raises(RequestNotFound):
            requester.get_text("https://example.gov.cn/gone.html")

    def test_uses_tls12_rsa_ciphers(self, requester):
        client = requester._get_rsa_client()
        context = client._transport._pool._ssl_context
        assert context.maximum_version == ssl.TLSVersion.TLSv1_2
        ciphers = context.get_ciphers()
        assert ciphers
        assert all("ECDHE" not in c["name"] and "ECDSA" not in c["name"] for c in ciphers)

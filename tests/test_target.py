import pytest

from wadoscope.target import parse_web_target


def test_defaults_to_https_and_strips_trailing_slash():
    t = parse_web_target("pacs.example.org:8042/dicom-web/")
    assert t.base_url == "https://pacs.example.org:8042/dicom-web"
    assert t.scheme == "https"
    assert t.auth == "none"
    assert t.verify_tls is True


def test_keeps_explicit_http():
    t = parse_web_target("http://10.0.0.5/dicomweb")
    assert t.base_url == "http://10.0.0.5/dicomweb"
    assert t.scheme == "http"


def test_basic_auth_detected():
    t = parse_web_target("https://h/dicom-web", username="u", password="p")
    assert t.auth == "basic" and t.username == "u" and t.password == "p"


def test_bearer_auth_detected():
    t = parse_web_target("https://h/dicom-web", token="abc")
    assert t.auth == "bearer" and t.token == "abc"


def test_empty_rejected():
    with pytest.raises(ValueError):
        parse_web_target("")


@pytest.mark.parametrize("bad", ["/dicom-web", "https://", "http://"])
def test_url_without_host_rejected(bad):
    # A string with no host (a bare path, or a scheme with nothing after it)
    # must be rejected rather than silently normalised into a broken target
    # that every later request would fail against.
    with pytest.raises(ValueError):
        parse_web_target(bad)


def test_str_does_not_leak_basic_password():
    # The target string is printed to the console and written to logs/reports,
    # so it must never expose the supplied password — only the auth *mode*.
    t = parse_web_target("https://pacs.example.org:8042/dicom-web",
                         username="admin", password="s3cr3t-pw")
    s = str(t)
    assert "s3cr3t-pw" not in s
    assert "admin" not in s
    assert "auth=basic" in s
    assert t.base_url in s


def test_str_does_not_leak_bearer_token():
    # Same guard for bearer tokens — a leaked token in output is a credential
    # disclosure.
    t = parse_web_target("https://pacs.example.org/dicom-web",
                         token="eyJhbGci-SECRET-TOKEN")
    s = str(t)
    assert "eyJhbGci-SECRET-TOKEN" not in s
    assert "auth=bearer" in s
    assert t.base_url in s

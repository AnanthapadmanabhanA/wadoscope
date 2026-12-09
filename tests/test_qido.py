import pytest

from wadoscope.web import qido


def test_path_builders():
    assert qido.studies_path() == "/studies"
    assert qido.series_path("1.2.3") == "/studies/1.2.3/series"
    assert qido.instances_path("1.2", "4.5") == "/studies/1.2/series/4.5/instances"


def test_build_params_includes_filters_and_limit():
    p = qido.build_params({"PatientID": "42"}, limit=5)
    assert p["PatientID"] == "42"
    assert p["limit"] == "5"
    assert p["includefield"] == "all"


def test_flatten_person_name_and_tags():
    ds = {
        "00100010": {"vr": "PN", "Value": [{"Alphabetic": "DOE^JANE"}]},
        "00100020": {"vr": "LO", "Value": ["PID123"]},
        "0020000D": {"vr": "UI", "Value": ["1.2.840.1"]},
        "00080060": {"vr": "CS", "Value": ["CT"]},
    }
    out = qido.flatten(ds)
    assert out["PatientName"] == "DOE^JANE"
    assert out["PatientID"] == "PID123"
    assert out["StudyInstanceUID"] == "1.2.840.1"
    assert out["Modality"] == "CT"


def test_build_params_omits_includefield_when_blank():
    # An empty includefield must not be sent as a param.
    p = qido.build_params({"PatientID": "42"}, limit=5, includefield="")
    assert "includefield" not in p
    assert p == {"limit": "5", "PatientID": "42"}


def test_flatten_ignores_empty():
    assert qido.flatten({"00100010": {"vr": "PN"}}) == {}


# ── _query / search_* behaviour (fake client, no server) ────────────────────────

class _Resp:
    """Minimal stand-in for an httpx response as _query consumes it."""

    def __init__(self, status_code=200, content_type="application/dicom+json",
                 payload=None):
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self._payload = payload if payload is not None else []

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class _Client:
    """Records the last (path, params) and returns a preset response."""

    def __init__(self, resp):
        self._resp = resp
        self.last_path = None
        self.last_params = None

    def get_json(self, path, params=None):
        self.last_path = path
        self.last_params = params
        return self._resp


def test_query_returns_empty_on_204_no_content():
    # QIDO uses 204 to mean "no matching results" — not an error, just empty.
    client = _Client(_Resp(status_code=204))
    assert qido.search_studies(client) == []


def test_query_returns_empty_on_non_json_body():
    # A server that answers /studies with an HTML login/error page must not be
    # parsed as DICOM+JSON; _query bails out before touching resp.json().
    class _ExplodingResp(_Resp):
        def json(self):
            raise AssertionError("json() must not be called on a non-JSON body")

    client = _Client(_ExplodingResp(content_type="text/html; charset=utf-8"))
    assert qido.search_studies(client) == []


def test_query_propagates_http_errors():
    client = _Client(_Resp(status_code=500))
    with pytest.raises(RuntimeError):
        qido.search_studies(client)


def test_search_studies_flattens_results():
    payload = [{"00100020": {"vr": "LO", "Value": ["PID123"]}}]
    client = _Client(_Resp(payload=payload))
    out = qido.search_studies(client)
    assert client.last_path == "/studies"
    assert out == [{"PatientID": "PID123"}]


def test_search_series_targets_series_path():
    client = _Client(_Resp(payload=[]))
    qido.search_series(client, "1.2.3", limit=10)
    assert client.last_path == "/studies/1.2.3/series"
    assert client.last_params["limit"] == "10"


def test_search_instances_targets_instances_path():
    client = _Client(_Resp(payload=[]))
    qido.search_instances(client, "1.2.3", "4.5.6")
    assert client.last_path == "/studies/1.2.3/series/4.5.6/instances"

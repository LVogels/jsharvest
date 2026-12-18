from jsharvest.extract import hosts, params
from jsharvest.models import FindingType


def test_query_params(fx):
    vals = {f.value for f in params.extract(fx("axios_calls.js"), "t.js") if f.note == "query"}
    assert {"q", "page", "sort"} <= vals


def test_body_keys(fx):
    vals = {f.value for f in params.extract(fx("axios_calls.js"), "t.js") if f.note == "body"}
    assert {"email", "password", "rememberMe", "format"} <= vals


def test_minified_shorthand_and_nested():
    js = 'JSON.stringify({a:e,"b-c":t,nested:{inner:1},list:[{x:1}],...rest,d})'
    vals = [f.value for f in params.extract(js, "t.js")]
    assert vals == ["a", "b-c", "nested", "list", "d"]


def test_ternary_is_not_a_param():
    assert params.extract("var x=a?b=1:c=2;", "t.js") == []


def test_unterminated_object_is_bounded():
    assert isinstance(params.extract("JSON.stringify({" + "a:1," * 100000, "t.js"), list)


def kinds(fx):
    return {(f.type, f.value) for f in hosts.extract(fx("hosts.js"), "h.js")}


def test_hosts_buckets_ips(fx):
    got = kinds(fx)
    assert (FindingType.HOST, "admin.staging.example.com") in got
    assert (FindingType.HOST, "cdn.thirdparty.net") in got
    assert (FindingType.BUCKET, "s3://my-bucket") in got
    assert (FindingType.BUCKET, "s3://path-style-bucket") in got
    assert (FindingType.BUCKET, "gcs://gcs-bucket") in got
    assert (FindingType.BUCKET, "azure://acct1/container1") in got
    assert (FindingType.BUCKET, "s3://s3-uri-bucket") in got
    assert (FindingType.IP, "10.1.2.3:8080") in got
    assert (FindingType.IP, "192.168.0.10") in got
    assert not any("w3.org" in v for _, v in got)
    assert not any(v == "s3.us-west-2.amazonaws.com" for _, v in got)


def test_internal_hostname_tag(fx):
    f = {x.value: x for x in hosts.extract(fx("hosts.js"), "h.js")}
    assert "internal" in f["db01.corp"].tags
    assert "internal" not in f["cdn.thirdparty.net"].tags

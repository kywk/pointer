"""Probe Pointer through its actual HTTPS origin, without deployment secrets."""
import argparse
import http.client
import json
import ssl
from urllib.parse import urlsplit


def verify(origin, version, cafile=None):
    url = urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path or url.query or url.fragment or url.port == 0 or not version):
        raise SystemExit("請指定 HTTPS 來源與核准版本")
    context = ssl.create_default_context(cafile=cafile)
    context.hostname_checks_common_name = False
    for path in ("/health/ready", "/api/v1/status"):
        conn = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=10)
        try:
            conn.request("GET", path, headers={"Cache-Control": "no-cache"})
            response = conn.getresponse()
            if response.status != 200:
                raise SystemExit(f"{path} HTTP {response.status}")
            body = response.read(4097)
            if len(body) > 4096:
                raise SystemExit(f"{path} 回應過大")
            data = json.loads(body)
            if not isinstance(data, dict) or data.get("status") != "ready":
                raise SystemExit(f"{path} 尚未就緒")
            if path == "/api/v1/status" and data.get("version") != version:
                raise SystemExit("API 版本與核准版不符")
        finally:
            conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--approved-version", required=True)
    parser.add_argument("--ca-file")
    args = parser.parse_args()
    try:
        verify(args.origin, args.approved_version, args.ca_file)
    except (OSError, ValueError, http.client.HTTPException):
        raise SystemExit("請檢查 HTTPS 來源、信任鏈、連線與 JSON 回應") from None
    print("HTTPS 就緒，API 版本符合核准紀錄")

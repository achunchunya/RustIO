#!/usr/bin/env python3
"""在隔离的本地实例验证 S3、集群健康和存储治理。"""

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def send(base, method, path, body=None, headers=None):
    auth = base64.b64encode(b"rustioadmin:rustioadmin").decode()
    request = urllib.request.Request(
        base + path,
        data=body,
        method=method,
        headers={"Authorization": "Basic " + auth, **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def customer_headers(key):
    return {
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key": base64.b64encode(key).decode(),
        "x-amz-server-side-encryption-customer-key-md5": base64.b64encode(hashlib.md5(key).digest()).decode(),
    }


def admin(base, token, method, path, data=None):
    headers = {"Authorization": "Bearer " + token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        base + path,
        data=None if data is None else json.dumps(data).encode(),
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def main():
    with tempfile.TemporaryDirectory(prefix="rustio-sse-copy-") as data_dir:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        env = dict(os.environ, RUSTIO_ADDR=f"127.0.0.1:{port}", RUSTIO_DATA_DIR=data_dir,
                   RUSTIO_ALLOW_INSECURE="1", RUST_LOG="error")
        with open(os.path.join(data_dir, "server.log"), "w") as log:
            server = subprocess.Popen(["target/debug/rustio"], env=env, stdout=log, stderr=log)
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        raise RuntimeError("服务器提前退出")
                    try:
                        with urllib.request.urlopen(base + "/health/live", timeout=1) as response:
                            if response.status == 200:
                                break
                    except (urllib.error.URLError, TimeoutError):
                        time.sleep(0.1)
                else:
                    raise RuntimeError("服务器未就绪")

                status, body = send(base, "PUT", "/sse-copy-test")
                assert status in (200, 201), (status, body)
                key = b"a" * 32
                status, body = send(base, "PUT", "/sse-copy-test/source", b"copied-content", customer_headers(key))
                assert status == 200, (status, body)
                status, body = send(base, "POST", "/sse-copy-test/target?uploads", b"")
                assert status == 200, (status, body)
                upload_id = re.search(rb"<UploadId>([^<]+)</UploadId>", body).group(1).decode()
                path = f"/sse-copy-test/target?uploadId={upload_id}&partNumber=1"
                source = {"x-amz-copy-source": "/sse-copy-test/source"}

                status, body = send(base, "PUT", path, b"", source)
                assert status == 400 and b"SSE-C" in body, (status, body)
                wrong = {"x-amz-copy-source-" + name[6:]: value for name, value in customer_headers(b"b" * 32).items()}
                status, body = send(base, "PUT", path, b"", {**source, **wrong})
                assert status == 400, (status, body)
                correct = {"x-amz-copy-source-" + name[6:]: value for name, value in customer_headers(key).items()}
                status, body = send(base, "PUT", path, b"", {**source, **correct})
                assert status == 200, (status, body)
                etag = re.search(rb"<ETag>([^<]+)</ETag>", body).group(1).decode()
                complete = f'<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>'.encode()
                status, body = send(base, "POST", f"/sse-copy-test/target?uploadId={upload_id}", complete)
                assert status == 200, (status, body)
                status, body = send(base, "GET", "/sse-copy-test/target")
                assert status == 200 and body == b"copied-content", (status, body)
                print("SSE-C 分片复制：缺密钥、错密钥被拒绝；正确密钥复制及读取通过")

                login = urllib.request.Request(
                    base + "/api/v1/auth/login",
                    data=json.dumps({"username": "admin", "password": "rustio-admin"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(login, timeout=10) as response:
                    token = json.load(response)["data"]["access_token"]
                status, result = admin(base, token, "GET", "/api/v1/cluster/health")
                assert status == 200 and result["data"]["status"] == "healthy", (status, result)
                status, result = admin(base, token, "GET", "/api/v1/buckets/sse-copy-test/object-lock")
                assert status == 200 and "enabled" in result["data"], (status, result)
                rules = [{"id": "expire-test", "prefix": None, "status": "Enabled", "expiration_days": 0,
                          "noncurrent_expiration_days": None}]
                status, result = admin(base, token, "PUT", "/api/v1/buckets/sse-copy-test/lifecycle", rules)
                assert status == 200, (status, result)
                status, result = admin(base, token, "POST", "/api/v1/jobs/batch",
                                       {"kind": "lifecycle-requeue", "source_bucket": "sse-copy-test",
                                        "object_key": "source", "current_only": True})
                assert status == 200 and result["data"]["matched"] == 1, (status, result)
                status, objects = admin(base, token, "GET", "/api/v1/buckets/sse-copy-test/objects?prefix=source")
                assert status == 200, (status, objects)
                version_id = next(item["version_id"] for item in objects["data"] if item["key"] == "source")
                status, result = admin(base, token, "POST", "/api/v1/jobs/batch",
                                       {"kind": "lifecycle-requeue", "source_bucket": "sse-copy-test",
                                        "object_key": "source", "version_id": version_id, "current_only": True})
                assert status == 200 and result["data"]["matched"] == 1, (status, result)
                status, result = admin(base, token, "POST", "/api/v1/jobs/batch",
                                       {"kind": "lifecycle-requeue", "source_bucket": "sse-copy-test",
                                        "object_key": "source", "version_id": "missing-version", "current_only": True})
                assert status == 200 and result["data"]["matched"] == 0, (status, result)
                print("集群健康、对象锁读取、生命周期规则与对象键筛选：通过")
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


if __name__ == "__main__":
    main()

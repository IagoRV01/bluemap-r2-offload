#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Minimal S3/R2 stand-in for the integration tests.

Only PutObject is implemented, but it is strict: the AWS SigV4 signature is
recomputed with botocore (an independent implementation), and the body must
match both x-amz-content-sha256 and Content-MD5, like R2 does.

Fault injection:
  --fail-first N         answer the first N PUTs with 500 InternalError
  --reject-substr S      answer PUTs whose key contains S with 400 InvalidArgument
  --mutate-substr S      while handling a PUT whose key contains S, modify the
  --mutate-root DIR      local tile DIR/<key> (once per key), simulating BlueMap
  --mutate-mode MODE     re-rendering it mid-upload: atomic | inplace | delete
  --list-status CODE     answer ListObjectsV2 with this HTTP error
  --page-size N          ListObjectsV2 page size (default 1000)

ListObjectsV2 (GET /<bucket>?list-type=2) lists the files under --store,
paginated with opaque continuation tokens containing '+', '/' and '='.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

AUTH_RE = re.compile(
    r"^AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, "
    r"SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})$"
)

lock = threading.Lock()
put_count = 0
mutated = set()


def xml_escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))


def xml_error(code, message):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<Error><Code>{code}</Code><Message>{message}</Message></Error>"
    ).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        pass

    def reply(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with open(ARGS.log, "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "status": status}) + "\n")

    def check_signature(self, body):
        auth = self.headers.get("Authorization", "")
        m = AUTH_RE.match(auth)
        if not m:
            return "malformed Authorization header"
        access, date, region, signed, sig = m.groups()
        if access != ARGS.access_key:
            return "InvalidAccessKeyId"
        if region != ARGS.region:
            return f"wrong region {region}"
        amz_date = self.headers.get("x-amz-date", "")
        if not amz_date.startswith(date):
            return "credential date does not match x-amz-date"
        names = signed.split(";")
        for required in ("host", "x-amz-content-sha256", "x-amz-date"):
            if required not in names:
                return f"{required} not signed"
        headers = {}
        for n in names:
            if self.headers.get(n) is None:
                return f"signed header {n} missing"
            headers[n] = self.headers.get(n)
        req = AWSRequest(method=self.command, url=f"http://{self.headers['Host']}{self.path}",
                         headers=headers, data=body)
        req.context["timestamp"] = amz_date
        signer = S3SigV4Auth(Credentials(ARGS.access_key, ARGS.secret_key), "s3", ARGS.region)
        canonical = signer.canonical_request(req)
        expected = signer.signature(signer.string_to_sign(req, canonical), req)
        if expected != sig:
            return "SignatureDoesNotMatch"
        return None

    def do_PUT(self):
        global put_count
        length = int(self.headers.get("Content-Length", "-1"))
        if length < 0 or self.headers.get("Transfer-Encoding"):
            return self.reply(411, xml_error("MissingContentLength", "length required"))
        body = self.rfile.read(length)

        problem = self.check_signature(body)
        if problem:
            code = "InvalidAccessKeyId" if problem == "InvalidAccessKeyId" else "SignatureDoesNotMatch"
            return self.reply(403, xml_error(code, problem))
        if hashlib.sha256(body).hexdigest() != self.headers["x-amz-content-sha256"]:
            return self.reply(400, xml_error("XAmzContentSHA256Mismatch", "sha256 mismatch"))
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        if self.headers.get("Content-MD5") != md5:
            return self.reply(400, xml_error("BadDigest", "md5 mismatch"))

        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        bucket, _, key = path.lstrip("/").partition("/")
        if bucket != ARGS.bucket:
            return self.reply(404, xml_error("NoSuchBucket", bucket))
        if not key or ".." in key.split("/") or key.startswith("/"):
            return self.reply(400, xml_error("InvalidArgument", "bad key"))

        with lock:
            put_count += 1
            n = put_count
        if n <= ARGS.fail_first:
            return self.reply(500, xml_error("InternalError", "injected failure"))
        if ARGS.reject_substr and ARGS.reject_substr in key:
            return self.reply(400, xml_error("InvalidArgument", "injected rejection"))

        if ARGS.mutate_substr and ARGS.mutate_substr in key and key not in mutated:
            mutated.add(key)
            self.mutate(key)

        dest = os.path.join(ARGS.store, key)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(body)
        meta = {
            "content-type": self.headers.get("Content-Type"),
            "content-encoding": self.headers.get("Content-Encoding"),
        }
        meta_path = os.path.join(ARGS.store, ".meta", key + ".json")
        os.makedirs(os.path.dirname(meta_path), exist_ok=True)
        with open(meta_path, "w") as f:
            json.dump(meta, f)
        self.reply(200, b"", {"ETag": '"%s"' % hashlib.md5(body).hexdigest()})

    def mutate(self, key):
        local = os.path.join(ARGS.mutate_root, key)
        if ARGS.mutate_mode == "atomic":
            part = local + ".filepart"
            with open(part, "wb") as f:
                f.write(b"re-rendered by bluemap")
            os.replace(part, local)
        elif ARGS.mutate_mode == "inplace":
            with open(local, "r+b") as f:
                data = f.read()
                f.seek(0)
                f.write(bytes(b ^ 0xFF for b in data))
            os.utime(local, ns=(time.time_ns(), time.time_ns()))
        elif ARGS.mutate_mode == "delete":
            os.unlink(local)

    def do_GET(self):
        problem = self.check_signature(b"")
        if problem:
            code = "InvalidAccessKeyId" if problem == "InvalidAccessKeyId" else "SignatureDoesNotMatch"
            return self.reply(403, xml_error(code, problem))
        if self.headers["x-amz-content-sha256"] != hashlib.sha256(b"").hexdigest():
            return self.reply(400, xml_error("XAmzContentSHA256Mismatch", "sha256 mismatch"))
        parts = urllib.parse.urlsplit(self.path)
        bucket = urllib.parse.unquote(parts.path).strip("/")
        if bucket != ARGS.bucket:
            return self.reply(404, xml_error("NoSuchBucket", bucket))
        q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        if q.get("list-type") != ["2"]:
            return self.reply(400, xml_error("InvalidArgument", "only ListObjectsV2"))
        if ARGS.list_status:
            return self.reply(ARGS.list_status, xml_error("InternalError" if ARGS.list_status >= 500
                                                          else "AccessDenied", "injected"))
        page = min(int(q.get("max-keys", ["1000"])[0]), ARGS.page_size)
        objs = []
        for dirpath, dirnames, files in os.walk(ARGS.store):
            dirnames[:] = [d for d in dirnames if not (dirpath == ARGS.store and d == ".meta")]
            for f in files:
                full = os.path.join(dirpath, f)
                objs.append((os.path.relpath(full, ARGS.store), os.path.getsize(full)))
        objs.sort()
        start = 0
        if "continuation-token" in q:
            token = q["continuation-token"][0]
            last = base64.b64decode(token[len("t+/"):]).decode()
            start = next((i for i, (k, _) in enumerate(objs) if k > last), len(objs))
        chunk = objs[start:start + page]
        truncated = start + page < len(objs)
        out = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
               f"<Name>{ARGS.bucket}</Name><KeyCount>{len(chunk)}</KeyCount>",
               f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"]
        for k, size in chunk:
            out.append(f"<Contents><Key>{xml_escape(k)}</Key><Size>{size}</Size>"
                       "<StorageClass>STANDARD</StorageClass></Contents>")
        if truncated:
            token = "t+/" + base64.b64encode(chunk[-1][0].encode()).decode()
            out.append(f"<NextContinuationToken>{xml_escape(token)}</NextContinuationToken>")
        out.append("</ListBucketResult>")
        self.reply(200, "".join(out).encode(), {"Content-Type": "application/xml"})


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("--port-file", required=True)
    p.add_argument("--store", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--access-key", default="test-access-key")
    p.add_argument("--secret-key", default="test-secret-key")
    p.add_argument("--region", default="auto")
    p.add_argument("--bucket", default="tiles")
    p.add_argument("--fail-first", type=int, default=0)
    p.add_argument("--reject-substr")
    p.add_argument("--mutate-substr")
    p.add_argument("--mutate-root")
    p.add_argument("--mutate-mode", choices=["atomic", "inplace", "delete"], default="atomic")
    p.add_argument("--list-status", type=int, default=0)
    p.add_argument("--page-size", type=int, default=1000)
    ARGS = p.parse_args()
    os.makedirs(ARGS.store, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(ARGS.port_file + ".tmp", "w") as f:
        f.write(str(srv.server_address[1]))
    os.replace(ARGS.port_file + ".tmp", ARGS.port_file)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())

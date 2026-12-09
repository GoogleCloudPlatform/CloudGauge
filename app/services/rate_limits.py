# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Counts the HTTP 429 answers this process receives from Google Cloud APIs, by API host (v20.1).

A rate-limited call is retried where the code expects one (``app.utils.call_api_with_backoff``,
the REST helpers of the SCC and Service Health checks) and otherwise reported as a project not
checked; nothing recorded how often it happened or which API said it. A shard of the sharded scan
(``app.fanout``) now writes the 429 answers it saw into its marker (``rate_limited``) and its
finishing log line, so that a large organization's scan can be read for the APIs that push back —
the input the scope-shard work needs (``docs/architecture.md``, *The scope shard*).

The count is taken where the answer arrives, once per answer, whatever the caller then does with it:

- Discovery clients: :class:`CountingHttpRequest`, the ``requestBuilder`` of every ``discovery.build``
  (``app.services.gcp``), counts a 429 before raising it.
- gRPC clients (Asset Inventory, Recommender, OS Config): :func:`intercept_channel` counts a
  ``RESOURCE_EXHAUSTED`` status on the client's channel (``app.services.user_agent.grpc_transport``).
- The plain ``requests`` calls (Service Health, SCC): :func:`note_response` on the answer's status.
- The synthetic provider (``app.synthetic``) counts the 429s it injects under the same kind of name.

Not counted: the ``google-cloud-storage`` client's own calls (a scanned project's bucket listings),
which offer no such hook.

The counter is process-wide: a Cloud Run worker instance serves up to four shards at a time
(``--concurrency=4``), so a shard's figure is its instance's over the shard's lifetime, and shards
that overlapped on one instance each report the answers the other provoked.
"""
import collections
import threading
from urllib.parse import urlsplit

import grpc
from googleapiclient import http as google_http
from googleapiclient.errors import HttpError

UNKNOWN = "unknown"

_lock = threading.Lock()
_counts = collections.Counter()  # API host -> 429 answers seen by this process


def service_of_url(url):
    """The host of ``url`` (``https://compute.googleapis.com/compute/v1/...`` → ``compute.googleapis.com``); ``"unknown"`` without one."""
    return urlsplit(str(url or "")).hostname or UNKNOWN


def note(service):
    """Counts one 429 answer from ``service``, an API host such as ``cloudasset.googleapis.com``."""
    with _lock:
        _counts[str(service or UNKNOWN)] += 1


def note_response(status, url):
    """Counts the answer to ``url`` when its ``status`` is 429 (the plain ``requests`` calls)."""
    if status == 429:
        note(service_of_url(url))


def snapshot():
    """``{service: count}`` so far in this process — a copy, to pass to :func:`since` later."""
    with _lock:
        return dict(_counts)


def since(before):
    """The 429 answers counted after ``before`` (an earlier :func:`snapshot`): ``{service: count}``, sorted by service, none left out."""
    after = snapshot()
    return {service: after[service] - before.get(service, 0) for service in sorted(after) if after[service] > before.get(service, 0)}


def reset():
    """Forgets every count (tests)."""
    with _lock:
        _counts.clear()


class CountingHttpRequest(google_http.HttpRequest):
    """``requestBuilder=`` for ``discovery.build``: the library's ``HttpRequest``, counting a 429 answer before raising it."""

    def execute(self, http=None, num_retries=0):
        try:
            return super().execute(http=http, num_retries=num_retries)
        except HttpError as error:
            if getattr(error.resp, "status", None) == 429:
                note(service_of_url(self.uri))
            raise


class _Interceptor(grpc.UnaryUnaryClientInterceptor):
    """Counts the ``RESOURCE_EXHAUSTED`` (HTTP 429) answers of a gRPC channel under the service's host."""

    def __init__(self, service):
        self.service = service

    def intercept_unary_unary(self, continuation, client_call_details, request):
        outcome = continuation(client_call_details, request)
        if outcome.code() == grpc.StatusCode.RESOURCE_EXHAUSTED:
            note(self.service)
        return outcome


def intercept_channel(channel, host):
    """``channel`` with the counting interceptor on it; ``host`` (``cloudasset.googleapis.com:443``) names the service."""
    return grpc.intercept_channel(channel, _Interceptor(str(host).split(":")[0]))

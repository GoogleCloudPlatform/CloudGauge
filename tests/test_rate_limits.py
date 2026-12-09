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
"""The 429 counter (v20.1): counted once per answer, at the transport, under the API's host."""
import threading
from types import SimpleNamespace

import grpc
import httplib2
import pytest
from googleapiclient.errors import HttpError

from app.services import gcp, rate_limits, user_agent
from app.synthetic import SyntheticGcp
from app.synthetic.provider import _service_host


@pytest.fixture(autouse=True)
def clean_counter():
    rate_limits.reset()
    yield
    rate_limits.reset()


def test_the_counter_is_keyed_by_host_and_reports_deltas():
    assert rate_limits.snapshot() == {} and rate_limits.since({}) == {}
    before = rate_limits.snapshot()
    rate_limits.note('compute.googleapis.com')
    rate_limits.note('compute.googleapis.com')
    rate_limits.note('cloudasset.googleapis.com')
    rate_limits.note('')  # a host the hook could not name
    assert rate_limits.snapshot() == {'compute.googleapis.com': 2, 'cloudasset.googleapis.com': 1, 'unknown': 1}
    middle = rate_limits.snapshot()
    rate_limits.note('compute.googleapis.com')
    assert rate_limits.since(before) == {'cloudasset.googleapis.com': 1, 'compute.googleapis.com': 3, 'unknown': 1}  # sorted by host
    assert rate_limits.since(middle) == {'compute.googleapis.com': 1}  # hosts with nothing new are left out
    assert middle == {'compute.googleapis.com': 2, 'cloudasset.googleapis.com': 1, 'unknown': 1}  # a snapshot is a copy
    rate_limits.reset()
    assert rate_limits.snapshot() == {}


def test_the_counter_is_safe_to_share_between_threads():
    threads = [threading.Thread(target=lambda: [rate_limits.note('iam.googleapis.com') for _ in range(500)]) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert rate_limits.snapshot() == {'iam.googleapis.com': 4000}


def test_the_host_of_a_url():
    assert rate_limits.service_of_url('https://compute.googleapis.com/compute/v1/projects/p/global/firewalls?alt=json') == 'compute.googleapis.com'
    assert rate_limits.service_of_url('https://servicehealth.googleapis.com/v1/projects/p/locations/global/events') == 'servicehealth.googleapis.com'
    assert rate_limits.service_of_url('') == 'unknown' and rate_limits.service_of_url(None) == 'unknown' and rate_limits.service_of_url('not a url') == 'unknown'
    rate_limits.note_response(429, 'https://securitycenter.googleapis.com/v1/organizations/1/sources/-/findings')
    rate_limits.note_response(200, 'https://securitycenter.googleapis.com/v1/organizations/1/sources/-/findings')
    rate_limits.note_response(403, 'https://servicehealth.googleapis.com/v1/x')
    assert rate_limits.snapshot() == {'securitycenter.googleapis.com': 1}


# --- Discovery clients: the request builder ---

class FakeHttp:
    """An ``httplib2.Http`` that answers with the given statuses, in order."""

    def __init__(self, *statuses):
        self.statuses = list(statuses)

    def request(self, uri, method='GET', body=None, headers=None, **kwargs):
        status = self.statuses.pop(0)
        return httplib2.Response({'status': status, 'reason': 'x'}), b'{"ok": true}' if status == 200 else b'{"error": {"code": %d}}' % status


def request(http, uri='https://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy?alt=json'):
    return rate_limits.CountingHttpRequest(http, lambda resp, content: content, uri, method='POST', body='{}', headers={}, methodId='x')


def test_the_request_builder_counts_a_429_before_raising_it():
    assert request(FakeHttp(200)).execute() == b'{"ok": true}'
    with pytest.raises(HttpError) as raised:
        request(FakeHttp(429)).execute()
    assert raised.value.resp.status == 429
    with pytest.raises(HttpError):
        request(FakeHttp(403)).execute()  # another error: not a rate limit
    with pytest.raises(HttpError):
        request(FakeHttp(429), uri='https://compute.googleapis.com/compute/v1/projects/p/aggregated/instances').execute()
    assert rate_limits.snapshot() == {'cloudresourcemanager.googleapis.com': 1, 'compute.googleapis.com': 1}


def test_the_real_provider_builds_every_discovery_client_with_the_request_builder(monkeypatch):
    built = []
    monkeypatch.setattr(gcp.discovery, 'build', lambda *args, **kwargs: built.append((args, kwargs)))
    monkeypatch.setattr(user_agent, 'authorized_http', lambda credentials: 'http' if credentials is not None else None)
    provider = gcp.RealGcp()
    provider.api_build('compute', 'v1', credentials=object())
    provider.api_build('run', 'v1')
    assert [kwargs.get('requestBuilder') for _, kwargs in built] == [rate_limits.CountingHttpRequest] * 2
    assert built[0][1]['http'] == 'http' and 'credentials' not in built[0][1] and 'http' not in built[1][1]


# --- gRPC clients: the channel interceptor ---

class Outcome:
    def __init__(self, code):
        self._code = code

    def code(self):
        return self._code


def test_the_interceptor_counts_resource_exhausted_answers():
    interceptor = rate_limits._Interceptor('cloudasset.googleapis.com')
    seen = []

    def continuation(details, request):
        seen.append((details, request))
        return Outcome(grpc.StatusCode.RESOURCE_EXHAUSTED if request == 'limited' else grpc.StatusCode.OK)
    assert interceptor.intercept_unary_unary(continuation, 'details', 'fine').code() == grpc.StatusCode.OK
    assert interceptor.intercept_unary_unary(continuation, 'details', 'limited').code() == grpc.StatusCode.RESOURCE_EXHAUSTED
    interceptor.intercept_unary_unary(continuation, 'details', 'limited')
    assert seen == [('details', 'fine'), ('details', 'limited'), ('details', 'limited')]  # the call goes through untouched
    assert rate_limits.snapshot() == {'cloudasset.googleapis.com': 2}


def test_intercept_channel_wraps_a_channel_under_the_hosts_name():
    channel = grpc.insecure_channel('localhost:1')
    try:
        intercepted = rate_limits.intercept_channel(channel, 'recommender.googleapis.com:443')
        assert isinstance(intercepted, grpc.Channel) and intercepted is not channel
        assert intercepted._interceptor.service == 'recommender.googleapis.com'  # the port stripped
    finally:
        channel.close()


def test_the_grpc_transport_factory_intercepts_the_channel_with_or_without_attribution(monkeypatch):
    made = {}

    class FakeTransport:
        def __init__(self, channel=None, **kwargs):
            made['channel'] = channel('cloudasset.googleapis.com:443', credentials='c', options=[('grpc.max_send_message_length', -1)])

        @staticmethod
        def create_channel(host, **kwargs):
            made['created'] = (host, kwargs)
            return grpc.insecure_channel('localhost:1')
    for enabled in (True, False):
        monkeypatch.setattr(user_agent, 'attribution_enabled', lambda enabled=enabled: enabled)
        user_agent.grpc_transport(FakeTransport)(credentials='c')
        host, kwargs = made['created']
        agent = [option for option in kwargs['options'] if option[0] == 'grpc.primary_user_agent']
        assert host == 'cloudasset.googleapis.com:443' and kwargs['credentials'] == 'c' and kwargs['options'][0] == ('grpc.max_send_message_length', -1)
        assert (agent == [('grpc.primary_user_agent', user_agent.USER_AGENT)]) is enabled  # the identifier only with attribution on
        assert made['channel']._interceptor.service == 'cloudasset.googleapis.com'  # the counter either way
        made['channel'].close()


# --- the plain requests call, and the synthetic provider ---

def test_the_real_providers_http_get_counts_a_429_answer(monkeypatch):
    answers = iter([429, 200, 429])
    monkeypatch.setattr(gcp.requests, 'get', lambda url, **kwargs: SimpleNamespace(status_code=next(answers), url=url))
    provider = gcp.RealGcp()
    for url in ('https://servicehealth.googleapis.com/v1/projects/p/locations/global/events',
                'https://servicehealth.googleapis.com/v1/projects/q/locations/global/events',
                'https://securitycenter.googleapis.com/v1/organizations/1/sources/-/findings'):
        assert provider.http_get(url, timeout=30).status_code in (200, 429)
    assert rate_limits.snapshot() == {'securitycenter.googleapis.com': 1, 'servicehealth.googleapis.com': 1}


def test_the_synthetic_provider_counts_the_429s_it_injects_under_the_real_hosts():
    assert (_service_host('compute'), _service_host('asset'), _service_host('cloudresourcemanager')) == (
        'compute.googleapis.com', 'cloudasset.googleapis.com', 'cloudresourcemanager.googleapis.com')
    assert (_service_host('policy_table'), _service_host('http')) == ('policy_table', 'http')  # not Google APIs
    provider = SyntheticGcp(3, latency_ms=0, error_rate=1.0, denied_fraction=0)
    for api, style in (('compute', 'http'), ('asset', 'grpc'), ('compute', 'http')):
        with pytest.raises(Exception):
            provider.call(api, 'list', project_id=provider.world.project_id(0), style=style)
    assert rate_limits.snapshot() == {'cloudasset.googleapis.com': 1, 'compute.googleapis.com': 2}
    assert provider.metrics.snapshot()['errors'] == {'compute:429': 2, 'asset:429': 1}  # the harness's own count agrees

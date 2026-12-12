import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import backend as backend_module
from backend import app, hash_password, issue_session, _supabase_access_token_expiry, apply_optional_ai_layer, send_family_invitation_email
from storage import create_user
from uuid import uuid4

client = TestClient(app)


def account(role='Parent', email=None):
    email = email or f'test-{uuid4().hex}@example.test'
    password_hash, salt = hash_password('test-only-placeholder-password')
    user_id = f'test-{uuid4()}'
    create_user(email, 'Test User', role, password_hash, salt, user_id)
    return {'Authorization': f'Bearer {issue_session(user_id)}'}


def auth_headers():
    return account()


def test_health():
    response = client.get('/api/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['x-content-type-options'] == 'nosniff'


def test_validation_errors_never_echo_private_request_content():
    private_text = 'private-marker-' + ('do-not-echo-' * 1000)
    response = client.post('/api/scans', json={'text': private_text, 'media_type': 'text'}, headers=auth_headers())
    assert response.status_code == 422
    assert 'private-marker' not in response.text


def test_digital_arrest_detection():
    text = 'CBI cyber police is arresting you. Stay on video call and transfer money immediately.'
    response = client.post('/api/scans', json={'text': text, 'media_type': 'text'}, headers=auth_headers())
    data = response.json()
    assert data['risk_level'] == 'Dangerous'
    assert data['risk_score'] >= 65
    assert 'Threat of arrest' in data['red_flags']


def test_normal_payment_is_safe():
    response = client.post('/api/upi/check', json={'value': 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450'}, headers=auth_headers())
    data = response.json()
    assert data['risk_level'] == 'Safe'
    assert data['upi_id'] == 'sharma.kirana@upi'
    assert data['amount'] == '450'


def test_duplicate_report_is_counted_not_duplicated():
    headers = auth_headers()
    first = client.post('/api/reports', json={'kind': 'upi', 'value': 'duplicate@upi'}, headers=headers)
    second = client.post('/api/reports', json={'kind': 'upi', 'value': 'duplicate@upi'}, headers=headers)
    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()['count'] == 2


def test_native_account_registration_and_login():
    email = f'native-auth-{uuid4().hex}@example.test'
    password = 'SecureTest!Password842'
    registered = client.post('/api/auth/register', json={
        'email': email,
        'name': 'Native Test Account',
        'password': password,
        'role': 'Guardian',
    })
    assert registered.status_code == 200
    assert registered.json()['user']['role'] == 'Guardian'
    assert 'password' not in registered.json()['user']
    assert client.get('/api/me', headers={'Authorization': f"Bearer {registered.json()['token']}"}).status_code == 200

    duplicate = client.post('/api/auth/register', json={
        'email': email,
        'name': 'Duplicate Account',
        'password': password,
        'role': 'Parent',
    })
    assert duplicate.status_code == 409

    logged_in = client.post('/api/auth/login', json={'email': email, 'password': password})
    assert logged_in.status_code == 200
    assert logged_in.json()['user']['email'] == email
    assert client.post('/api/auth/login', json={'email': email, 'password': 'incorrect-password'}).status_code == 401


def test_session_logout_revokes_api_access():
    headers = auth_headers()
    assert client.get('/api/history', headers=headers).status_code == 200
    assert client.post('/api/auth/logout', headers=headers).status_code == 200
    assert client.get('/api/history', headers=headers).status_code == 401


def test_supabase_exchange_is_bound_to_provider_user_id(monkeypatch):
    email = f'auth-{uuid4().hex}@example.test'
    provider_id = str(uuid4())
    password_hash, salt = hash_password('test-only-placeholder-password')
    legacy_id = f'test-{uuid4()}'
    create_user(email, 'Legacy User', 'Parent', password_hash, salt, legacy_id)
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_ANON_KEY', 'public-anon-test-key')

    class ProviderResponse:
        def raise_for_status(self):
            return None

        @staticmethod
        def json():
            return {'id': provider_id, 'email': email, 'user_metadata': {'name': 'Verified User', 'role': 'Guardian'}}

    monkeypatch.setattr(backend_module.httpx, 'get', lambda *args, **kwargs: ProviderResponse())
    response = client.post('/api/auth/supabase', json={'access_token': 'x' * 40})
    assert response.status_code == 409
    assert 'link it safely' in response.json()['detail']


def test_supabase_exchange_uses_the_matching_provider_identity(monkeypatch):
    email = f'provider-{uuid4().hex}@example.test'
    provider_id = str(uuid4())
    password_hash, salt = hash_password('test-only-placeholder-password')
    create_user(email, 'Provider User', 'Guardian', password_hash, salt, f'supabase-{provider_id}')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_ANON_KEY', 'public-anon-test-key')

    class ProviderResponse:
        def raise_for_status(self):
            return None

        @staticmethod
        def json():
            return {'id': provider_id, 'email': email, 'user_metadata': {'name': 'Provider User', 'role': 'Guardian'}}

    monkeypatch.setattr(backend_module.httpx, 'get', lambda *args, **kwargs: ProviderResponse())
    response = client.post('/api/auth/supabase', json={'access_token': 'x' * 40})
    assert response.status_code == 200
    assert response.json()['user']['id'] == f'supabase-{provider_id}'
    assert client.get('/api/history', headers={'Authorization': f"Bearer {response.json()['token']}"}).status_code == 200


def test_family_invitation_is_pending():
    response = client.post('/api/family/invitations', json={'name': 'Guardian', 'email': f'guardian-{uuid4().hex}@example.test'}, headers=auth_headers())
    assert response.status_code == 200
    assert response.json()['status'] == 'Pending'
    assert response.json()['invite_token']


def test_family_link_fan_outs_alerts_to_connected_account():
    owner_headers = auth_headers()
    guardian_email = f'linked-{uuid4().hex}@example.test'
    invitation = client.post('/api/family/invitations', json={'name': 'Linked Guardian', 'email': guardian_email}, headers=owner_headers).json()
    guardian_headers = account('Guardian', guardian_email)
    accepted = client.post('/api/family/invitations/accept', json={'token': invitation['invite_token']}, headers=guardian_headers)
    assert accepted.status_code == 200
    assert accepted.json()['status'] == 'Connected'
    alert = client.post('/api/alerts', json={'title': 'High-risk test alert', 'detail': 'Review this safety event.', 'severity': 'high'}, headers=owner_headers)
    assert alert.status_code == 200
    assert alert.json()['recipients'] == 2
    guardian_alerts = client.get('/api/alerts', headers=guardian_headers).json()['alerts']
    assert any(item['title'] == 'Family safety check-in' for item in guardian_alerts)
    assert all('Review this safety event.' not in item['explanation'] for item in guardian_alerts)


def test_high_risk_scan_automatically_creates_privacy_preserving_family_alert():
    owner_headers = auth_headers()
    guardian_email = f'auto-alert-{uuid4().hex}@example.test'
    invitation = client.post('/api/family/invitations', json={'name': 'Linked Guardian', 'email': guardian_email}, headers=owner_headers).json()
    guardian_headers = account('Guardian', guardian_email)
    assert client.post('/api/family/invitations/accept', json={'token': invitation['invite_token']}, headers=guardian_headers).status_code == 200

    raw_message = 'CBI police is arresting you. Stay on video call and transfer money immediately. private-original-marker'
    scan = client.post('/api/scans', json={'text': raw_message, 'media_type': 'text'}, headers=owner_headers)
    alerts = client.get('/api/alerts', headers=guardian_headers).json()['alerts']

    assert scan.status_code == 200
    assert any(alert['severity'] == 'high' for alert in alerts)
    assert raw_message not in str(alerts)


def test_family_invite_reject_and_revoke_are_authorized():
    owner_headers = auth_headers()
    pending_email = f'reject-{uuid4().hex}@example.test'
    pending = client.post('/api/family/invitations', json={'name': 'Invitee', 'email': pending_email}, headers=owner_headers).json()
    invitee_headers = account('Guardian', pending_email)
    rejected = client.post('/api/family/invitations/reject', json={'token': pending['invite_token']}, headers=invitee_headers)
    assert rejected.status_code == 200
    assert client.post('/api/family/invitations/accept', json={'token': pending['invite_token']}, headers=invitee_headers).status_code == 400

    revoke_email = f'revoke-{uuid4().hex}@example.test'
    revoke = client.post('/api/family/invitations', json={'name': 'Invitee', 'email': revoke_email}, headers=owner_headers).json()
    assert client.delete(f"/api/family/{revoke['id']}", headers=invitee_headers).status_code == 404
    assert client.delete(f"/api/family/{revoke['id']}", headers=owner_headers).status_code == 200
    assert client.post('/api/family/invitations/accept', json={'token': revoke['invite_token']}, headers=invitee_headers).status_code == 400


def test_alert_read_state_and_history_deletion_are_account_scoped():
    owner_headers = auth_headers()
    other_headers = auth_headers()
    created = client.post('/api/alerts', json={'title': 'Family safety check-in', 'request_id': str(uuid4())}, headers=owner_headers)
    alert = client.get('/api/alerts', headers=owner_headers).json()['alerts'][0]
    assert created.status_code == 200
    assert alert['is_read'] is False
    assert client.patch(f"/api/alerts/{alert['id']}/read", json={'is_read': True}, headers=owner_headers).json()['is_read'] is True
    assert client.patch(f"/api/alerts/{alert['id']}/read", json={'is_read': True}, headers=other_headers).status_code == 404
    assert client.delete(f"/api/history/{alert['id']}", headers=other_headers).status_code == 404
    assert client.delete(f"/api/history/{alert['id']}", headers=owner_headers).status_code == 200


def test_alert_retry_with_same_request_id_is_idempotent_and_does_not_store_private_details():
    headers = auth_headers()
    request_id = str(uuid4())
    private_text = 'OTP 123456 and UPI PIN 9876 must not appear in this alert'
    for _ in range(2):
        response = client.post('/api/alerts', json={'title': 'Family safety check-in', 'detail': private_text, 'request_id': request_id}, headers=headers)
        assert response.status_code == 200
    alerts = client.get('/api/alerts', headers=headers).json()['alerts']
    assert sum(alert['title'] == 'Family safety check-in' and 'OTP 123456' not in alert['explanation'] for alert in alerts) == 1


def test_high_risk_upi_check_creates_alert_for_sender_and_connected_guardian():
    owner_headers = auth_headers()
    guardian_email = f'upi-alert-{uuid4().hex}@example.test'
    invite = client.post('/api/family/invitations', json={'name': 'Guardian', 'email': guardian_email}, headers=owner_headers).json()
    guardian_headers = account('Guardian', guardian_email)
    assert client.post('/api/family/invitations/accept', json={'token': invite['invite_token']}, headers=guardian_headers).status_code == 200
    payment = client.post('/api/upi/check', json={'value': 'upi://pay?pa=unknown%40upi&pn=Unknown&am=50000&tn=urgent%20refund%20fee', 'recipient_familiar': False}, headers=owner_headers)
    assert payment.status_code == 200
    assert any('High-risk payment check' == alert['title'] for alert in client.get('/api/alerts', headers=owner_headers).json()['alerts'])
    assert any('High-risk payment check' == alert['title'] for alert in client.get('/api/alerts', headers=guardian_headers).json()['alerts'])


def test_upi_payment_description_detects_urgent_refund_context():
    response = client.post('/api/upi/check', json={'value': 'upi://pay?pa=merchant%40upi&pn=Merchant&am=500&tn=urgent%20refund%20processing%20fee'}, headers=auth_headers())
    assert response.status_code == 200
    assert 'Payment context contains common scam pretexts' in response.json()['red_flags']
    assert 'Urgent payment pressure in the payment description' in response.json()['red_flags']


def test_fake_kyc_and_otp_patterns_are_flagged():
    kyc = client.post('/api/scans', json={
        'text': 'Your bank KYC will expire today. Update it now or your account will be blocked.',
        'media_type': 'text',
    }, headers=auth_headers()).json()
    otp = client.post('/api/scans', json={
        'text': 'Share your OTP with customer support to receive your refund.',
        'media_type': 'text',
    }, headers=auth_headers()).json()
    assert kyc['risk_level'] in {'Suspicious', 'Dangerous'}
    assert 'KYC or account-blocking pressure' in kyc['red_flags']
    assert 'Request to disclose a one-time code' in otp['red_flags']


def test_electricity_bill_link_flags_disconnect_and_payment_context():
    response = client.post('/api/scans', json={
        'text': 'Electricity bill overdue. Disconnect today unless you pay at https://electricity.example/pay',
        'media_type': 'text',
    }, headers=auth_headers())
    data = response.json()
    assert data['risk_level'] == 'Dangerous'
    assert 'Threatened service disconnection' in data['red_flags']
    assert 'Unverified link included in the message' in data['red_flags']


def test_upi_check_does_not_invent_a_community_reputation_signal():
    response = client.post('/api/upi/check', json={
        'value': 'upi://pay?pa=unknown@upi&pn=Unknown&am=50000',
        'recipient_familiar': False,
        'community_reported': True,
    }, headers=auth_headers())
    data = response.json()
    assert data['risk_level'] == 'Suspicious'
    assert 'community_reported' not in data
    assert all('community' not in flag.lower() for flag in data['red_flags'])


def test_image_analysis_accepts_ocr_text_without_storing_the_image():
    response = client.post('/api/scans', json={'text': 'screenshot text', 'media_type': 'image'}, headers=auth_headers())
    assert response.status_code == 200
    assert 'Explainable' in response.json()['analysis_mode']


def test_scan_history_persists_summary_without_raw_message():
    raw_message = 'Urgent transfer now; account verification marker-private-content https://private.example/token?otp=123456'
    headers = auth_headers()
    scan = client.post('/api/scans', json={'text': raw_message, 'media_type': 'text'}, headers=headers)
    history = client.get('/api/history', headers=headers).json()['events']
    analytics = client.get('/api/analytics', headers=headers).json()

    assert scan.status_code == 200
    assert history[0]['event_type'] == 'message'
    assert history[0]['risk_score'] == scan.json()['risk_score']
    assert raw_message not in str(history)
    assert 'private.example' not in str(history)
    assert '123456' not in str(history)
    assert analytics['total_scans'] == analytics['dangerous'] + analytics['suspicious'] + analytics['safe']


def test_ordinary_word_containing_now_does_not_trigger_urgency():
    response = client.post('/api/scans', json={
        'text': 'I know how to pay this normal bill.',
        'media_type': 'text',
    }, headers=auth_headers())
    data = response.json()
    assert data['risk_level'] == 'Safe'
    assert 'Urgent payment or transfer pressure' not in data['red_flags']


def test_private_scan_route_rejects_anonymous_requests():
    response = client.post('/api/scans', json={'text': 'ordinary test message', 'media_type': 'text'})
    assert response.status_code == 401


def test_persisted_history_is_scoped_to_authenticated_user():
    first_user = auth_headers()
    second_user = auth_headers()
    client.post('/api/scans', json={
        'text': 'Lottery prize winner pay a fee immediately',
        'media_type': 'text',
    }, headers=first_user)
    client.post('/api/scans', json={
        'text': 'I received a message about a public library schedule.',
        'media_type': 'text',
    }, headers=second_user)

    first_history = client.get('/api/history', headers=first_user).json()['events']
    second_history = client.get('/api/history', headers=second_user).json()['events']
    assert first_history
    assert second_history
    assert {event['id'] for event in first_history}.isdisjoint({event['id'] for event in second_history})
    assert all('owner_id' not in event for event in first_history + second_history)


def test_community_reports_are_private_to_authenticated_user():
    first_user = auth_headers()
    second_user = auth_headers()
    submitted = client.post('/api/reports', json={'kind': 'upi', 'value': 'sample@upi'}, headers=first_user)
    first_reports = client.get('/api/reports', headers=first_user).json()['reports']
    second_reports = client.get('/api/reports', headers=second_user).json()['reports']
    assert submitted.status_code == 200
    assert any(report['value'] == 'sample@upi' for report in first_reports)
    assert all(report['value'] != 'sample@upi' for report in second_reports)


def test_url_check_persists_findings_without_raw_url():
    headers = auth_headers()
    submitted_url = 'http://203.0.113.42/login?redirect=https://bank.example&otp=123456'
    response = client.post('/api/urls/check', json={'value': submitted_url}, headers=headers)
    history = client.get('/api/history', headers=headers).json()['events']
    assert response.status_code == 200
    assert response.json()['risk_tier'] in {'Medium', 'High', 'Critical'}
    assert any(item['code'] == 'ip-host' for item in response.json()['findings'])
    assert history[0]['event_type'] == 'url'
    assert submitted_url not in str(history)


def test_logout_revokes_session():
    headers = auth_headers()
    logout_response = client.post('/api/auth/logout', headers=headers)
    history_response = client.get('/api/history', headers=headers)
    assert logout_response.status_code == 200
    assert history_response.status_code == 401


def test_website_scan_requires_authorization_checkbox():
    response = client.post('/api/website/scan', json={'url': 'https://example.com', 'authorized_to_test': False}, headers=auth_headers())
    assert response.status_code == 400
    assert 'authorization' in response.json()['detail'].lower()


def test_website_scan_blocks_ssrf_targets():
    headers = auth_headers()
    blocked_targets = [
        'http://127.0.0.1/',
        'http://localhost/admin',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/',
        'http://192.168.1.10/',
        'http://172.16.0.5/',
        'http://metadata.google.internal/',
        'http://[::1]/',
        'http://[::ffff:127.0.0.1]/',
        'http://example.com:22/',
        'file:///etc/passwd',
        'http://user:pass@example.com/',
    ]
    for target in blocked_targets:
        res = client.post('/api/website/scan', json={'url': target, 'authorized_to_test': True}, headers=headers)
        assert res.status_code == 400, f'Expected SSRF block for {target}, got {res.status_code}: {res.text}'


def test_website_scan_blocks_dns_resolving_to_private_ip(monkeypatch):
    import socket
    import website_scanner

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port))]

    monkeypatch.setattr(website_scanner.socket, 'getaddrinfo', fake_getaddrinfo)
    res = client.post('/api/website/scan', json={'url': 'https://rebind.example.com', 'authorized_to_test': True}, headers=auth_headers())
    assert res.status_code == 400
    assert 'restricted' in res.json()['detail'].lower()


def test_website_scan_passive_analysis_and_report_isolation(monkeypatch):
    import httpx
    import socket
    import website_scanner

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port))]

    monkeypatch.setattr(website_scanner.socket, 'getaddrinfo', fake_getaddrinfo)
    monkeypatch.setattr(
        website_scanner,
        '_inspect_tls_sync',
        lambda ip_addr, host, port=443: {
            'tls_checked': True,
            'tls_valid': True,
            'tls_version': 'TLSv1.3',
            'cipher': 'TLS_AES_256_GCM_SHA384 (256-bit)',
            'cert_subject': host,
            'cert_issuer': 'DigiCert Test',
            'cert_expires_at': '2027-06-01T00:00:00+00:00',
            'cert_days_remaining': 120,
            'tls_error': None,
        },
    )

    class FakeStreamResponse:
        def __init__(self, status_code, headers, text, url):
            self.status_code = status_code
            self.headers = httpx.Headers(headers)
            self._text = text
            self.request = httpx.Request('GET', url)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def aiter_bytes(self):
            yield self._text.encode()

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        def stream(self, method, url):
            return FakeStreamResponse(
                200,
                {'Server': 'nginx/1.24.0', 'Set-Cookie': 'sid=secretvalue; Path=/'},
                '<html><body>Hello</body></html>',
                url,
            )

        async def head(self, url):
            return httpx.Response(404)

    monkeypatch.setattr(website_scanner.httpx, 'AsyncClient', FakeAsyncClient)

    owner_headers = auth_headers()
    other_headers = auth_headers()
    res = client.post('/api/website/scan', json={'url': 'https://example.com', 'authorized_to_test': True}, headers=owner_headers)
    assert res.status_code == 200
    data = res.json()
    assert data['https_enabled'] is True
    assert data['tls']['tls_version'] == 'TLSv1.3'
    assert 'strict-transport-security' in data['headers_missing']
    assert 'content-security-policy' in data['headers_missing']
    assert any(f['code'] == 'server-version-disclosure' for f in data['findings'])
    assert 'secretvalue' not in str(data)

    scan_id = data['scan_id']
    report_res = client.get(f'/api/history/{scan_id}', headers=owner_headers)
    assert report_res.status_code == 200
    assert report_res.json()['event']['target_summary'] == 'https://example.com'
    assert len(report_res.json()['event']['remediation']) > 0
    assert 'passive' in report_res.json()['event']['limitations'].lower()

    # Another user must not be able to read this report
    assert client.get(f'/api/history/{scan_id}', headers=other_headers).status_code == 404


def test_phishing_url_typosquatting_and_profile_endpoints():
    headers = auth_headers()
    typo = client.post('/api/urls/check', json={'value': 'https://paytrn-login.example/verify'}, headers=headers)
    assert typo.status_code == 200
    typo_data = typo.json()
    assert typo_data['threat_feed_checked'] is False
    assert typo_data['reputation_provider'] == 'not_configured'
    assert any(f['code'] == 'typosquat-lookalike' for f in typo_data['findings'])

    me = client.get('/api/me', headers=headers)
    assert me.status_code == 200
    role_change = client.patch('/api/profile', json={'name': 'Updated Guardian', 'role': 'Guardian'}, headers=headers)
    assert role_change.status_code == 409
    updated = client.patch('/api/profile', json={'name': 'Updated Guardian', 'role': 'Parent'}, headers=headers)
    assert updated.status_code == 200
    assert updated.json()['user']['name'] == 'Updated Guardian'
    assert updated.json()['user']['role'] == 'Parent'


def test_family_role_is_immutable_after_registration():
    headers = account('Parent')
    response = client.patch('/api/profile', json={'name': 'Changed Role', 'role': 'Guardian'}, headers=headers)
    assert response.status_code == 409


def test_supabase_api_session_expiry_is_bounded_by_verified_token_expiry():
    token_expiry = datetime.now(timezone.utc) + timedelta(minutes=8)
    payload = base64.urlsafe_b64encode(json.dumps({'exp': int(token_expiry.timestamp())}).encode()).decode().rstrip('=')
    expiry = _supabase_access_token_expiry(f'header.{payload}.signature')
    assert 0 < (expiry - datetime.now(timezone.utc)).total_seconds() <= 8 * 60


def test_ai_second_opinion_requires_per_scan_opt_in(monkeypatch):
    monkeypatch.setenv('AI_ANALYSIS_URL', 'https://ai.invalid/v1/chat/completions')
    monkeypatch.setenv('AI_ANALYSIS_API_KEY', 'test-key')
    result = {'risk_score': 70, 'findings': []}
    analyzed = asyncio.run(apply_optional_ai_layer('private message', result.copy()))
    assert analyzed == result


def test_family_invitation_email_is_idempotently_sent_through_resend(monkeypatch):
    monkeypatch.setenv('RESEND_API_KEY', 'test-resend-key')
    monkeypatch.setenv('INVITATION_FROM_EMAIL', 'Rakshak <safety@example.test>')
    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, headers, json):
            captured.update(url=url, headers=headers, payload=json)
            return FakeResponse()

    monkeypatch.setattr(backend_module.httpx, 'AsyncClient', FakeClient)
    status = asyncio.run(send_family_invitation_email('guardian@example.test', 'Guardian', 'Parent', 'one-time-token'))
    assert status == 'email_sent'
    assert captured['url'] == 'https://api.resend.com/emails'
    assert captured['payload']['to'] == ['guardian@example.test']
    assert 'one-time-token' in captured['payload']['text']
    assert captured['headers']['Idempotency-Key']


def test_invitation_response_hides_token_after_email_delivery(monkeypatch):
    async def report_sent(*args, **kwargs):
        return 'email_sent'

    monkeypatch.setattr(backend_module, 'send_family_invitation_email', report_sent)
    response = client.post(
        '/api/family/invitations',
        json={'name': 'Guardian', 'email': f'guardian-{uuid4().hex}@example.test'},
        headers=auth_headers(),
    )
    assert response.status_code == 200
    assert response.json()['delivery_status'] == 'email_sent'
    assert 'invite_token' not in response.json()


def test_rate_limiting_and_security_headers():
    backend_module.reset_rate_limits()
    headers = auth_headers()
    try:
        hit_429 = False
        for _ in range(25):
            r = client.post('/api/website/scan', json={'url': 'https://example.com', 'authorized_to_test': False}, headers=headers)
            assert r.headers['x-permitted-cross-domain-policies'] == 'none'
            assert r.headers['x-frame-options'] == 'DENY'
            if r.status_code == 429:
                hit_429 = True
                assert 'retry-after' in r.headers
                break
        assert hit_429
    finally:
        backend_module.reset_rate_limits()

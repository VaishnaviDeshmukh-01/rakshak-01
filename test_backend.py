from fastapi.testclient import TestClient
import backend as backend_module
from backend import app, hash_password, issue_session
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


def test_api_does_not_expose_a_second_password_authentication_system():
    assert client.post('/api/auth/register', json={'email': 'nobody@example.test', 'password': 'does-not-create-account'}).status_code == 404
    assert client.post('/api/auth/login', json={'email': 'nobody@example.test', 'password': 'does-not-login'}).status_code == 404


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

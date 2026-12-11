from fastapi.testclient import TestClient
from backend import app

client = TestClient(app)


def test_health():
    response = client.get('/api/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'


def test_digital_arrest_detection():
    text = 'CBI cyber police is arresting you. Stay on video call and transfer money immediately.'
    response = client.post('/api/scans', json={'text': text, 'media_type': 'text'})
    data = response.json()
    assert data['risk_level'] == 'Dangerous'
    assert data['risk_score'] >= 65
    assert 'Threat of arrest' in data['red_flags']


def test_normal_payment_is_safe():
    response = client.post('/api/upi/check', json={'value': 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450'})
    data = response.json()
    assert data['risk_level'] == 'Safe'
    assert data['upi_id'] == 'sharma.kirana@upi'
    assert data['amount'] == '450'


def test_duplicate_report_is_counted_not_duplicated():
    first = client.post('/api/reports', json={'kind': 'upi', 'value': 'duplicate@upi'})
    second = client.post('/api/reports', json={'kind': 'upi', 'value': 'duplicate@upi'})
    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()['count'] == 2


def test_registration_login_and_role():
    registration = client.post('/api/auth/register', json={
        'name': 'Asha Sharma',
        'email': 'asha@example.com',
        'password': 'secure-demo-password',
        'role': 'Guardian',
    })
    assert registration.status_code == 200
    body = registration.json()
    assert body['user']['role'] == 'Guardian'
    assert body['token']

    login = client.post('/api/auth/login', json={
        'email': 'asha@example.com',
        'password': 'secure-demo-password',
        'role': 'Guardian',
    })
    assert login.status_code == 200


def test_family_invitation_is_pending():
    response = client.post('/api/family/invitations', json={'name': 'guardian@example.com'})
    assert response.status_code == 200
    assert response.json()['status'] == 'Pending'


def test_fake_kyc_and_otp_patterns_are_flagged():
    kyc = client.post('/api/scans', json={
        'text': 'Your bank KYC will expire today. Update it now or your account will be blocked.',
        'media_type': 'text',
    }).json()
    otp = client.post('/api/scans', json={
        'text': 'Share your OTP with customer support to receive your refund.',
        'media_type': 'text',
    }).json()
    assert kyc['risk_level'] in {'Suspicious', 'Dangerous'}
    assert 'KYC or account-blocking pressure' in kyc['red_flags']
    assert 'Request to disclose a one-time code' in otp['red_flags']


def test_electricity_bill_link_flags_disconnect_and_payment_context():
    response = client.post('/api/scans', json={
        'text': 'Electricity bill overdue. Disconnect today unless you pay at https://electricity.example/pay',
        'media_type': 'text',
    })
    data = response.json()
    assert data['risk_level'] == 'Dangerous'
    assert 'Threatened service disconnection' in data['red_flags']
    assert 'Unverified link included in the message' in data['red_flags']


def test_upi_check_uses_explicit_familiarity_and_community_inputs():
    response = client.post('/api/upi/check', json={
        'value': 'upi://pay?pa=unknown@upi&pn=Unknown&am=50000',
        'recipient_familiar': False,
        'community_reported': True,
    })
    data = response.json()
    assert data['risk_level'] == 'Dangerous'
    assert data['community_reported'] is True
    assert 'This recipient is flagged by community reports' in data['red_flags']


def test_unsupported_image_analysis_is_not_claimed():
    response = client.post('/api/scans', json={'text': 'screenshot text', 'media_type': 'image'})
    assert response.status_code == 422

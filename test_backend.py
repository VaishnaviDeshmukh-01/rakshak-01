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

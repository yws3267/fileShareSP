"""
ca.py - 인증기관 (Certificate Authority)
역할: CA 키쌍 생성 + 사용자 공개키를 X.509 인증서로 서명 발급
"""
import datetime
import os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

CA_KEY_PATH  = os.path.join(os.path.dirname(__file__), "ca_private_key.pem")
CA_CERT_PATH = os.path.join(os.path.dirname(__file__), "ca_cert.pem")


def _generate_ca():
    """CA 키쌍과 자체 서명 인증서 생성 (최초 1회)"""
    # CA 개인키 생성
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # CA 자체 서명 인증서 생성
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "E2E Project CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "E2E Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    # 파일 저장
    with open(CA_KEY_PATH, "wb") as f:
        f.write(ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        ))
    with open(CA_CERT_PATH, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    print("[CA] CA 키쌍 및 루트 인증서 생성 완료")
    return ca_key, ca_cert


def load_ca():
    """CA 키와 인증서 로드 (없으면 생성)"""
    if not os.path.exists(CA_KEY_PATH):
        return _generate_ca()

    with open(CA_KEY_PATH, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    return ca_key, ca_cert


def issue_certificate(username: str, user_public_key_pem: bytes) -> bytes:
    """
    사용자 공개키를 받아 CA가 서명한 X.509 인증서 발급
    반환: 인증서 PEM bytes
    """
    ca_key, ca_cert = load_ca()

    # 사용자 공개키 로드
    user_public_key = serialization.load_pem_public_key(user_public_key_pem)

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "E2E Project"),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(user_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def verify_certificate(cert_pem: bytes) -> bool:
    """CA가 서명한 인증서인지 검증"""
    try:
        _, ca_cert = load_ca()
        cert = x509.load_pem_x509_certificate(cert_pem)
        ca_public_key = ca_cert.public_key()
        ca_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
        # 유효기간 확인
        now = datetime.datetime.utcnow()
        return cert.not_valid_before <= now <= cert.not_valid_after
    except Exception:
        return False


def get_public_key_from_cert(cert_pem: bytes):
    """인증서에서 공개키 추출"""
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.public_key()

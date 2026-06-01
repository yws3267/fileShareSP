"""
crypto.py - 핵심 암호 로직
- RSA-2048 키쌍 생성
- AES-256-GCM 파일 암호화/복호화
- RSA-OAEP 세션키 봉인/해제
- RSA-PSS 전자서명/검증
"""
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── RSA 키 생성 ──────────────────────────────────────
def generate_rsa_keypair() -> tuple[bytes, bytes]:
    """
    RSA-2048 키쌍 생성
    반환: (private_key_pem, public_key_pem)
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem


def load_private_key(private_pem: bytes):
    return serialization.load_pem_private_key(private_pem, password=None)

def load_public_key(public_pem: bytes):
    return serialization.load_pem_public_key(public_pem)


# ── AES-256-GCM 파일 암호화 ──────────────────────────
def encrypt_file(file_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """
    AES-256-GCM으로 파일 암호화
    반환: (session_key, nonce, ciphertext+tag)
    """
    session_key = os.urandom(32)   # 256-bit 세션키
    nonce       = os.urandom(12)   # 96-bit nonce
    aesgcm      = AESGCM(session_key)
    ciphertext  = aesgcm.encrypt(nonce, file_bytes, None)
    return session_key, nonce, ciphertext


def decrypt_file(session_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    AES-256-GCM 복호화 + GCM 인증 태그 자동 검증
    태그 불일치 시 InvalidTag 예외 발생
    """
    aesgcm = AESGCM(session_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# ── RSA-OAEP 세션키 봉인/해제 ────────────────────────
def seal_session_key(session_key: bytes, recipient_public_key) -> bytes:
    """수신자 공개키로 세션키 봉인 (RSA-OAEP)"""
    return recipient_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def unseal_session_key(sealed_key: bytes, private_key) -> bytes:
    """수신자 개인키로 봉인된 세션키 복호화"""
    return private_key.decrypt(
        sealed_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ── RSA-PSS 전자서명/검증 ────────────────────────────
def sign_file(file_bytes: bytes, private_key) -> bytes:
    """파일 해시에 RSA-PSS 서명 생성"""
    return private_key.sign(
        file_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_signature(file_bytes: bytes, signature: bytes, public_key) -> bool:
    """RSA-PSS 서명 검증"""
    try:
        public_key.verify(
            signature,
            file_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

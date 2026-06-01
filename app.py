"""
app.py - Flask 메인 서버 (v3: 단계별 출력 시각화)
"""
import os, sqlite3, base64, sys, hashlib
from flask import Flask, request, session, redirect, url_for, render_template, send_file, flash
from io import BytesIO

sys.path.insert(0, os.path.dirname(__file__))
from ca.ca import issue_certificate, verify_certificate, get_public_key_from_cert
from crypto import (
    generate_rsa_keypair, load_private_key, load_public_key,
    encrypt_file, decrypt_file,
    seal_session_key, unseal_session_key,
    sign_file, verify_signature
)

app = Flask(__name__)
app.secret_key = os.urandom(24)
DB_PATH = os.path.join(os.path.dirname(__file__), "database.db")


def init_db():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            cert_pem TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            filename TEXT NOT NULL,
            nonce TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            sealed_key TEXT NOT NULL,
            signature TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    con.commit()
    con.close()


def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def short(b, n=32):
    if isinstance(b, bytes):
        h = b.hex()
    else:
        h = b
    if len(h) <= n:
        return h
    return h[:n] + "..."


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        if not username:
            flash("이름을 입력하세요.")
            return render_template("register.html")

        private_pem, public_pem = generate_rsa_keypair()
        cert_pem = issue_certificate(username, public_pem)

        try:
            con = get_db()
            con.execute("INSERT INTO users (username, cert_pem) VALUES (?, ?)",
                        (username, cert_pem.decode()))
            con.commit()
            con.close()
        except sqlite3.IntegrityError:
            flash("이미 존재하는 사용자입니다.")
            return render_template("register.html")

        session["username"] = username
        session["private_key"] = private_pem.decode()

        flash(f"{username} 회원가입 완료! 반드시 개인키를 다운로드 받아 보관하세요.")
        return redirect(url_for("inbox"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        key_file = request.files.get("private_key_file")
        if not key_file or not key_file.filename:
            flash("개인키 파일을 업로드하세요.")
            return render_template("login.html")
        private_pem = key_file.read()

        con = get_db()
        row = con.execute("SELECT cert_pem FROM users WHERE username=?", (username,)).fetchone()
        con.close()
        if not row:
            flash("존재하지 않는 사용자입니다.")
            return render_template("login.html")

        try:
            load_private_key(private_pem)
        except Exception:
            flash("올바른 개인키 파일이 아닙니다.")
            return render_template("login.html")

        session["username"] = username
        session["private_key"] = private_pem.decode()
        return redirect(url_for("inbox"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/delete_account", methods=["POST"])
def delete_account():
    if "username" not in session:
        return redirect(url_for("login"))
    username = session["username"]
    con = get_db()
    con.execute("DELETE FROM users WHERE username=?", (username,))
    con.execute("DELETE FROM files WHERE sender=? OR receiver=?", (username, username))
    con.commit()
    con.close()
    session.clear()
    flash(f"{username} 계정이 삭제되었습니다.")
    return redirect(url_for("login"))


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "username" not in session:
        return redirect(url_for("login"))

    con = get_db()
    users = con.execute("SELECT username FROM users WHERE username != ?",
                        (session["username"],)).fetchall()
    con.close()

    if request.method == "POST":
        receiver = request.form["receiver"].strip()
        file = request.files["file"]
        if not file or not receiver:
            flash("수신자와 파일을 모두 선택하세요.")
            return render_template("upload.html", users=users)

        file_bytes = file.read()
        filename = file.filename
        steps = []

        # [1] 수신자 인증서 CA 검증
        con = get_db()
        row = con.execute("SELECT cert_pem FROM users WHERE username=?", (receiver,)).fetchone()
        con.close()
        if not row:
            flash("수신자를 찾을 수 없습니다.")
            return render_template("upload.html", users=users)

        cert_pem = row["cert_pem"].encode()
        if not verify_certificate(cert_pem):
            flash("수신자 인증서 검증 실패.")
            return render_template("upload.html", users=users)
        steps.append({
            "num": 1, "title": "수신자 인증서 CA 검증", "ok": True,
            "details": [f"수신자: {receiver}", "CA 서명 유효 — 신뢰할 수 있는 공개키 확인"]
        })

        # [2] 파일 읽기
        steps.append({
            "num": 2, "title": "파일 읽기", "ok": True,
            "details": [f"파일명: {filename}", f"크기: {len(file_bytes)} bytes"]
        })

        # [3] SHA-256 해시
        file_hash = hashlib.sha256(file_bytes).digest()
        steps.append({
            "num": 3, "title": "SHA-256 해시 계산", "ok": True,
            "details": [f"해시: {short(file_hash, 48)}"]
        })

        # [4] AES-256-GCM 암호화
        session_key, nonce, ciphertext = encrypt_file(file_bytes)
        steps.append({
            "num": 4, "title": "AES-256-GCM 파일 암호화", "ok": True,
            "details": [
                f"세션키 (256bits): {short(session_key)}",
                f"Nonce (12bytes): {nonce.hex()}",
                f"암호문: {short(ciphertext)} ({len(ciphertext)} bytes)"
            ]
        })

        # [5] 세션키 RSA-OAEP 봉인
        recipient_pub = get_public_key_from_cert(cert_pem)
        sealed_key = seal_session_key(session_key, recipient_pub)
        steps.append({
            "num": 5, "title": "세션키 RSA-OAEP 봉인", "ok": True,
            "details": [
                f"봉인된 세션키: {short(sealed_key)} ({len(sealed_key)} bytes)",
                "수신자 개인키 없이는 복호화 불가"
            ]
        })

        # [6] RSA-PSS 서명
        sender_private = load_private_key(session["private_key"].encode())
        signature = sign_file(file_bytes, sender_private)
        steps.append({
            "num": 6, "title": "파일에 RSA-PSS 전자서명", "ok": True,
            "details": [
                f"서명값: {short(signature)} ({len(signature)} bytes)",
                "송신자 개인키로 서명 — 부인 방지 + 무결성 확인"
            ]
        })

        # [7] 패키지 조립 + DB 저장
        con = get_db()
        con.execute(
            "INSERT INTO files (sender, receiver, filename, nonce, ciphertext, sealed_key, signature, file_hash)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                session["username"], receiver, filename,
                base64.b64encode(nonce).decode(),
                base64.b64encode(ciphertext).decode(),
                base64.b64encode(sealed_key).decode(),
                base64.b64encode(signature).decode(),
                file_hash.hex(),
            )
        )
        con.commit()
        con.close()
        steps.append({
            "num": 7, "title": "패키지 조립 및 서버 저장", "ok": True,
            "details": [
                "구성: 암호문 + 봉인된 키 + 서명 + 파일해시",
                "서버는 암호문만 저장 — 내용 열람 불가"
            ]
        })

        return render_template("upload_result.html",
                               filename=filename, receiver=receiver, steps=steps)

    return render_template("upload.html", users=users)


@app.route("/inbox")
def inbox():
    if "username" not in session:
        return redirect(url_for("login"))
    con = get_db()
    files = con.execute(
        "SELECT * FROM files WHERE receiver=? ORDER BY uploaded_at DESC",
        (session["username"],)
    ).fetchall()
    con.close()
    return render_template("inbox.html", files=files, username=session["username"])


@app.route("/verify/<int:file_id>")
def verify(file_id):
    if "username" not in session:
        return redirect(url_for("login"))

    con = get_db()
    row = con.execute("SELECT * FROM files WHERE id=? AND receiver=?",
                      (file_id, session["username"])).fetchone()
    sender_row = None
    if row:
        sender_row = con.execute("SELECT cert_pem FROM users WHERE username=?",
                                 (row["sender"],)).fetchone()
    con.close()

    if not row:
        flash("파일을 찾을 수 없습니다.")
        return redirect(url_for("inbox"))

    steps = []

    # [1] 패키지 조회
    steps.append({
        "num": 1, "title": "서버에서 암호화 패키지 조회", "ok": True,
        "details": [
            f"파일명: {row['filename']}",
            f"보낸 사람: {row['sender']}",
            f"수신 시각: {row['uploaded_at']}"
        ]
    })

    # [2] 송신자 인증서 CA 검증
    sender_cert_pem = sender_row["cert_pem"].encode()
    cert_ok = verify_certificate(sender_cert_pem)
    steps.append({
        "num": 2, "title": "송신자 인증서 CA 검증", "ok": cert_ok,
        "details": [
            f"송신자: {row['sender']}",
            "CA 서명 유효 — 신뢰할 수 있는 출처" if cert_ok else "인증서 검증 실패!"
        ]
    })
    if not cert_ok:
        return render_template("download_result.html",
                               file_id=file_id, filename=row["filename"],
                               steps=steps, all_ok=False)

    # [3] 봉인된 세션키 복호화
    private_key = load_private_key(session["private_key"].encode())
    sealed_key = base64.b64decode(row["sealed_key"])
    try:
        session_key = unseal_session_key(sealed_key, private_key)
        steps.append({
            "num": 3, "title": "봉인된 세션키 복호화 (수신자 개인키)", "ok": True,
            "details": [f"복원된 세션키: {short(session_key)}"]
        })
    except Exception as e:
        steps.append({
            "num": 3, "title": "봉인된 세션키 복호화", "ok": False,
            "details": [f"실패: {e}"]
        })
        return render_template("download_result.html",
                               file_id=file_id, filename=row["filename"],
                               steps=steps, all_ok=False)

    # [4] AES-256-GCM 복호화
    nonce = base64.b64decode(row["nonce"])
    ciphertext = base64.b64decode(row["ciphertext"])
    try:
        file_bytes = decrypt_file(session_key, nonce, ciphertext)
        steps.append({
            "num": 4, "title": "AES-256-GCM 파일 복호화", "ok": True,
            "details": [
                f"Nonce: {nonce.hex()}",
                "GCM 인증 태그 검증 성공 — 변조 없음"
            ]
        })
    except Exception as e:
        steps.append({
            "num": 4, "title": "AES-256-GCM 파일 복호화", "ok": False,
            "details": [f"GCM 인증 태그 검증 실패 — 변조 감지: {e}"]
        })
        return render_template("download_result.html",
                               file_id=file_id, filename=row["filename"],
                               steps=steps, all_ok=False)

    # [5] RSA-PSS 서명 검증
    sender_pub = get_public_key_from_cert(sender_cert_pem)
    signature = base64.b64decode(row["signature"])
    sig_ok = verify_signature(file_bytes, signature, sender_pub)
    steps.append({
        "num": 5, "title": "RSA-PSS 전자서명 검증", "ok": sig_ok,
        "details": [
            f"서명값: {short(signature)}",
            "송신자 본인이 서명한 파일 확인" if sig_ok else "서명 검증 실패 — 출처 불명!"
        ]
    })

    # [6] SHA-256 해시 이중 검증
    actual_hash = hashlib.sha256(file_bytes).hexdigest()
    hash_ok = (actual_hash == row["file_hash"])
    steps.append({
        "num": 6, "title": "SHA-256 해시 이중 검증", "ok": hash_ok,
        "details": [
            f"수신 해시: {short(actual_hash, 48)}",
            "원본과 동일한 파일 확인" if hash_ok else "해시 불일치 — 파일 손상!"
        ]
    })

    all_ok = sig_ok and hash_ok
    return render_template("download_result.html",
                           file_id=file_id, filename=row["filename"],
                           steps=steps, all_ok=all_ok)


@app.route("/download/<int:file_id>")
def download(file_id):
    if "username" not in session:
        return redirect(url_for("login"))

    con = get_db()
    row = con.execute("SELECT * FROM files WHERE id=? AND receiver=?",
                      (file_id, session["username"])).fetchone()
    sender_row = None
    if row:
        sender_row = con.execute("SELECT cert_pem FROM users WHERE username=?",
                                 (row["sender"],)).fetchone()
    con.close()

    if not row:
        flash("파일을 찾을 수 없습니다.")
        return redirect(url_for("inbox"))

    sender_cert_pem = sender_row["cert_pem"].encode()
    if not verify_certificate(sender_cert_pem):
        flash("송신자 인증서 검증 실패.")
        return redirect(url_for("inbox"))

    private_key = load_private_key(session["private_key"].encode())
    sealed_key = base64.b64decode(row["sealed_key"])
    try:
        session_key = unseal_session_key(sealed_key, private_key)
    except Exception:
        flash("세션키 복호화 실패.")
        return redirect(url_for("inbox"))

    nonce = base64.b64decode(row["nonce"])
    ciphertext = base64.b64decode(row["ciphertext"])
    try:
        file_bytes = decrypt_file(session_key, nonce, ciphertext)
    except Exception:
        flash("파일 복호화 실패 (GCM 무결성 검증 실패).")
        return redirect(url_for("inbox"))

    sender_pub = get_public_key_from_cert(sender_cert_pem)
    signature = base64.b64decode(row["signature"])
    if not verify_signature(file_bytes, signature, sender_pub):
        flash("서명 검증 실패.")
        return redirect(url_for("inbox"))

    return send_file(
        BytesIO(file_bytes),
        download_name=row["filename"],
        as_attachment=True
    )


@app.route("/download_private_key")
def download_private_key():
    if "username" not in session or "private_key" not in session:
        return redirect(url_for("login"))
    key_bytes = session["private_key"].encode()
    return send_file(
        BytesIO(key_bytes),
        download_name=f"{session['username']}_private_key.pem",
        as_attachment=True,
        mimetype="application/x-pem-file"
    )


@app.route("/")
def index():
    return redirect(url_for("inbox") if "username" in session else url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)

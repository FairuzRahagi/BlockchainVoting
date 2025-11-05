from flask import Flask, render_template, request
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import os, requests, base64

app = Flask(__name__)
KEY_DIR = "keys"
os.makedirs(KEY_DIR, exist_ok=True)

BLOCKCHAIN_NODE = "http://127.0.0.1:5001"

# ===================================================
# Register voter (generate RSA keys)
# ===================================================
@app.route('/')
def index():
    return render_template('register.html')

@app.route('/register_voter', methods=['POST'])
def register_voter():
    voter_name = request.form['voter_name']

    if not voter_name:
        return render_template('register.html', message="⚠️ Nama voter harus diisi!")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    pub_path = os.path.join(KEY_DIR, f"{voter_name}_pub.pem")
    priv_path = os.path.join(KEY_DIR, f"{voter_name}_priv.pem")

    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    message = f"✅ Voter '{voter_name}' berhasil diregistrasi dan kunci RSA disimpan!"
    return render_template('register.html', message=message)

# ===================================================
# Voting process
# ===================================================
@app.route('/vote', methods=['GET', 'POST'])
def vote():
    candidates = ["Kandidat A", "Kandidat B", "Kandidat C"]

    if request.method == 'POST':
        voter_name = request.form.get('voter_name')
        candidate = request.form.get('candidate')

        if not voter_name or not candidate:
            return render_template('vote.html', candidates=candidates,
                                   message="⚠️ Harap isi nama dan pilih kandidat.")

        priv_path = os.path.join(KEY_DIR, f"{voter_name}_priv.pem")
        pub_path = os.path.join(KEY_DIR, f"{voter_name}_pub.pem")

        if not os.path.exists(priv_path) or not os.path.exists(pub_path):
            return render_template('vote.html', candidates=candidates,
                                   message="❌ Voter belum diregistrasi! Silakan daftar terlebih dahulu.")

        # sign vote
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)

        message_bytes = f"{voter_name}:{candidate}".encode()

        signature = private_key.sign(
            message_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        signature_b64 = base64.b64encode(signature).decode()

        with open(pub_path, "rb") as f:
            public_key_pem = f.read().decode()

        data = {
            "voter": voter_name,
            "candidate": candidate,
            "signature": signature_b64,
            "public_key": public_key_pem
        }

        try:
            r = requests.post(f"{BLOCKCHAIN_NODE}/vote", json=data, timeout=5)
            try:
                resp_json = r.json()
            except Exception:
                resp_json = {"message": r.text}
            if r.status_code == 201:
                return render_template('vote.html', candidates=candidates,
                                       message=resp_json.get('message','✅ Vote berhasil.'))
            else:
                # node returns {"error": "..."} in many places
                err = resp_json.get('error') or resp_json.get('message') or r.text
                return render_template('vote.html', candidates=candidates, message=f"❌ {err}")
        except requests.exceptions.RequestException as e:
            return render_template('vote.html', candidates=candidates,
                                   message=f"⚠️ Gagal menghubungi node blockchain: {e}")

    return render_template('vote.html', candidates=candidates)


# ===================================================
# Blockchain data
# ===================================================
@app.route('/chain')
def chain():
    try:
        r = requests.get(f"{BLOCKCHAIN_NODE}/chain")
        if r.status_code == 200:
            chain_data = r.json()
            return render_template('chain.html', chain=chain_data["chain"], valid=chain_data.get("valid", True))
        else:
            return f"Gagal mengambil data chain: {r.text}"
    except Exception as e:
        return f"Error menghubungi node: {e}"

@app.route('/results')
def results():
    try:
        r = requests.get(f"{BLOCKCHAIN_NODE}/results")
        if r.status_code == 200:
            data = r.json()
            return render_template('results.html', results=data["results"], total=data["total_votes"])
        else:
            return f"Gagal mengambil hasil vote: {r.text}"
    except Exception as e:
        return f"Error menghubungi node: {e}"

if __name__ == '__main__':
    app.run(port=5000, debug=True)

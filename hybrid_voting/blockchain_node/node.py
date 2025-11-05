from flask import Flask, request, jsonify
import time, json, hashlib, os, base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

app = Flask(__name__)
CHAIN_FILE = "chain.json"

# ========================
# Blockchain Functions
# ========================
def create_genesis_block():
    return {
        "index": 0,
        "timestamp": time.time(),
        "votes": [],
        "previous_hash": "0",
        "hash": hashlib.sha256(b"genesis").hexdigest()
    }

def load_chain():
    if not os.path.exists(CHAIN_FILE):
        with open(CHAIN_FILE, "w") as f:
            json.dump({"chain": [create_genesis_block()]}, f, indent=4)
    with open(CHAIN_FILE, "r") as f:
        return json.load(f)["chain"]

def save_chain(chain):
    with open(CHAIN_FILE, "w") as f:
        json.dump({"chain": chain}, f, indent=4)

def get_last_block(chain):
    return chain[-1]

def hash_block(block):
    encoded = json.dumps(block, sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()

def is_chain_valid(chain):
    for i in range(1, len(chain)):
        prev_block = chain[i - 1]
        curr_block = chain[i]
        if curr_block["previous_hash"] != prev_block["hash"]:
            return False
        if curr_block["hash"] != hash_block({
            "index": curr_block["index"],
            "timestamp": curr_block["timestamp"],
            "votes": curr_block["votes"],
            "previous_hash": curr_block["previous_hash"]
        }):
            return False
    return True

# ========================
# Signature Verification
# ========================
def verify_signature(public_key_pem, message, signature_b64):
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        signature = base64.b64decode(signature_b64)
        public_key.verify(
            signature,
            message.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# ========================
# Utility
# ========================
def get_all_voters(chain):
    voters = set()
    for block in chain:
        for vote in block["votes"]:
            voters.add(vote["voter"])
    return voters

# ========================
# Routes
# ========================
@app.route('/vote', methods=['POST'])
def vote():
    data = request.get_json()
    voter = data.get('voter')
    candidate = data.get('candidate')
    signature = data.get('signature')
    public_key = data.get('public_key')

    if not voter or not candidate or not signature or not public_key:
        return jsonify({"error": "Incomplete vote data"}), 400

    message = f"{voter}:{candidate}"
    if not verify_signature(public_key, message, signature):
        return jsonify({"error": "Invalid signature"}), 400

    chain = load_chain()
    all_voters = get_all_voters(chain)

    if voter in all_voters:
        return jsonify({"error": f"Voter '{voter}' sudah pernah memberikan suara."}), 400

    last_block = get_last_block(chain)
    new_block = {
        "index": last_block["index"] + 1,
        "timestamp": time.time(),
        "votes": [{
            "voter": voter,
            "candidate": candidate,
            "signature_valid": True
        }],
        "previous_hash": last_block["hash"]
    }
    new_block["hash"] = hash_block(new_block)
    chain.append(new_block)
    save_chain(chain)

    return jsonify({"message": "Vote verified and added", "block": new_block}), 201

@app.route('/chain', methods=['GET'])
def full_chain():
    chain = load_chain()
    return jsonify({"chain": chain, "length": len(chain), "valid": is_chain_valid(chain)}), 200

@app.route('/voters', methods=['GET'])
def voters():
    chain = load_chain()
    voters = list(get_all_voters(chain))
    return jsonify({"voters": voters, "count": len(voters)}), 200

@app.route('/results', methods=['GET'])
def results():
    chain = load_chain()
    results = {}
    for block in chain:
        for vote in block["votes"]:
            candidate = vote["candidate"]
            results[candidate] = results.get(candidate, 0) + 1

    return jsonify({
        "results": results,
        "total_votes": sum(results.values())
    }), 200

@app.route('/verify', methods=['POST'])
def verify():
    data = request.get_json()
    voter = data.get('voter')
    candidate = data.get('candidate')
    signature = data.get('signature')
    public_key = data.get('public_key')

    if not voter or not candidate or not signature or not public_key:
        return jsonify({"error": "Incomplete data"}), 400

    message = f"{voter}:{candidate}"
    is_valid = verify_signature(public_key, message, signature)
    return jsonify({"valid": is_valid}), 200


if __name__ == '__main__':
    app.run(port=5001)

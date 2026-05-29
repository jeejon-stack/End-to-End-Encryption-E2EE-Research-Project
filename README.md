# End-to-End-Encryption-E2EE-Research-Project
Understand how **End-to-End Encryption (E2EE)** works at a technical level including the key exchange mechanism, message encryption flow and where it can potentially fail  by setting up a real encrypted messaging environment and attempting to intercept traffic.

## 📚 Table of Contents

- [Overview](#overview)
- [Research Phase](#research-phase)
- [Environment Setup](#environment-setup)
- [Key Exchange Analysis](#key-exchange-analysis)
- [Interception Attempt](#interception-attempt)
- [Findings](#findings)
- [Where E2EE Can Fail](#where-e2ee-can-fail)
- [Technical Brief](#technical-brief)
- [Tools Used](#tools-used)
- [Project Structure](#project-structure)
- [References](#references)

---

## 🧠 Overview

End-to-End Encryption ensures that **only the communicating users can read the messages**. Even the server operator, ISP, or a network attacker cannot decrypt the content. This project researches the **Matrix (Element) Protocol** and uses a self-hosted **Synapse server** to observe this in practice.

---

## 🔬 Research Phase

### Signal Protocol vs Matrix Protocol

| Feature | Signal Protocol | Matrix (Element) Protocol |
|---|---|---|
| Key Exchange | X3DH (Extended Triple Diffie-Hellman) | Olm (based on Double Ratchet) |
| Multi-device | Sealed Sender | Cross-signing |
| Group Messaging | Sender Keys | Megolm |
| Server Role | Minimal (relay only) | Federated homeserver |
| Open Source | ✅ Yes | ✅ Yes |
| Self-Hostable | ❌ No | ✅ Yes |

### How X3DH Key Exchange Works

```
Abomic                            Server                         Arkent
  |--- Upload IK_A, SPK_A, OPK_A -->|                            |
  |                                 |<-- Upload IK_B, SPK_B, OPK_B --|
  |--- Request Arkent's key bundle-->|                            |
  |<-- Return Arkent's public keys---|                            |
  |                                 |                            |
  | DH1 = DH(IK_A, SPK_B)          |                            |
  | DH2 = DH(EK_A, IK_B)           |                            |
  | DH3 = DH(EK_A, SPK_B)          |                            |
  | DH4 = DH(EK_A, OPK_B)          |                            |
  | SK  = KDF(DH1 || DH2 || DH3 || DH4)                        |
  |                                 |                            |
  |--- Encrypted message (SK) ----->|--- Encrypted message ----->|
```

**Key types:**
- `IK` — Identity Key (long-term)
- `SPK` — Signed Pre-Key (medium-term)
- `OPK` — One-Time Pre-Key (single use)
- `EK` — Ephemeral Key (per-session)

---

## 🐳 Environment Setup

### Prerequisites

```bash
# Install Docker
sudo apt update && sudo apt install docker.io docker-compose -y

# Verify installation
docker --version
docker-compose --version
```

### Step 1 — Generate Synapse Configuration

```bash
mkdir synapse-data

docker run -it --rm \
  -v $(pwd)/synapse-data:/data \
  -e SYNAPSE_SERVER_NAME=localhost \
  -e SYNAPSE_REPORT_STATS=no \
  matrixdotorg/synapse generate
```

### Step 2 — Start the Synapse Server

```bash
docker run -d \
  --name synapse \
  -p 8448:8448 \
  -p 8008:8008 \
  -v $(pwd)/synapse-data:/data \
  matrixdotorg/synapse
```

### Step 3 — Verify Server is Running

```bash
curl http://localhost:8008/_matrix/client/versions
# Expected: {"versions":["r0.0.1","r0.1.0",...]}
```

### Step 4 — Create Test Users

```bash
# Register User 1
docker exec -it synapse register_new_matrix_user \
  -c /data/homeserver.yaml \
  -u alice -p password123 --no-admin \
  http://localhost:8008

# Register User 2
docker exec -it synapse register_new_matrix_user \
  -c /data/homeserver.yaml \
  -u bob -p password456 --no-admin \
  http://localhost:8008
```

### Step 5 — Connect Element Web Client

1. Open [Element Web](https://app.element.io)
2. Sign in → Use custom homeserver → `http://localhost:8008`
3. Log in as `abomic`
4. Open second browser/incognito → Log in as `arkent`

---

## 🔑 Key Exchange Analysis

### Observed API Calls (via Burp Suite)

When a new E2EE room is created, the following endpoints are called:

```
POST /_matrix/client/v3/keys/upload
→ Uploads Abomic's one-time keys and device keys to the server

GET  /_matrix/client/v3/keys/query
→ Fetches Arkent's public keys from the server

POST /_matrix/client/v3/keys/claim
→ Claims one of Arkent's one-time pre-keys for the session
```

### Sample Key Upload Payload (intercepted)

```json
{
  "device_keys": {
    "@abomic:localhost": {
      "DEVICEID": {
        "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
        "keys": {
          "curve25519:DEVICEID": "BASE64_PUBLIC_KEY",
          "ed25519:DEVICEID": "BASE64_SIGNING_KEY"
        },
        "signatures": { ... }
      }
    }
  },
  "one_time_keys": {
    "signed_curve25519:KEY_ID": {
      "key": "BASE64_ONE_TIME_KEY",
      "signatures": { ... }
    }
  }
}
```

> ⚠️ **Note:** Only **public keys** are ever sent to the server. Private keys never leave the device.

---

## 🕵️ Interception Attempt

### Setup

```
Browser (Element) → Burp Suite Proxy (127.0.0.1:8080) → Synapse Server
```

### Steps Taken

1. Configured Firefox proxy to route through Burp Suite
2. Installed Burp's CA certificate in browser
3. Logged in as Alice and started encrypted room with Arkent
4. Sent test messages from Arkent's session
5. Monitored all intercepted HTTP traffic in Burp

### What Was Visible

| Traffic Type | Visible in Burp? | Contents |
|---|---|---|
| Key uploads | ✅ Yes | Public keys only |
| Key queries | ✅ Yes | Public keys only |
| Message send | ✅ Yes | **Ciphertext only** |
| Message content | ❌ No | Encrypted — unreadable |

### Intercepted Message Payload

```json
{
  "type": "m.room.encrypted",
  "content": {
    "algorithm": "m.megolm.v1.aes-sha2",
    "sender_key": "BASE64_CURVE25519_KEY",
    "ciphertext": "AwgAEpABsLGgHe9..."  // << This is all you see
  }
}
```

**Result: Interception failed as expected.** The server and any network observer only sees encrypted ciphertext.

---

## 📊 Findings

### Why the Server Cannot Read Messages

1. **Private keys never leave the device** — The server only stores public keys
2. **Message encryption happens client-side** — Before data is sent over the network
3. **Session keys are derived locally** — Using Diffie-Hellman between clients directly
4. **The Megolm session key is shared via Olm** — Encrypted to each recipient's public key, so only they can decrypt it
5. **Forward Secrecy** — Each session uses new ephemeral keys; past messages stay secure even if a key is compromised

### Encryption Flow Summary

```
Abomic types: "Hello Arkent"
     ↓
Client encrypts with Megolm session key (known only to Abomic & Arkent)
     ↓
Sends ciphertext to Synapse server
     ↓
Server stores/forwards: { "ciphertext": "AwgAEpAB..." }
     ↓
Arkent's client receives ciphertext
     ↓
Arkent's client decrypts locally using shared session key
     ↓
Arkent reads: "Hello Bob"
```

---

## ⚠️ Where E2EE Can Fail

| Attack Vector | Description | Mitigation |
|---|---|---|
| **Endpoint Compromise** | Attacker controls Abomic's or Arkent's device | Device security, OS updates |
| **Key Verification Skipped** | Users don't verify each other's keys | Always verify via emoji/QR code |
| **Malicious Client** | Fake Element app sends plaintext elsewhere | Use official clients only |
| **Key Backup Compromise** | Encrypted backups with weak passphrase | Strong passphrase for key backup |
| **MITM at Key Exchange** | Attacker injects their own public key | Key verification (TOFU) |
| **Metadata Leakage** | Server sees who talks to who, and when | Minimal metadata protocols |

---

## 📄 Technical Brief

### Why the Server Owner Cannot Read User Messages

**Summary:**  
In E2EE systems using the Matrix/Olm protocol, message encryption occurs entirely on the client device before transmission. The server's role is limited to storing and forwarding **opaque ciphertext**.

**Technical Reason:**  
The session key used to encrypt messages is derived via the **Olm Double Ratchet algorithm** — a local computation between the two communicating clients using Diffie-Hellman key agreement. The server facilitates the distribution of **public keys only**. The corresponding private keys are generated and stored exclusively on end-user devices.

**Interception Result:**  
Using Burp Suite as a TLS-intercepting proxy, all message payloads appeared as base64-encoded ciphertext tagged `m.megolm.v1.aes-sha2`. No plaintext content was observable at any network layer, confirming that decryption requires possession of the private session key — which the server never receives.

**Conclusion:**  
Even with full server access, a homeserver operator cannot read E2EE messages. The only viable attacks are at the endpoints (devices), not the network or server layer.

---

## 🛠️ Tools Used

| Tool | Purpose |
|---|---|
| Docker | Run self-hosted Synapse server |
| Matrix Synapse | Open-source homeserver for Matrix protocol |
| Element Web | Matrix client for testing E2EE messaging |
| Burp Suite Community | HTTP/S proxy for traffic interception |
| Wireshark (optional) | Low-level network packet analysis |
| curl | API testing and verification |

---

## 📁 Project Structure

```
e2ee-research/
├── README.md                    # This file
├── docker/
│   ├── docker-compose.yml       # Synapse server setup
│   └── homeserver.yaml          # Synapse configuration
├── docs/
│   ├── signal-protocol-notes.md
│   ├── matrix-olm-notes.md
│   └── key-exchange-diagram.md
├── analysis/
│   ├── burp-captures/           # Sanitized Burp export files
│   └── intercepted-payloads.md  # Annotated traffic analysis
└── deliverable/
    └── technical-brief.md       # Final deliverable
```

---

## 📚 References

- [Signal Protocol Documentation](https://signal.org/docs/)
- [Matrix Specification — E2EE](https://spec.matrix.org/latest/client-server-api/#end-to-end-encryption)
- [Olm Cryptographic Ratchet](https://gitlab.matrix.org/matrix-org/olm/blob/master/docs/olm.md)
- [Megolm Group Ratchet](https://gitlab.matrix.org/matrix-org/olm/blob/master/docs/megolm.md)
- [Synapse Server Setup](https://matrix-org.github.io/synapse/latest/setup/installation.html)
- [OWASP Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)

---
## Report Doc
https://docs.google.com/document/d/1BxYT7f4WZfUQ0Ig22qY4NcstdfIZFTjpUg44iUDF-vE/edit?tab=t.0

---

## 👤 Author

**Johnson Olajide**  
SOC Analyst | Incident Responder  
https://linkedin.com/in/johnson-oni-0144b7158/ | https://github.com/jeejon-stack

---

*This project is for educational purposes only. All testing was conducted on a self-hosted, isolated environment with no real users.*

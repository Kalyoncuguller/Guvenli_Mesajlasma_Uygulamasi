"""
Secure Messaging Homework Application - Data Security Project
AES-256-CBC | RSA-OAEP | HMAC-SHA256 | Dijital İmza | SHA-256 Hash
"""

import html
import json
from datetime import datetime, timedelta, timezone

import streamlit as st

from crypto_core import (
    create_secure_packet,
    generate_rsa_key_pair,
    public_key_fingerprint,
    receive_secure_packet,
)
from scenario_runner import run_security_scenarios

# ─────────────────────────────────────────────
#  Sabitler
# ─────────────────────────────────────────────
DEFAULT_METHODS = [
    "AES-256-CBC Sifreleme",
    "RSA-OAEP Anahtar Aktarimi",
    "SHA-256 Hash",
    "HMAC-SHA256",
    "Dijital Imza",
    "Timestamp Kontrolu",
    "Replay Attack Kontrolu",
]

ATTACK_OPTIONS = [
    "Ciphertext Degistirme Saldirisi",
    "Alici Kimligi Degistirme",
    "Replay Attack",
    "MITM Fingerprint Uyusmazligi",
    "Eski Timestamp Saldirisi",
    "Dijital Imza Bozma",
]

METHOD_INFO = {
    "AES-256-CBC Sifreleme":     ("🔒", "Mesaj içeriği 256-bit AES anahtarıyla CBC modunda şifrelenir.", "#6366f1"),
    "RSA-OAEP Anahtar Aktarimi": ("🗝️", "AES & HMAC oturum anahtarları RSA-OAEP ile alıcıya güvenli aktarılır.", "#8b5cf6"),
    "SHA-256 Hash":              ("🔗", "Şifreli metnin SHA-256 özeti hesaplanır; değişiklik tespiti sağlanır.", "#06b6d4"),
    "HMAC-SHA256":               ("🛡️", "Mesaj bütünlüğü ve kimlik doğrulaması için HMAC-SHA256 hesaplanır.", "#10b981"),
    "Dijital Imza":              ("✍️", "Gönderici, paketi kendi özel anahtarıyla RSA-PSS imzalar.", "#f59e0b"),
    "Timestamp Kontrolu":        ("⏱️", "Mesajın zaman damgası izin verilen sapma süresiyle doğrulanır.", "#ef4444"),
    "Replay Attack Kontrolu":    ("♻️", "Her benzersiz message_id kayıt altına alınır; tekrar gönderim reddedilir.", "#ec4899"),
}

ATTACK_INFO = {
    "Ciphertext Degistirme Saldirisi": "Saldırgan şifreli metni değiştirir → Hash/HMAC doğrulaması başarısız olur.",
    "Alici Kimligi Degistirme":        "receiver_id alanı farklı bir kullanıcıyla değiştirilir → Kimlik reddi hatası verir.",
    "Replay Attack":                   "Aynı paket ikinci kez gönderilir → message_id zaten görüldü hatası verir.",
    "MITM Fingerprint Uyusmazligi":    "Saldırgan sahte RSA public key kullanır → Fingerprint uyuşmaz.",
    "Eski Timestamp Saldirisi":        "Zaman damgası 1 saat geriye alınır → Zaman aşımı hatası verir.",
    "Dijital Imza Bozma":              "İmza alanı son birkaç byte değiştirilerek bozulur → İmza doğrulama başarısız olur.",
}

# ─────────────────────────────────────────────
#  Sayfa Konfigürasyonu
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="Secure Messaging Homework Application",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
#  Session State
# ─────────────────────────────────────────────
def init_state():
    defaults = {
        "keys_created": False,
        "packet": None,
        "seen_ids": set(),
        "logs": [],
        "last_plaintext": None,
        "last_attack": None,
        "last_test_results": None,
        "keys_just_created": False,
        "packet_just_created": False,
        "message_just_verified": False,
        "active_tab": "📊  Genel Bakış",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def add_log(icon, text):
    now = datetime.now().strftime("%H:%M:%S")
    st.session_state.logs.append(f"{icon} [{now}] {text}")


def make_keys():
    with st.spinner("RSA-3072 anahtar çiftleri oluşturuluyor..."):
        sender_private, sender_public = generate_rsa_key_pair()
        receiver_private, receiver_public = generate_rsa_key_pair()
    st.session_state.sender_private = sender_private
    st.session_state.sender_public = sender_public
    st.session_state.receiver_private = receiver_private
    st.session_state.receiver_public = receiver_public
    st.session_state.receiver_fingerprint = public_key_fingerprint(receiver_public)
    st.session_state.keys_created = True
    st.session_state.packet = None
    st.session_state.seen_ids = set()
    st.session_state.last_plaintext = None
    st.session_state.last_attack = None
    st.session_state.last_test_results = None
    st.session_state.keys_just_created = True
    st.session_state.packet_just_created = False
    st.session_state.message_just_verified = False
    add_log("🗝️", "RSA-3072 anahtar çiftleri oluşturuldu.")


def run_attack(attack_name):
    original = st.session_state.packet.to_dict()
    attacked = dict(original)
    if attack_name == "Ciphertext Degistirme Saldirisi":
        attacked["ciphertext"] = attacked["ciphertext"][:-5] + "AAAAA"
        receive_secure_packet(attacked, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", set())
    elif attack_name == "Alici Kimligi Degistirme":
        attacked["receiver_id"] = "mallory"
        receive_secure_packet(attacked, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", set())
    elif attack_name == "Replay Attack":
        local_seen = set()
        receive_secure_packet(st.session_state.packet, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", local_seen)
        receive_secure_packet(st.session_state.packet, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", local_seen)
    elif attack_name == "MITM Fingerprint Uyusmazligi":
        _, fake_public = generate_rsa_key_pair()
        create_secure_packet("alice", "bob", "MITM test", st.session_state.sender_private,
                             fake_public, DEFAULT_METHODS,
                             expected_fingerprint=st.session_state.receiver_fingerprint)
    elif attack_name == "Eski Timestamp Saldirisi":
        old_time = datetime.now(timezone.utc) - timedelta(hours=1)
        attacked["timestamp"] = old_time.isoformat()
        receive_secure_packet(attacked, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", set(), max_clock_skew=300)
    elif attack_name == "Dijital Imza Bozma":
        attacked["signature"] = attacked["signature"][:-8] + "ABCDEFGH"
        receive_secure_packet(attacked, st.session_state.receiver_private,
                              st.session_state.sender_public, "bob", set())


init_state()

# ─────────────────────────────────────────────
#  CSS — Dark Premium Theme (oranlar düzeltildi)
# ─────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
    font-size: 14px !important;
}

/* App background */
.stApp {
    background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%);
    min-height: 100vh;
}

/* Container */
.block-container {
    padding-top: 1.5rem !important;
    padding-bottom: 2.5rem !important;
    max-width: 1280px !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: rgba(13,10,35,0.97) !important;
    border-right: 1px solid rgba(99,102,241,0.18) !important;
}
[data-testid="stSidebar"] * { color: #e2e8f0 !important; }

/* ── Hero Banner ── */
.hero-banner {
    background: linear-gradient(135deg, rgba(99,102,241,0.12) 0%, rgba(139,92,246,0.12) 100%);
    border: 1px solid rgba(99,102,241,0.25);
    border-radius: 16px;
    padding: 1.4rem 1.8rem;
    margin-bottom: 1.2rem;
    position: relative;
    overflow: hidden;
}
.hero-banner::before {
    content: "";
    position: absolute; top: -40%; right: -5%;
    width: 300px; height: 300px;
    background: radial-gradient(circle, rgba(99,102,241,0.1) 0%, transparent 70%);
    pointer-events: none;
}
.hero-kicker {
    font-size: 11px; color: #818cf8; font-weight: 700;
    letter-spacing: .1em; text-transform: uppercase; margin-bottom: 4px;
}
.hero-title {
    font-size: 1.7rem; font-weight: 800; color: #f1f5f9;
    line-height: 1.2; margin-bottom: 5px;
}
.hero-title span {
    background: linear-gradient(90deg, #818cf8, #c084fc);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text;
}
.hero-subtitle { color: #94a3b8; font-size: 13px; max-width: 820px; line-height: 1.6; }

/* ── Status Cards ── */
.status-grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 1.2rem;
}
.stat-card {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px; padding: 0.9rem 1.1rem;
    position: relative; overflow: hidden;
    transition: transform 0.2s, border-color 0.2s;
}
.stat-card:hover { transform: translateY(-2px); border-color: rgba(99,102,241,0.35); }
.stat-card::after {
    content: ""; position: absolute; top: 0; left: 0; right: 0;
    height: 3px; border-radius: 12px 12px 0 0;
}
.stat-card.ready::after  { background: linear-gradient(90deg,#10b981,#34d399); }
.stat-card.waiting::after{ background: linear-gradient(90deg,#f59e0b,#fbbf24); }
.stat-card.active::after { background: linear-gradient(90deg,#6366f1,#818cf8); }
.stat-card.neutral::after{ background: linear-gradient(90deg,#64748b,#94a3b8); }
.stat-label { color:#64748b; font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:.06em; }
.stat-icon  { font-size:1.25rem; margin:0.3rem 0 0.2rem; }
.stat-value { color:#f1f5f9; font-size:1.1rem; font-weight:800; line-height:1.2; }
.stat-detail{ color:#334155; font-size:11px; margin-top:3px; line-height:1.3; }

/* ── Method Cards ── */
.method-grid {
    display: grid; grid-template-columns: repeat(auto-fill, minmax(220px,1fr)); gap: 10px; margin: 0.8rem 0;
}
.method-card {
    background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08);
    border-radius: 11px; padding: 0.85rem 1rem; transition: all 0.2s;
}
.method-card:hover { background: rgba(255,255,255,0.07); transform: translateY(-2px); }
.method-icon { font-size: 1.25rem; margin-bottom: 4px; }
.method-name { font-size: 12.5px; font-weight: 700; color: #e2e8f0; margin-bottom: 3px; }
.method-desc { font-size: 11px; color: #475569; line-height: 1.5; }

/* ── Flow Steps ── */
.flow-steps { display: flex; flex-direction: column; gap: 8px; }
.flow-step {
    display: flex; align-items: flex-start; gap: 12px;
    background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
    border-radius: 11px; padding: 0.8rem 1rem; transition: all 0.2s;
}
.flow-step:hover { background: rgba(255,255,255,0.06); }
.step-num {
    width: 26px; height: 26px; border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    font-size: 12px; font-weight: 800; flex-shrink: 0; margin-top: 1px;
}
.step-num.done   { background: #10b981; color: #fff; }
.step-num.active { background: linear-gradient(135deg,#6366f1,#8b5cf6); color: #fff; }
.step-num.idle   { background: rgba(100,116,139,0.25); color: #64748b; }
.step-body { flex: 1; }
.step-title{ font-size: 13px; font-weight: 700; color: #e2e8f0; }
.step-sub  { font-size: 11px; color: #64748b; margin-top: 1px; }
.step-badge{
    font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 20px;
    white-space: nowrap; flex-shrink: 0; align-self: center;
}
.bdone { background:rgba(16,185,129,.12); color:#10b981; border:1px solid rgba(16,185,129,.28); }
.bact  { background:rgba(99,102,241,.12); color:#818cf8; border:1px solid rgba(99,102,241,.28); }
.bidle { background:rgba(100,116,139,.1); color:#64748b; border:1px solid rgba(100,116,139,.2); }

/* ── Result Boxes ── */
.rbox {
    border-radius: 11px; padding: 1rem 1.2rem; margin: 0.7rem 0; border: 1px solid;
}
.rbox.ok  { background:rgba(16,185,129,.07); border-color:rgba(16,185,129,.28); }
.rbox.err { background:rgba(239,68,68,.07);  border-color:rgba(239,68,68,.28); }
.rbox-title{ font-size: 14px; font-weight: 800; }
.rbox.ok  .rbox-title{ color:#34d399; }
.rbox.err .rbox-title{ color:#f87171; }
.rbox-body{ font-size: 12.5px; color:#94a3b8; margin-top:5px; line-height:1.5; }

/* ── Attack Info Card ── */
.atk-card {
    background:rgba(239,68,68,0.06); border:1px solid rgba(239,68,68,0.2);
    border-radius:11px; padding:0.85rem 1.1rem; margin-bottom:0.8rem;
}
.atk-label{ font-size:10px; font-weight:700; color:#f87171; text-transform:uppercase; letter-spacing:.07em; margin-bottom:4px; }
.atk-desc { font-size:12.5px; color:#cbd5e1; line-height:1.5; }

/* ── Info Banner ── */
.info-banner {
    background:rgba(99,102,241,0.07); border:1px solid rgba(99,102,241,0.2);
    border-radius:11px; padding:0.8rem 1.1rem; margin:0.6rem 0;
    font-size:12.5px; color:#94a3b8; line-height:1.65;
}
.info-banner b { color:#e2e8f0; }

/* ── User Header ── */
.user-header {
    display:flex; align-items:center; gap:10px; margin-bottom:1rem;
    padding:0.75rem 1rem;
    background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.07); border-radius:12px;
}
.user-avatar {
    width:36px; height:36px; border-radius:10px;
    display:flex; align-items:center; justify-content:center; font-size:18px; flex-shrink:0;
}
.user-name{ font-size:14px; font-weight:800; color:#e2e8f0; }
.user-role{ font-size:11px; color:#475569; margin-top:1px; }

/* ── Packet Table ── */
.ptable { width:100%; border-collapse:collapse; font-size:12px; }
.ptable th {
    background:rgba(99,102,241,0.1); color:#818cf8;
    font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:.06em;
    padding:9px 12px; text-align:left; border-bottom:1px solid rgba(99,102,241,0.18);
}
.ptable td {
    padding:8px 12px; color:#94a3b8;
    border-bottom:1px solid rgba(255,255,255,0.04); vertical-align:top;
}
.ptable tr:hover td { background:rgba(255,255,255,0.02); }
.ptable .fkey {
    font-family:'JetBrains Mono',monospace; color:#818cf8;
    font-weight:600; font-size:11px; white-space:nowrap;
}
.ptable .frole { color:#334155; font-size:10px; margin-top:2px; }
.ptable .fval {
    font-family:'JetBrains Mono',monospace; font-size:10.5px;
    word-break:break-all; max-width:420px; color:#64748b;
}

/* ── Log Panel ── */
.log-panel {
    background:rgba(13,10,35,.85); border:1px solid rgba(99,102,241,0.18);
    border-radius:10px; padding:0.7rem 0.9rem;
    font-family:'JetBrains Mono',monospace; font-size:11px; color:#94a3b8;
    max-height:260px; overflow-y:auto; line-height:1.75;
}

/* ── Sidebar label ── */
.ctrl-label {
    font-size:10px; font-weight:800; text-transform:uppercase;
    letter-spacing:.1em; color:#475569 !important; margin:0.9rem 0 0.3rem;
}

/* ── Tabs ── */
[data-testid="stTabs"] button {
    color:#64748b !important; font-weight:600 !important; font-size:13px !important;
}
[data-testid="stTabs"] button[aria-selected="true"] {
    color:#818cf8 !important; border-bottom-color:#818cf8 !important;
}

/* ── Inputs ── */
[data-testid="stTextInput"] input,
[data-testid="stTextArea"] textarea,
[data-testid="stNumberInput"] input {
    background:rgba(255,255,255,0.05) !important;
    border:1px solid rgba(99,102,241,0.25) !important;
    color:#e2e8f0 !important; border-radius:8px !important; font-size:13px !important;
}
[data-testid="stTextInput"] label,
[data-testid="stTextArea"] label,
[data-testid="stNumberInput"] label,
[data-testid="stSelectbox"] label,
[data-testid="stCheckbox"] label,
[data-testid="stCheckbox"] span {
    color:#94a3b8 !important; font-size:12.5px !important; font-weight:600 !important;
}

/* ── Buttons ── */
[data-testid="stButton"] button {
    background:linear-gradient(135deg,#6366f1,#8b5cf6) !important;
    border:none !important; color:#fff !important;
    font-weight:700 !important; border-radius:9px !important;
    font-size:13px !important; transition:all 0.2s !important;
}
[data-testid="stButton"] button:hover {
    opacity:0.88 !important; transform:translateY(-1px) !important;
    box-shadow:0 5px 18px rgba(99,102,241,.35) !important;
}

/* ── Metrics ── */
[data-testid="stMetric"] {
    background:rgba(255,255,255,0.04) !important;
    border:1px solid rgba(255,255,255,0.08) !important;
    border-radius:11px !important; padding:0.75rem 0.9rem !important;
}
[data-testid="stMetricLabel"] { color:#64748b !important; font-size:11px !important; }
[data-testid="stMetricValue"] { color:#f1f5f9 !important; font-size:1.3rem !important; font-weight:800 !important; }

/* ── Selectbox ── */
[data-testid="stSelectbox"] div[data-baseweb="select"] > div {
    background:rgba(255,255,255,0.05) !important;
    border:1px solid rgba(99,102,241,0.25) !important;
    border-radius:8px !important; color:#e2e8f0 !important; font-size:13px !important;
}

/* ── Alerts ── */
[data-testid="stAlert"] {
    border-radius:9px !important;
    background:rgba(99,102,241,0.07) !important;
    border:1px solid rgba(99,102,241,0.2) !important;
    font-size:13px !important;
}

/* ── Expander ── */
[data-testid="stExpander"] {
    background:rgba(255,255,255,0.03) !important;
    border:1px solid rgba(255,255,255,0.07) !important; border-radius:11px !important;
}
[data-testid="stExpander"] summary { color:#94a3b8 !important; font-size:13px !important; font-weight:600 !important; }

/* ── Dataframe ── */
[data-testid="stDataFrame"] {
    border-radius:11px !important; overflow:hidden !important;
    border:1px solid rgba(99,102,241,0.2) !important;
}

/* ── Code ── */
[data-testid="stCode"] {
    background:rgba(13,10,35,.9) !important;
    border:1px solid rgba(99,102,241,0.2) !important; border-radius:9px !important;
    font-size:11px !important;
}

/* ── Raw JSON Packet ── */
.raw-json-panel {
    background:rgba(13,10,35,.92);
    border:1px solid rgba(99,102,241,0.2);
    border-radius:9px;
    padding:0.85rem 1rem;
    max-width:100%;
    max-height:460px;
    overflow:auto;
}
.raw-json-panel pre {
    margin:0;
    white-space:pre-wrap;
    overflow-wrap:anywhere;
    word-break:break-word;
    font-family:'JetBrains Mono',monospace;
    font-size:11px;
    line-height:1.65;
    color:#94a3b8;
}

/* ── Divider ── */
hr { border-color:rgba(99,102,241,0.15) !important; }

/* ── h2/h3 ── */
h2 { color:#e2e8f0 !important; font-size:1.15rem !important; }
h3 { color:#e2e8f0 !important; font-size:1rem !important; }

/* ── Branding ── */
#MainMenu, footer, header { visibility:hidden; }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  Yardımcı Render Fonksiyonları
# ─────────────────────────────────────────────
def render_status_cards():
    k_cls = "ready"   if st.session_state.keys_created     else "waiting"
    p_cls = "active"  if st.session_state.packet            else "waiting"
    v_cls = "ready"   if st.session_state.last_plaintext    else "waiting"
    t_cls = "ready"   if st.session_state.last_test_results else "neutral"

    ki, kv = ("✅","Hazır")     if st.session_state.keys_created     else ("⏳","Bekliyor")
    pi, pv = ("📦","Oluştu")   if st.session_state.packet            else ("⏳","Yok")
    vi, vv = ("✅","Başarılı")  if st.session_state.last_plaintext    else ("⏳","Bekliyor")
    ti, tv = ("🧪","Çalıştı")  if st.session_state.last_test_results else ("🔬","Bekliyor")

    st.markdown(f"""
    <div class="status-grid">
        <div class="stat-card {k_cls}">
            <div class="stat-label">Anahtar Yönetimi</div>
            <div class="stat-icon">{ki}</div>
            <div class="stat-value">{kv}</div>
            <div class="stat-detail">RSA-3072 public/private anahtar çiftleri</div>
        </div>
        <div class="stat-card {p_cls}">
            <div class="stat-label">Mesaj Paketi</div>
            <div class="stat-icon">{pi}</div>
            <div class="stat-value">{pv}</div>
            <div class="stat-detail">Şifreli paket & doğrulama alanları</div>
        </div>
        <div class="stat-card {v_cls}">
            <div class="stat-label">Doğrulama</div>
            <div class="stat-icon">{vi}</div>
            <div class="stat-value">{vv}</div>
            <div class="stat-detail">Alıcı tarafında çözümleme sonucu</div>
        </div>
        <div class="stat-card {t_cls}">
            <div class="stat-label">Test Laboratuvarı</div>
            <div class="stat-icon">{ti}</div>
            <div class="stat-value">{tv}</div>
            <div class="stat-detail">12 senaryo PASS/FAIL raporu</div>
        </div>
    </div>
    """, unsafe_allow_html=True)


def render_flow_steps():
    steps = [
        ("RSA Anahtar Çiftleri", "Alice & Bob için 3072-bit RSA üretilir",
         "done" if st.session_state.keys_created else "active"),
        ("Güvenli Paket Oluşturma", "AES şifreleme + HMAC + SHA-256 + imza",
         "done" if st.session_state.packet else ("active" if st.session_state.keys_created else "idle")),
        ("Doğrulama & Çözme", "Hash, HMAC, imza, timestamp, replay kontrolü",
         "done" if st.session_state.last_plaintext else "idle"),
        ("Saldırı & Test Senaryoları", "6 saldırı tipi · 12 otomatik test",
         "done" if st.session_state.last_test_results else "idle"),
    ]
    badge_map = {
        "done":   ("bdone", "Tamamlandı"),
        "active": ("bact",  "Sıradaki"),
        "idle":   ("bidle", "Bekliyor"),
    }
    html = '<div class="flow-steps">'
    for i, (title, sub, state) in enumerate(steps, 1):
        bc, bl = badge_map[state]
        html += f"""<div class="flow-step">
            <div class="step-num {state}">{i}</div>
            <div class="step-body">
                <div class="step-title">{title}</div>
                <div class="step-sub">{sub}</div>
            </div>
            <span class="step-badge {bc}">{bl}</span>
        </div>"""
    html += "</div>"
    st.markdown(html, unsafe_allow_html=True)


def render_method_cards():
    html = '<div class="method-grid">'
    for name, (icon, desc, color) in METHOD_INFO.items():
        html += f"""<div class="method-card" style="border-left:3px solid {color}55;">
            <div class="method-icon">{icon}</div>
            <div class="method-name">{name}</div>
            <div class="method-desc">{desc}</div>
        </div>"""
    html += "</div>"
    st.markdown(html, unsafe_allow_html=True)


def render_packet_table():
    packet = st.session_state.packet
    if not packet:
        st.info("📭 Henüz paket oluşturulmadı.")
        return
    meta = {
        "protocol_version":       ("Protokol Versiyonu",     "Mesaj format sürüm etiketi"),
        "message_id":             ("Mesaj ID (UUID)",         "Replay koruması benzersiz tanımlayıcı"),
        "sender_id":              ("Gönderici Kimliği",       "Alice — paketi oluşturan taraf"),
        "receiver_id":            ("Alıcı Kimliği",           "Bob — paketi alan taraf"),
        "timestamp":              ("Zaman Damgası (UTC)",     "Oluşturulma zamanı · max ±5 dak sapma"),
        "selected_methods":       ("Güvenlik Yöntemleri",    "Pakete uygulanan kriptografik protokoller"),
        "iv":                     ("IV (Base64)",             "AES-CBC başlatma vektörü · 128-bit rastgele"),
        "encrypted_session_keys": ("Şifreli Oturum Anahtarı","AES+HMAC anahtarları RSA-OAEP korumalı"),
        "ciphertext":             ("Şifreli Metin (Base64)", "AES-256-CBC çıktısı · PKCS7 dolgu"),
        "message_hash":           ("SHA-256 Hash",            "Şifreli metnin özeti · bütünlük kanıtı"),
        "hmac_value":             ("HMAC-SHA256 (Base64)",   "Kimlik doğrulama + bütünlük MAC değeri"),
        "signature":              ("Dijital İmza (Base64)",  "Alice'in RSA-PSS imzası · kimlik kanıtı"),
    }
    pdict = packet.to_dict()
    html = '<table class="ptable"><thead><tr><th>Alan</th><th>Açıklama</th><th>Değer (önizleme)</th></tr></thead><tbody>'
    for key, (label, role) in meta.items():
        raw = pdict.get(key, "")
        display = ", ".join(raw) if isinstance(raw, list) else str(raw)
        preview = display[:90] + "…" if len(display) > 90 else display
        html += f"""<tr>
            <td><div class="fkey">{key}</div><div class="frole">{label}</div></td>
            <td><div class="frole" style="color:#475569;font-size:11px;">{role}</div></td>
            <td><div class="fval" title="{display}">{preview}</div></td>
        </tr>"""
    html += "</tbody></table>"
    st.markdown(html, unsafe_allow_html=True)


def render_raw_packet_json(packet):
    raw_json = json.dumps(packet.to_dict(), ensure_ascii=False, indent=2)
    escaped_json = html.escape(raw_json)
    st.markdown(
        f'<div class="raw-json-panel"><pre>{escaped_json}</pre></div>',
        unsafe_allow_html=True,
    )


def rbox(cls, title, body):
    st.markdown(f"""<div class="rbox {cls}">
        <div class="rbox-title">{title}</div>
        <div class="rbox-body">{body}</div>
    </div>""", unsafe_allow_html=True)


def render_logs():
    logs = st.session_state.logs[-18:]
    if not logs:
        st.markdown('<div class="log-panel" style="color:#334155;">Henüz log kaydı yok...</div>',
                    unsafe_allow_html=True)
        return
    lines = "<br>".join(logs)
    st.markdown(f'<div class="log-panel">{lines}</div>', unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  HERO BANNER
# ─────────────────────────────────────────────
st.markdown("""
<div class="hero-banner">
    <div class="hero-kicker">🎓 Data Security Proje Uygulaması · 2024</div>
    <div class="hero-title">🔐 Güvenli Mesajlaşma <span>Uygulaması</span></div>
    <div class="hero-subtitle">
        AES-256-CBC ile mesaj gizliliği · RSA-OAEP ile anahtar aktarımı · HMAC-SHA256 &amp; SHA-256 ile bütünlük
        · RSA-PSS dijital imza · Replay &amp; MITM saldırı senaryoları · 12 senaryolu otomatik test laboratuvarı
    </div>
</div>
""", unsafe_allow_html=True)

render_status_cards()

# ─────────────────────────────────────────────
#  SIDEBAR
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style="text-align:center;padding:0.8rem 0 0.4rem;">
        <div style="font-size:2rem;">🔐</div>
        <div style="font-size:15px;font-weight:800;color:#e2e8f0;">Kontrol Paneli</div>
        <div style="font-size:11px;color:#475569;margin-top:2px;">Güvenli Mesajlaşma Uygulaması</div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()
    st.markdown('<div class="ctrl-label">🗝️ Anahtar İşlemleri</div>', unsafe_allow_html=True)

    if st.button("🔑 RSA Anahtar Çiftleri Oluştur", use_container_width=True):
        make_keys()
        st.rerun()

    if st.session_state.keys_just_created:
        st.success("✅ Alice ve Bob için anahtarlar hazır!")
        st.session_state.keys_just_created = False

    if st.session_state.keys_created:
        with st.expander("🔍 Alıcı Public Key Fingerprint"):
            fp = st.session_state.receiver_fingerprint
            st.code(fp[:32] + "\n" + fp[32:64] + "\n" + fp[64:], language="text")

    st.divider()
    st.markdown('<div class="ctrl-label">⚙️ Oturum</div>', unsafe_allow_html=True)

    col_a, col_b = st.columns(2)
    with col_a:
        if st.button("🔄 Sıfırla", use_container_width=True):
            for k in ["keys_created","packet","seen_ids","logs",
                      "last_plaintext","last_attack","last_test_results",
                      "keys_just_created","packet_just_created",
                      "message_just_verified"]:
                if k in st.session_state:
                    del st.session_state[k]
            init_state()
            st.rerun()
    with col_b:
        if st.button("🗑️ Loglar", use_container_width=True):
            st.session_state.logs = []
            st.rerun()

    st.divider()
    st.markdown('<div class="ctrl-label">📋 İşlem Logları</div>', unsafe_allow_html=True)
    render_logs()

    st.divider()
    st.markdown("""
    <div style="text-align:center;font-size:10px;color:#334155;padding-top:0.2rem;line-height:1.7;">
        AES-256-CBC · RSA-OAEP · HMAC-SHA256<br>SHA-256 · RSA-PSS · UUID Replay Guard<br>
        <span style="color:#4b5563;margin-top:4px;display:block;">Data Security · 2024</span>
    </div>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────
#  SEKMELER
# ─────────────────────────────────────────────
TAB_OPTIONS = [
    "📊  Genel Bakış",
    "💬  Mesaj Akışı",
    "⚔️  Saldırı Lab",
    "🧪  Test Lab",
    "🔬  Paket İnceleme",
]

active_tab = st.radio(
    "Sekme",
    TAB_OPTIONS,
    horizontal=True,
    label_visibility="collapsed",
    key="active_tab",
)

# ═════════════════════════════════════════════
#  TAB 1 — Genel Bakış
# ═════════════════════════════════════════════
if active_tab == "📊  Genel Bakış":
    left_col, right_col = st.columns([1.2, 1], gap="large")

    with left_col:
        st.markdown("### 🛡️ Güvenlik Bileşenleri")
        st.caption("7 kriptografik katmanın rolleri ve açıklamaları")
        render_method_cards()

    with right_col:
        st.markdown("### 🔄 Demo Akış Adımları")
        st.caption("Adımları sırasıyla tamamlayarak sistemi deneyimleyin")
        render_flow_steps()

        st.divider()
        st.markdown("### 📨 Son Doğrulama")
        if st.session_state.last_plaintext:
            rbox("ok", "✅ Mesaj Başarıyla Çözüldü",
                 f"<b>Çözülen İçerik:</b><br>{st.session_state.last_plaintext}")
        else:
            st.info("💡 Doğrulama sonucu burada görünecek. Mesaj Akışı sekmesinden paket oluşturup doğrulayın.")

        if st.session_state.packet:
            p = st.session_state.packet
            st.divider()
            st.markdown("### 📦 Aktif Paket Özeti")
            c1, c2 = st.columns(2)
            c1.metric("Message ID", p.message_id[:9] + "…")
            c2.metric("Akış", f"{p.sender_id} → {p.receiver_id}")

# ═════════════════════════════════════════════
#  TAB 2 — Mesaj Akışı
# ═════════════════════════════════════════════
if active_tab == "💬  Mesaj Akışı":
    st.markdown("### 💬 Güvenli Mesaj Gönderme & Alma")

    if st.session_state.packet_just_created:
        st.success("✅ Paket başarıyla oluşturuldu ve gönderime hazır.")
        st.session_state.packet_just_created = False

    if st.session_state.message_just_verified:
        st.success("✅ Paket doğrulandı ve mesaj çözüldü.")
        st.session_state.message_just_verified = False

    if not st.session_state.keys_created:
        st.warning("⚠️ Önce sol panelden **RSA Anahtar Çiftleri Oluştur** butonuna basın.")
        if st.button("🔑 Anahtarları Şimdi Oluştur"):
            make_keys()
            st.rerun()
    else:
        send_col, recv_col = st.columns([1, 1], gap="large")

        # ── Alice ────────────────────────────────
        with send_col:
            st.markdown("""
            <div class="user-header">
                <div class="user-avatar" style="background:linear-gradient(135deg,#6366f1,#8b5cf6);">👩‍💻</div>
                <div>
                    <div class="user-name">Alice — Gönderici</div>
                    <div class="user-role">Mesajı şifreler, imzalar ve paketler</div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            sender_id  = st.text_input("Gönderici ID", value="alice", key="s_id")
            receiver_id= st.text_input("Alıcı ID",     value="bob",   key="r_id")
            plaintext  = st.text_area(
                "📝 Gönderilecek Mesaj", height=130,
                value="Merhaba Bob! Bu mesaj AES-256-CBC ile şifrelendi, RSA-OAEP ile anahtar aktarımı yapıldı ve RSA-PSS dijital imzayla doğrulandı.",
                key="msg_input"
            )
            fp_check = st.checkbox("🔍 Public key fingerprint kontrolü (MITM önleme)", value=True)

            if st.button("🔒 Güvenli Paket Oluştur & Gönder", use_container_width=True):
                try:
                    packet = create_secure_packet(
                        sender_id=sender_id, receiver_id=receiver_id,
                        plaintext=plaintext,
                        sender_private_key=st.session_state.sender_private,
                        receiver_public_key=st.session_state.receiver_public,
                        selected_methods=DEFAULT_METHODS,
                        expected_fingerprint=st.session_state.receiver_fingerprint if fp_check else None,
                    )
                    st.session_state.packet = packet
                    st.session_state.last_plaintext = None
                    st.session_state.packet_just_created = True
                    st.session_state.message_just_verified = False
                    add_log("📤", "Güvenli mesaj paketi oluşturuldu.")
                    st.rerun()
                except Exception as exc:
                    add_log("❌", f"Paket hatası: {exc}")
                    rbox("err", "❌ Hata", str(exc))

        # ── Bob ──────────────────────────────────
        with recv_col:
            st.markdown("""
            <div class="user-header">
                <div class="user-avatar" style="background:linear-gradient(135deg,#10b981,#34d399);">👨‍💻</div>
                <div>
                    <div class="user-name">Bob — Alıcı</div>
                    <div class="user-role">Paketi doğrular ve mesajı çözer</div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            expected_receiver = st.text_input("Beklenen Alıcı ID", value="bob",  key="exp_r")
            max_skew = st.number_input("⏱️ Maks. zaman sapması (sn)", value=300, min_value=1, key="skew")

            st.markdown("""
            <div class="info-banner">
                <b>Bob'un doğrulama adımları:</b><br>
                1️⃣ Alıcı ID &nbsp;·&nbsp; 2️⃣ Timestamp &nbsp;·&nbsp; 3️⃣ Replay tespiti
                &nbsp;·&nbsp; 4️⃣ Dijital imza &nbsp;·&nbsp; 5️⃣ SHA-256 hash &nbsp;·&nbsp; 6️⃣ HMAC-SHA256
            </div>
            """, unsafe_allow_html=True)

            if st.session_state.packet is None:
                st.info("📭 Sol taraftan bir paket oluşturulmasını bekliyor.")
            else:
                if st.button("🔓 Paketi Doğrula & Mesajı Çöz", use_container_width=True):
                    try:
                        plaintext_out = receive_secure_packet(
                            packet=st.session_state.packet,
                            receiver_private_key=st.session_state.receiver_private,
                            sender_public_key=st.session_state.sender_public,
                            expected_receiver_id=expected_receiver,
                            seen_ids=st.session_state.seen_ids,
                            max_clock_skew=max_skew,
                        )
                        st.session_state.last_plaintext = plaintext_out
                        st.session_state.message_just_verified = True
                        add_log("✅", "Paket doğrulandı, mesaj çözüldü.")
                        st.rerun()
                    except Exception as exc:
                        add_log("❌", f"Doğrulama başarısız: {exc}")
                        rbox("err", "❌ Doğrulama Başarısız", str(exc))

                if st.session_state.last_plaintext:
                    st.text_area("📩 Çözülen Mesaj",
                                 value=st.session_state.last_plaintext, height=110, disabled=True)

    st.divider()
    if st.session_state.packet:
        st.markdown("### 📦 Oluşturulan Paket Özeti")
        p = st.session_state.packet
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Message ID",  p.message_id[:8] + "…")
        c2.metric("Gönderici",   p.sender_id)
        c3.metric("Alıcı",       p.receiver_id)
        c4.metric("Protokol",    p.protocol_version)

# ═════════════════════════════════════════════
#  TAB 3 — Saldırı Lab
# ═════════════════════════════════════════════
if active_tab == "⚔️  Saldırı Lab":
    st.markdown("### ⚔️ Saldırı Laboratuvarı")
    st.caption("Gerçekçi siber saldırı senaryolarını simüle edin. PASS = Saldırı engellendi (beklenen doğru davranış).")

    if st.session_state.packet is None:
        st.warning("⚠️ Saldırı senaryosu için önce **Mesaj Akışı** sekmesinden güvenli bir paket oluşturun.")
    else:
        attack_col, result_col = st.columns([1, 1.3], gap="large")

        with attack_col:
            attack = st.selectbox("Saldırı Türü", ATTACK_OPTIONS, key="atk_sel")

            if attack in ATTACK_INFO:
                st.markdown(f"""
                <div class="atk-card">
                    <div class="atk-label">⚠️ Senaryo Açıklaması</div>
                    <div class="atk-desc">{ATTACK_INFO[attack]}</div>
                </div>
                """, unsafe_allow_html=True)

            st.markdown("""
            <div class="info-banner" style="background:rgba(245,158,11,0.07);border-color:rgba(245,158,11,0.2);">
                <b style="color:#fbbf24;">💡 Not:</b>
                PASS = Saldırı tespit edildi ve engellendi (beklenen)<br>
                FAIL = Saldırı gözden kaçtı (güvenlik açığı)
            </div>
            """, unsafe_allow_html=True)

            if st.button("🚀 Saldırıyı Başlat", use_container_width=True):
                try:
                    run_attack(attack)
                    st.session_state.last_attack = {
                        "name": attack, "status": "fail",
                        "detail": "Saldırı algılanamadı — sistem güvensiz."
                    }
                    add_log("⚠️", f"Saldırı algılanamadı: {attack}")
                    st.rerun()
                except Exception as exc:
                    st.session_state.last_attack = {
                        "name": attack, "status": "pass",
                        "detail": str(exc)
                    }
                    add_log("🛡️", f"Saldırı engellendi: {attack}")
                    st.rerun()

            st.divider()
            st.markdown("#### 📋 Tüm Saldırı Türleri")
            for atk_name, atk_desc in ATTACK_INFO.items():
                is_sel = (atk_name == attack)
                bg  = "rgba(99,102,241,0.1)" if is_sel else "rgba(255,255,255,0.02)"
                bd  = "rgba(99,102,241,0.3)" if is_sel else "rgba(255,255,255,0.06)"
                mrk = "🎯" if is_sel else "🔹"
                st.markdown(f"""
                <div style="background:{bg};border:1px solid {bd};border-radius:9px;
                            padding:0.6rem 0.9rem;margin-bottom:6px;">
                    <div style="font-size:12.5px;font-weight:700;color:#e2e8f0;">{mrk} {atk_name}</div>
                    <div style="font-size:11px;color:#475569;margin-top:2px;">{atk_desc}</div>
                </div>""", unsafe_allow_html=True)

        with result_col:
            st.markdown("#### 📋 Saldırı Sonucu")
            if st.session_state.last_attack:
                last = st.session_state.last_attack
                if last["status"] == "pass":
                    rbox("ok", "🛡️ Saldırı Başarıyla Engellendi!",
                         f"<b>Senaryo:</b> {last['name']}<br><b>Sistem Yanıtı:</b> {last['detail']}")
                else:
                    rbox("err", "💀 Saldırı Algılanamadı!",
                         f"<b>Senaryo:</b> {last['name']}<br><b>Detay:</b> {last['detail']}")

                layer_map = {
                    "Ciphertext Degistirme Saldirisi": ("SHA-256 Hash & HMAC-SHA256", "Şifreli metin değişince hash ve HMAC uyuşmaz."),
                    "Alici Kimligi Degistirme":        ("Kimlik Doğrulama",           "receiver_id alanı beklenen değerle karşılaştırılır."),
                    "Replay Attack":                   ("Replay Koruması",            "message_id görülen ID'ler kümesinde bulunur."),
                    "MITM Fingerprint Uyusmazligi":    ("RSA Fingerprint",            "Public key hash beklenen değerle eşleşmez."),
                    "Eski Timestamp Saldirisi":        ("Timestamp Kontrolü",         "Paket zamanı mevcut zamandan çok geride."),
                    "Dijital Imza Bozma":              ("RSA-PSS Dijital İmza",       "İmza alanı bozulunca doğrulama başarısız olur."),
                }
                if last["name"] in layer_map:
                    layer, explain = layer_map[last["name"]]
                    st.markdown(f"""
                    <div style="background:rgba(99,102,241,0.07);border:1px solid rgba(99,102,241,0.2);
                                border-radius:11px;padding:0.85rem 1.1rem;margin-top:0.8rem;">
                        <div style="font-size:10px;font-weight:700;color:#818cf8;text-transform:uppercase;
                                    letter-spacing:.07em;margin-bottom:5px;">
                            🔐 Devreye Giren Güvenlik Katmanı
                        </div>
                        <div style="font-size:14px;font-weight:800;color:#e2e8f0;">{layer}</div>
                        <div style="font-size:12px;color:#64748b;margin-top:4px;line-height:1.5;">{explain}</div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("▶️ Sol taraftan bir saldırı senaryosu seçip başlatın.")

# ═════════════════════════════════════════════
#  TAB 4 — Test Lab
# ═════════════════════════════════════════════
if active_tab == "🧪  Test Lab":
    st.markdown("### 🧪 Otomatik Güvenlik Test Laboratuvarı")
    st.caption("12 farklı güvenlik senaryosu otomatik olarak çalıştırılır ve PASS/FAIL raporu oluşturulur.")

    ctrl_col, table_col = st.columns([0.65, 1.35], gap="large")

    with ctrl_col:
        if st.button("▶️ Tüm Senaryoları Çalıştır", use_container_width=True):
            with st.spinner("12 senaryo çalıştırılıyor..."):
                st.session_state.last_test_results = run_security_scenarios()
            add_log("🧪", "Otomatik test senaryoları tamamlandı.")
            st.rerun()

        results = st.session_state.last_test_results or []
        passed = sum(1 for r in results if r["Sonuc"] == "PASS")
        failed = sum(1 for r in results if r["Sonuc"] == "FAIL")
        total  = len(results)

        st.divider()
        m1, m2, m3 = st.columns(3)
        m1.metric("📋 Toplam", total)
        m2.metric("✅ PASS",   passed)
        m3.metric("❌ FAIL",   failed)

        if results:
            if failed == 0:
                rbox("ok", "🎉 Tüm Testler Geçti!",
                     f"{passed}/{total} senaryo beklenen sonucu verdi.")
            else:
                rbox("err", f"⚠️ {failed} Test Başarısız",
                     "Başarısız testler tabloda kırmızıyla işaretlidir.")
        else:
            st.info("💡 Testleri başlatmak için butona basın.")

        st.divider()
        st.markdown("""
        <div style="font-size:11.5px;color:#475569;line-height:1.9;">
            <b style="color:#818cf8;font-size:12px;">Test Kapsamı:</b><br>
            ✅ AES şifreleme/çözme<br>
            ✅ RSA anahtar aktarımı<br>
            ✅ Güvenli mesaj gönderme/alma<br>
            ✅ MITM fingerprint saldırısı<br>
            ✅ Alıcı kimliği değiştirme<br>
            ✅ Replay attack<br>
            ✅ Eski timestamp saldırısı<br>
            ✅ Ciphertext değiştirme<br>
            ✅ Dijital imza bozma<br>
            ✅ HMAC bozma<br>
            ✅ Hash bozma<br>
            ✅ Yanlış gönderici public key
        </div>
        """, unsafe_allow_html=True)

    with table_col:
        if st.session_state.last_test_results:
            st.markdown("#### 📄 Detaylı Test Raporu")
            cat_colors = {
                "Normal Test":   "#6366f1",
                "Saldiri Testi": "#ef4444",
                "Hata Testi":    "#f59e0b",
            }
            for r in st.session_state.last_test_results:
                is_pass = r["Sonuc"] == "PASS"
                color  = "#10b981" if is_pass else "#ef4444"
                bg     = "rgba(16,185,129,0.06)" if is_pass else "rgba(239,68,68,0.06)"
                border = "rgba(16,185,129,0.22)" if is_pass else "rgba(239,68,68,0.22)"
                badge  = "✅ PASS" if is_pass else "❌ FAIL"
                cat    = r.get("Tur", "")
                cc     = cat_colors.get(cat, "#64748b")
                detail = r["Detay"][:150] + "…" if len(r["Detay"]) > 150 else r["Detay"]

                st.markdown(f"""
                <div style="background:{bg};border:1px solid {border};border-radius:11px;
                            padding:0.8rem 1rem;margin-bottom:7px;
                            display:flex;align-items:flex-start;gap:12px;">
                    <div style="min-width:30px;height:30px;background:{color}20;
                                border:1px solid {color}40;border-radius:8px;
                                display:flex;align-items:center;justify-content:center;
                                font-size:12px;font-weight:800;color:{color};flex-shrink:0;">
                        {r['No']}
                    </div>
                    <div style="flex:1;min-width:0;">
                        <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin-bottom:3px;">
                            <span style="font-size:13px;font-weight:800;color:#e2e8f0;">{r['Senaryo']}</span>
                            <span style="font-size:10px;font-weight:700;padding:2px 7px;border-radius:20px;
                                         background:{cc}20;color:{cc};border:1px solid {cc}40;">{cat}</span>
                            <span style="font-size:10.5px;font-weight:800;padding:2px 9px;border-radius:20px;
                                         background:{color}15;color:{color};border:1px solid {color}30;margin-left:auto;">
                                {badge}
                            </span>
                        </div>
                        <div style="font-size:11.5px;color:#475569;"><b>Beklenen:</b> {r['Beklenen']}</div>
                        <div style="font-size:11.5px;color:#64748b;margin-top:1px;">{detail}</div>
                    </div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("📋 Test raporu burada görünecek. Sol taraftan senaryoları başlatın.")

# ═════════════════════════════════════════════
#  TAB 5 — Paket İnceleme
# ═════════════════════════════════════════════
if active_tab == "🔬  Paket İnceleme":
    st.markdown("### 🔬 Şifreli Paket İnceleme")
    st.caption("Oluşturulan güvenli paketin tüm alanlarını, kriptografik değerleri ve güvenlik rollerini inceleyin.")

    if st.session_state.packet is None:
        st.info("📭 Paket incelemek için önce **Mesaj Akışı** sekmesinden güvenli paket oluşturun.")
    else:
        p = st.session_state.packet

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Protokol",    p.protocol_version)
        m2.metric("Gönderici",   p.sender_id)
        m3.metric("Alıcı",       p.receiver_id)
        m4.metric("Message ID",  p.message_id[:9] + "…")
        m5.metric("Güvenlik",    "7 / 7 ✅")

        st.divider()

        top_l, top_r = st.columns([1.6, 1], gap="large")

        with top_l:
            st.markdown("#### 📋 Paket Alanları Tablosu")
            st.caption("Her alanın kriptografik rolü ve önizleme değeri")
            render_packet_table()

        with top_r:
            st.markdown("#### 🔐 Güvenlik Katmanları")
            layers = [
                ("🔒 Gizlilik",          "AES-256-CBC",
                 "<b>ciphertext</b> şifreli. <b>encrypted_session_keys</b> RSA-OAEP ile korunuyor."),
                ("🔗 Bütünlük",          "SHA-256 + HMAC",
                 "<b>message_hash</b>: SHA-256 özeti. <b>hmac_value</b>: tüm kritik alanları kapsar."),
                ("✍️ Kimlik Doğrulama",  "RSA-PSS İmza",
                 "<b>signature</b>: Alice'in özel anahtarıyla imzalanmış. Paket değişirse geçersiz."),
                ("♻️ Replay Koruması",   "UUID + Timestamp",
                 "<b>message_id</b> benzersiz UUID. <b>timestamp</b> ile tekrar gönderim engellenir."),
            ]
            for icon_label, method, explain in layers:
                st.markdown(f"""
                <div style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.07);
                            border-radius:11px;padding:0.85rem 1rem;margin-bottom:9px;">
                    <div style="display:flex;align-items:center;gap:8px;margin-bottom:5px;">
                        <span style="font-size:13px;font-weight:800;color:#e2e8f0;">{icon_label}</span>
                        <span style="font-size:10px;font-weight:700;padding:2px 8px;border-radius:20px;
                                     background:rgba(99,102,241,0.15);color:#818cf8;
                                     border:1px solid rgba(99,102,241,0.25);">{method}</span>
                    </div>
                    <div style="font-size:11.5px;color:#64748b;line-height:1.55;">{explain}</div>
                </div>
                """, unsafe_allow_html=True)

        st.divider()
        with st.expander("🗂️ Ham JSON Paketi (Tüm Alanlar)"):
            render_raw_packet_json(p)

#!/usr/bin/env python3
"""Zero-dependency loopback HTTP test lab for offline Singularity Browser debugging & patching.

Strictly binds to loopback (127.0.0.1 / ::1) and refuses non-loopback hosts.
Provides deterministic offline test pages for:
  - /             Dashboard linking every offline test scenario
  - /health       JSON readiness check
  - /audio        Web Audio 440Hz/chord generator + PCM WAV <audio> player (tabCapture/offscreen)
  - /tone.wav     Generated deterministic 440Hz mono PCM WAV stream
  - /permissions  Mic, camera, geolocation, notifications, clipboard, fullscreen & popup probes
  - /forms        Login, password, email, and payment autofill test form (Vault / Proton Pass)
  - /download     Deterministic attachment download with SHA-256 checksum
  - /csp-sandbox  Iframe, target=_blank, context menu, and dynamic title tests
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import struct
import sys
import wave
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DOWNLOAD_PAYLOAD = (
    b"Singularity Browser Offline Test Lab\n"
    b"Deterministic download fixture for offline debugging.\n"
    b"0123456789abcdef\n"
) * 32
DOWNLOAD_SHA256 = hashlib.sha256(DOWNLOAD_PAYLOAD).hexdigest()


def build_tone_wav(freq_hz: float = 440.0, duration_sec: float = 4.0, sample_rate: int = 22050) -> bytes:
    buf = io.BytesIO()
    n_samples = int(duration_sec * sample_rate)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for i in range(n_samples):
            t = i / sample_rate
            env = min(1.0, i / 400.0, (n_samples - 1 - i) / 400.0)
            sample = 0.28 * env * math.sin(2.0 * math.pi * freq_hz * t)
            frames.extend(struct.pack("<h", int(sample * 32767)))
        wf.writeframes(frames)
    return buf.getvalue()


TONE_WAV_BYTES = build_tone_wav()

BASE_STYLE = """
:root { color-scheme: dark; }
body {
  margin: 0; padding: 28px;
  font-family: system-ui, -apple-system, Segoe UI, sans-serif;
  background: #000; color: #e8eefc;
  line-height: 1.5;
}
main { max-width: 900px; margin: 0 auto; }
h1 { margin: 0 0 8px; font-size: 26px; letter-spacing: -0.02em; }
p.muted { color: #8c9ab5; margin-top: 0; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin-top: 20px; }
.card {
  display: block; padding: 16px; border-radius: 12px;
  background: #0b0e15; border: 1px solid #1e2638;
  color: inherit; text-decoration: none;
}
.card:hover { border-color: #4cc9f0; }
.card h2 { margin: 0 0 6px; font-size: 16px; color: #7ce8ff; }
.card p { margin: 0; font-size: 13px; color: #9aa7c0; }
button, .btn {
  padding: 9px 14px; border-radius: 8px; border: 1px solid #2c3852;
  background: #121a2b; color: #edf2ff; cursor: pointer; font-size: 14px;
  margin: 4px 6px 4px 0; text-decoration: none; display: inline-block;
}
button:hover, .btn:hover { border-color: #4cc9f0; }
input, select {
  width: 100%; max-width: 380px; box-sizing: border-box;
  padding: 9px 11px; border-radius: 8px; border: 1px solid #2c3852;
  background: #0d121d; color: #fff; margin: 6px 0 12px; display: block;
}
label { font-size: 13px; color: #aebad1; }
pre {
  background: #080b10; border: 1px solid #1e2638; border-radius: 10px;
  padding: 12px; overflow: auto; min-height: 70px; font-size: 12px; color: #b7e4c7;
}
nav a { color: #7ce8ff; text-decoration: none; margin-right: 12px; font-size: 13px; }
code { color: #c8b6ff; }
"""


def page_html(title: str, body: str) -> bytes:
    doc = f"""<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{title} — Singularity Offline Test Lab</title>
  <style>{BASE_STYLE}</style>
</head>
<body>
<main>
  <nav>
    <a href="/">Accueil</a>
    <a href="/audio">Audio / tabCapture</a>
    <a href="/permissions">Permissions</a>
    <a href="/forms">Formulaires / Vault</a>
    <a href="/csp-sandbox">Iframe / Menus</a>
    <a href="/download">Téléchargement</a>
  </nav>
  {body}
</main>
</body>
</html>
"""
    return doc.encode("utf-8")


INDEX_BODY = f"""
<h1>Singularity Offline Test Lab</h1>
<p class="muted">Serveur HTTP local loopback (100 % hors-ligne) pour reproduire et patcher les bugs d'extensions, permissions, audio et UI.</p>
<div class="grid">
  <a class="card" href="/audio">
    <h2>Audio &amp; tabCapture</h2>
    <p>Oscillateur Web Audio 440Hz/accord et lecteur WAV PCM local pour tester BetterSound, Shazam, Volume Master et offscreen.</p>
  </a>
  <a class="card" href="/permissions">
    <h2>Permissions Web</h2>
    <p>Boutons micro, caméra, géolocalisation, notifications, presse-papiers, plein écran et popup <code>window.open</code>.</p>
  </a>
  <a class="card" href="/forms">
    <h2>Formulaires &amp; Vault</h2>
    <p>Champs login/mot de passe/email pour tester Vault intégré et extensions (Proton Pass, Bitwarden).</p>
  </a>
  <a class="card" href="/csp-sandbox">
    <h2>Iframe &amp; Menus</h2>
    <p>Sous-frame loopback, liens <code>target="_blank"</code>, clic droit contextuel et changement dynamique de titre.</p>
  </a>
  <a class="card" href="/download">
    <h2>Téléchargement déterministe</h2>
    <p><code>singularity-offline-test.txt</code> ({len(DOWNLOAD_PAYLOAD)} octets, SHA-256 <code>{DOWNLOAD_SHA256[:16]}...</code>).</p>
  </a>
  <a class="card" href="/health">
    <h2>Healthcheck JSON</h2>
    <p>Retourne <code>{{"ok": true, "mode": "offline-test-lab"}}</code> pour les scripts d'automatisation.</p>
  </a>
</div>
"""

AUDIO_BODY = """
<h1>Audio &amp; tabCapture (Offline)</h1>
<p class="muted">Utilisez cette page pour vérifier <code>chrome.tabCapture</code>, <code>chrome.offscreen</code>, BetterSound, Shazam ou le contrôle de volume sans Internet.</p>
<div>
  <button id="btn-tone-start">Démarrer 440Hz</button>
  <button id="btn-chord-start">Démarrer Accord (La Majeur)</button>
  <button id="btn-stop">Stop Web Audio</button>
</div>
<h2 style="margin-top:20px;font-size:17px;">Lecteur WAV PCM local (<code>/tone.wav</code>)</h2>
<audio id="wav-player" controls loop src="/tone.wav" style="width:100%;max-width:460px;"></audio>
<pre id="audio-log">Prêt.</pre>
<script>
let ctx = null, nodes = [];
const log = (msg) => {
  const el = document.getElementById('audio-log');
  el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\\n` + el.textContent;
};
function stopAll() {
  for (const n of nodes) { try { n.stop(); n.disconnect(); } catch (_) {} }
  nodes = [];
  if (ctx) { ctx.close().catch(() => {}); ctx = null; }
  log('Web Audio arrêté.');
}
function playFreqs(freqs) {
  stopAll();
  ctx = new (window.AudioContext || window.webkitAudioContext)();
  const gain = ctx.createGain();
  gain.gain.value = 0.14;
  gain.connect(ctx.destination);
  for (const f of freqs) {
    const osc = ctx.createOscillator();
    osc.type = 'sine';
    osc.frequency.value = f;
    osc.connect(gain);
    osc.start();
    nodes.push(osc);
  }
  log('Lecture Web Audio: ' + freqs.join(', ') + ' Hz');
}
document.getElementById('btn-tone-start').onclick = () => playFreqs([440]);
document.getElementById('btn-chord-start').onclick = () => playFreqs([440, 554.37, 659.25]);
document.getElementById('btn-stop').onclick = stopAll;
</script>
"""

PERMISSIONS_BODY = """
<h1>Permissions Web &amp; Popups</h1>
<p class="muted">Chaque bouton déclenche une API navigateur réelle et affiche l'issue exacte dans le journal ci-dessous.</p>
<div>
  <button id="p-mic">Microphone</button>
  <button id="p-cam">Caméra</button>
  <button id="p-geo">Géolocalisation</button>
  <button id="p-notif">Notification</button>
  <button id="p-clip">Presse-papiers (écriture)</button>
  <button id="p-fs">Plein écran</button>
  <button id="p-popup">window.open Popup</button>
</div>
<pre id="perm-log">En attente d'action...</pre>
<script>
const log = (msg) => {
  const el = document.getElementById('perm-log');
  el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\\n` + el.textContent;
};
document.getElementById('p-mic').onclick = async () => {
  try {
    const s = await navigator.mediaDevices.getUserMedia({ audio: true });
    s.getTracks().forEach((t) => t.stop());
    log('Microphone: GRANTED');
  } catch (e) { log('Microphone: ' + e.name + ' — ' + e.message); }
};
document.getElementById('p-cam').onclick = async () => {
  try {
    const s = await navigator.mediaDevices.getUserMedia({ video: true });
    s.getTracks().forEach((t) => t.stop());
    log('Caméra: GRANTED');
  } catch (e) { log('Caméra: ' + e.name + ' — ' + e.message); }
};
document.getElementById('p-geo').onclick = () => {
  if (!navigator.geolocation) return log('Géolocalisation: non supportée');
  navigator.geolocation.getCurrentPosition(
    (p) => log(`Géolocalisation: OK (${p.coords.latitude}, ${p.coords.longitude})`),
    (e) => log(`Géolocalisation: ERR ${e.code} — ${e.message}`)
  );
};
document.getElementById('p-notif').onclick = async () => {
  if (!('Notification' in window)) return log('Notification: API absente');
  const res = await Notification.requestPermission();
  log('Notification permission: ' + res);
  if (res === 'granted') new Notification('Singularity Offline Test Lab');
};
document.getElementById('p-clip').onclick = async () => {
  try {
    await navigator.clipboard.writeText('singularity-offline-clipboard-ok');
    log('Clipboard write: OK');
  } catch (e) { log('Clipboard write: ' + e.name + ' — ' + e.message); }
};
document.getElementById('p-fs').onclick = async () => {
  try {
    if (!document.fullscreenElement) {
      await document.documentElement.requestFullscreen();
      log('Fullscreen: ENTER');
    } else {
      await document.exitFullscreen();
      log('Fullscreen: EXIT');
    }
  } catch (e) { log('Fullscreen: ' + e.name + ' — ' + e.message); }
};
document.getElementById('p-popup').onclick = () => {
  const w = window.open('/health', 'sg_offline_popup', 'width=420,height=280');
  log(w ? 'window.open: OK' : 'window.open: BLOQUÉ');
};
</script>
"""

FORMS_BODY = """
<h1>Formulaires, Autofill &amp; Vault</h1>
<p class="muted">Aucune donnée ne quitte cette machine : la soumission affiche simplement un journal local.</p>
<form id="login-form" autocomplete="on">
  <label for="email">Email / Identifiant</label>
  <input id="email" name="username" type="email" autocomplete="username" placeholder="demo@singularity.local" required />
  <label for="password">Mot de passe</label>
  <input id="password" name="password" type="password" autocomplete="current-password" placeholder="••••••••" required />
  <label for="note">Note libre</label>
  <input id="note" name="note" type="text" placeholder="Test autofill extension" />
  <button type="submit">Simuler connexion</button>
</form>
<pre id="form-log">En attente de soumission...</pre>
<script>
document.getElementById('login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const user = document.getElementById('email').value;
  const pwdLen = document.getElementById('password').value.length;
  document.getElementById('form-log').textContent =
    `[${new Date().toLocaleTimeString()}] Formulaire intercepté localement (user=${user}, password_len=${pwdLen})`;
});
</script>
"""

CSP_SANDBOX_BODY = """
<h1>Iframe, Liens &amp; Menus contextuels</h1>
<p class="muted">Testez le clic droit, les onglets externes, la sélection de texte et le titre dynamique.</p>
<p>
  <a class="btn" href="/forms" target="_blank" rel="noopener">Ouvrir /forms dans un nouvel onglet</a>
  <button id="btn-title">Changer document.title</button>
</p>
<iframe src="/health" title="Loopback health iframe" style="width:100%;height:110px;border:1px solid #2c3852;border-radius:10px;background:#080b10;"></iframe>
<script>
let count = 0;
document.getElementById('btn-title').onclick = () => {
  count += 1;
  document.title = `Singularity Lab (${count}) — Titre dynamique`;
};
</script>
"""


class OfflineTestHandler(BaseHTTPRequestHandler):
    server_version = "SingularityOfflineTestLab/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write(f"[offline-lab] {self.address_string()} - {fmt % args}\n")

    def _send(self, code: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/health":
            payload = json.dumps(
                {
                    "ok": True,
                    "mode": "offline-test-lab",
                    "port": self.server.server_address[1],
                    "download_sha256": DOWNLOAD_SHA256,
                }
            ).encode("utf-8")
            self._send(HTTPStatus.OK, "application/json; charset=utf-8", payload)
            return
        if path == "/":
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", page_html("Accueil", INDEX_BODY))
            return
        if path == "/audio":
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", page_html("Audio", AUDIO_BODY))
            return
        if path == "/tone.wav":
            self._send(HTTPStatus.OK, "audio/wav", TONE_WAV_BYTES)
            return
        if path == "/permissions":
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", page_html("Permissions", PERMISSIONS_BODY))
            return
        if path == "/forms":
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", page_html("Formulaires", FORMS_BODY))
            return
        if path == "/csp-sandbox":
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", page_html("Iframe & Menus", CSP_SANDBOX_BODY))
            return
        if path == "/download":
            self._send(
                HTTPStatus.OK,
                "text/plain; charset=utf-8",
                DOWNLOAD_PAYLOAD,
                {
                    "Content-Disposition": 'attachment; filename="singularity-offline-test.txt"',
                    "X-Content-SHA256": DOWNLOAD_SHA256,
                },
            )
            return
        self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")


def main() -> int:
    parser = argparse.ArgumentParser(description="Singularity zero-dependency loopback offline test lab.")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback host only (127.0.0.1, localhost, ::1)")
    parser.add_argument("--port", type=int, default=4173, help="TCP port to bind (0 for ephemeral)")
    args = parser.parse_args()

    if args.host not in LOOPBACK_HOSTS:
        print(
            f"ERROR: Refusing non-loopback host '{args.host}'. Only {sorted(LOOPBACK_HOSTS)} are allowed.",
            file=sys.stderr,
        )
        return 2
    if not (0 <= args.port <= 65535):
        print(f"ERROR: Invalid port '{args.port}'.", file=sys.stderr)
        return 2

    server = ThreadingHTTPServer((args.host, args.port), OfflineTestHandler)
    bound_host, bound_port = server.server_address[:2]
    print(f"[offline-lab] Listening on http://{bound_host}:{bound_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[offline-lab] Stopping.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
